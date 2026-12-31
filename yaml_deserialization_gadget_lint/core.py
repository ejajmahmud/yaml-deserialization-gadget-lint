"""Core static analyzer for unsafe YAML deserialization tags, SSTI, and shell env gadgets."""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List


UNSAFE_YAML_TAG_RE = re.compile(
    r"(!!python/(?:object(?:/(?:apply|new))?|module|name|tuple|exec)|"
    r"!<tag:yaml\.org,2002:python/[^>]+>|"
    r"!!javax\.script\.[^\s]+|!!java\.lang\.(?:Runtime|ProcessBuilder)|"
    r"!ruby/object(?::[^\s]+)?|!php/object)",
    re.IGNORECASE,
)

JINJA_BLOCK_RE = re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.DOTALL)
SSTI_DUNDER_RE = re.compile(
    r"(__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|__import__|"
    r"\b(?:cycler|joiner|namespace|lipsum)\b|\|\s*attr\s*\(|os\.popen|subprocess\.)",
    re.IGNORECASE,
)
SHELL_INTERP_RE = re.compile(r"(\$\([^)]+\)|`[^`]+`|\$\{IFS\}|\$\{[A-Za-z_][A-Za-z0-9_]*:-[^}]*\$\()")
DANGEROUS_ENV_KEY_RE = re.compile(
    r"^\s*(?:-\s*)?(LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|PYTHONPATH|NODE_OPTIONS|BASH_ENV)\s*:",
    re.IGNORECASE,
)
ANCHOR_RE = re.compile(r"&([A-Za-z0-9_-]+)")
ALIAS_RE = re.compile(r"\*([A-Za-z0-9_-]+)")

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class YamlGadgetLintError(ValueError):
    """Raised when the YAML workflow payload is malformed or empty."""


@dataclass(frozen=True)
class GadgetFinding:
    """Single deserialization, SSTI, or injection gadget discovered in YAML."""

    rule_id: str
    severity: str
    line: int
    column: int
    snippet: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class YamlLintReport:
    """Aggregated security lint report for a YAML workflow or prompt template."""

    safe: bool
    line_count: int
    finding_count: int
    max_severity: str
    findings: List[GadgetFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "line_count": self.line_count,
            "finding_count": self.finding_count,
            "max_severity": self.max_severity,
            "findings": [f.to_dict() for f in self.findings],
        }


def _line_col_at(text: str, offset: int) -> tuple:
    line = text.count("\n", 0, offset) + 1
    last_nl = text.rfind("\n", 0, offset)
    col = offset - last_nl
    return line, col


def lint_yaml_workflow(payload: Any) -> YamlLintReport:
    """Scan YAML workflow text or dict{'yaml': ...} for unsafe tags, SSTI, and env gadgets."""
    if isinstance(payload, str):
        text = payload
    elif isinstance(payload, dict) and isinstance(payload.get("yaml"), str):
        text = payload["yaml"]
    else:
        raise YamlGadgetLintError("Provide raw YAML text or a dict containing 'yaml' string")

    if not text.strip():
        raise YamlGadgetLintError("YAML input cannot be empty")

    findings: List[GadgetFinding] = []
    lines = text.splitlines()

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        if stripped.startswith("#"):
            continue

        for m in UNSAFE_YAML_TAG_RE.finditer(raw_line):
            findings.append(
                GadgetFinding(
                    rule_id="UNSAFE_YAML_CONSTRUCTOR_TAG",
                    severity="critical",
                    line=line_no,
                    column=m.start() + 1,
                    snippet=m.group(0)[:80],
                    remediation="Remove custom constructor tag and parse strictly with yaml.safe_load.",
                )
            )

        env_match = DANGEROUS_ENV_KEY_RE.match(raw_line)
        if env_match:
            findings.append(
                GadgetFinding(
                    rule_id="DANGEROUS_RUNTIME_ENV_OVERRIDE",
                    severity="high",
                    line=line_no,
                    column=env_match.start(1) + 1,
                    snippet=env_match.group(1),
                    remediation="Disallow loader/runtime injection env vars in agent workflow specs.",
                )
            )

        sh_match = SHELL_INTERP_RE.search(raw_line)
        if sh_match:
            findings.append(
                GadgetFinding(
                    rule_id="SHELL_INTERPOLATED_EXPRESSION",
                    severity="high",
                    line=line_no,
                    column=sh_match.start() + 1,
                    snippet=sh_match.group(0)[:80],
                    remediation="Replace shell command substitution with explicit literal config keys.",
                )
            )

    for block in JINJA_BLOCK_RE.finditer(text):
        inner = block.group(0)
        ssti = SSTI_DUNDER_RE.search(inner)
        if ssti:
            line_no, col = _line_col_at(text, block.start() + ssti.start())
            findings.append(
                GadgetFinding(
                    rule_id="JINJA_SSTI_GADGET",
                    severity="critical",
                    line=line_no,
                    column=col,
                    snippet=inner[:80].replace("\n", " "),
                    remediation="Render prompt templates with a sandboxed Jinja2 SandboxedEnvironment.",
                )
            )

    anchors = ANCHOR_RE.findall(text)
    aliases = ALIAS_RE.findall(text)
    if len(aliases) >= 12 and (len(anchors) == 0 or len(aliases) / max(1, len(anchors)) >= 4.0):
        findings.append(
            GadgetFinding(
                rule_id="YAML_ALIAS_EXPANSION_BOMB",
                severity="high",
                line=1,
                column=1,
                snippet=f"anchors={len(anchors)}, aliases={len(aliases)}",
                remediation="Limit YAML anchor/alias expansion fanout to prevent billion-laughs DoS.",
            )
        )

    max_sev = "none"
    for f in findings:
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[max_sev]:
            max_sev = f.severity

    safe = not any(f.severity in {"critical", "high"} for f in findings)
    return YamlLintReport(
        safe=safe,
        line_count=len(lines),
        finding_count=len(findings),
        max_severity=max_sev,
        findings=findings,
    )
