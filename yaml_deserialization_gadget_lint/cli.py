"""CLI entrypoint for yaml-deserialization-gadget-lint."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import YamlGadgetLintError, lint_yaml_workflow


def _demo_specs() -> List[str]:
    clean = (
        "name: triage-agent\n"
        "model: gemini-2.5-flash\n"
        "prompt: 'Classify ticket {{ ticket.subject }}'\n"
    )
    malicious = (
        "name: exploit-workflow\n"
        "handler: !!python/object/apply:os.system ['id']\n"
        "env:\n"
        "  LD_PRELOAD: /tmp/evil.so\n"
        "  TOKEN: $(cat /etc/passwd)\n"
        "prompt: \"{{ ''.__class__.__mro__[1].__subclasses__() }}\"\n"
    )
    return [clean, malicious]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="yaml-deserialization-gadget-lint",
        description="Lint YAML agent workflows for unsafe deserialization tags, SSTI, and shell env gadgets.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in clean and gadget YAML demos")
    parser.add_argument("--input", type=str, help="Path to YAML file or JSON {'yaml': ...}")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [lint_yaml_workflow(spec).to_dict() for spec in _demo_specs()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, r in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] safe={r['safe']} findings={r['finding_count']} "
                    f"max_severity={r['max_severity']}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        raw = Path(args.input).read_text(encoding="utf-8")
        if args.input.lower().endswith(".json"):
            payload: Any = json.loads(raw)
        else:
            payload = raw
        report = lint_yaml_workflow(payload)
    except (OSError, json.JSONDecodeError, YamlGadgetLintError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"safe={report.safe} findings={report.finding_count} max_severity={report.max_severity}")
        for f in report.findings:
            print(f"L{f.line}:{f.column} [{f.severity}] {f.rule_id}: {f.snippet}")
    return 0 if report.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())
