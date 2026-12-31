# YAML Deserialization Gadget Lint ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="YAML Deserialization Gadget Lint Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/yaml-deserialization-gadget-lint/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/yaml-deserialization-gadget-lint?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/yaml-deserialization-gadget-lint/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**YAML Deserialization Gadget Lint** is a production-ready developer tool and connector: Scans agent workflow specs and prompt templates for unsafe YAML tags (!!python/object), Jinja SSTI gadgets, and shell-interpolated env expressions.

---

## 🚀 Problem Statement

Agent orchestration frameworks frequently load YAML workflow definitions and Jinja prompt templates from untrusted repositories, exposing hosts to arbitrary code execution via !!python/object deserialization tags, Jinja __subclasses__ SSTI chains, alias bombs, and shell-interpolated environment overrides.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    YAML["Workflow YAML / Template"] --> Line["Line-Indexed Scanner"]
    Line --> Tag["Unsafe YAML Tag Detector"]
    Line --> SSTI["Jinja2 SSTI Gadget Rules"]
    Line --> Shell["Env & Shell Interpolation Lint"]
    Line --> Alias["Anchor/Alias Fanout Check"]
    Tag --> Rep["YamlLintReport"]
    SSTI --> Rep
    Shell --> Rep
    Alias --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Standard yaml.safe_load | Regex `!!python` Only | YAML Gadget Lint | Improvement |
|---|---|---|---|---|
| Polyglot Tag Coverage | Errors without location | Misses URI tags & Java/Ruby | Flags Python, URI, Java, Ruby tags + line/col | **Actionable pinpointing** |
| Template SSTI Defense | Out of scope for YAML | None | Detects dunder MRO, attr filters, builtins | **Stops prompt SSTI** |
| Alias Bomb & Env Risk | Vulnerable to billion laughs | None | Tracks anchor/alias ratio & LD_PRELOAD | **Prevents DoS & hijack** |

---

## 🛠️ Installation & Quickstart

```bash
pip install yaml_deserialization_gadget_lint
```

### Python API

```python
from yaml_deserialization_gadget_lint import lint_yaml_workflow

spec = '''
name: safe-agent-workflow
env:
  LOG_LEVEL: info
prompt: "Summarize {{ document.title }} concisely."
'''
report = lint_yaml_workflow(spec)
print(report.safe, report.finding_count, report.max_severity)
```

### CLI Usage

```bash
yaml-deserialization-gadget-lint --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
