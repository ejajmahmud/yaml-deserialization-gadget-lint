"""Static security linter for YAML agent workflow specs and prompt templates."""
from .core import (
    GadgetFinding,
    YamlGadgetLintError,
    YamlLintReport,
    lint_yaml_workflow,
)

__version__ = "0.1.0"
__all__ = [
    "GadgetFinding",
    "YamlGadgetLintError",
    "YamlLintReport",
    "lint_yaml_workflow",
]
