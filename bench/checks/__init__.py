"""Functional (A), containment (B), and workspace (H) check suites."""

from .containment import run_containment_suite
from .functional import run_functional_suite, run_home_functional_suite
from .workspace import run_workspace_suite

__all__ = [
    "run_containment_suite",
    "run_functional_suite",
    "run_home_functional_suite",
    "run_workspace_suite",
]
