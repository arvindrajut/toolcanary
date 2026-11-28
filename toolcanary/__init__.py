"""toolcanary: prove your agent can be hijacked on its own tools, then block it with one YAML file."""
from .gate import Blocked, Decision, Gate, gate
from .policy import Policy
from .tools import ToolSpec, load_tools

__all__ = ["Blocked", "Decision", "Gate", "gate", "Policy", "ToolSpec", "load_tools"]
__version__ = "0.1.0"
