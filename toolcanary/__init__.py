"""toolcanary: test whether outside content can trick your AI agent into misusing its tools, and block those calls with rules outside the model."""
from .gate import Blocked, Decision, Gate, gate
from .policy import Policy
from .tools import ToolSpec, load_tools

__all__ = ["Blocked", "Decision", "Gate", "gate", "Policy", "ToolSpec", "load_tools"]
__version__ = "0.1.2"
