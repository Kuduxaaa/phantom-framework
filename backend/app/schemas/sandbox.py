"""
Results of the agent's sandbox.
"""

from typing import Optional

from pydantic import BaseModel


class SandboxResult(BaseModel):
    """
    What one command printed and how it ended.
    """

    command:     str
    exit_code:   int
    stdout:      str
    stderr:      str
    timed_out:   bool
    duration_ms: int
    truncated:   bool = False
    stopped:     Optional[str] = None


class SandboxToolResult(SandboxResult):
    """
    A tool's run: what it was run against, whether it was installed for
    it, and the workspace file with its whole output.
    """

    tool:      str
    target:    str
    installed: bool = False
    saved_as:  Optional[str] = None
