"""Best-effort system clipboard access for the TUI."""

from __future__ import annotations

import logging
import subprocess
import sys

try:
    import pyperclip
except ImportError:
    pyperclip = None

logger = logging.getLogger(__name__)


_CLIPBOARD_COMMANDS = {"win": ["clip"], "linux": ["xclip", "-selection", "clipboard"]}


def _clipboard_command() -> list[str] | None:
    return next(
        (cmd for prefix, cmd in _CLIPBOARD_COMMANDS.items() if sys.platform.startswith(prefix)),
        None,
    )


def copy_to_clipboard(text: str) -> bool:
    """Copy ``text`` via pyperclip, falling back to ``clip``/``xclip``; True on success."""
    if pyperclip is not None:
        try:
            pyperclip.copy(text)
        except pyperclip.PyperclipException:
            logger.debug("pyperclip could not reach a clipboard", exc_info=True)
        else:
            return True

    command = _clipboard_command()
    if command is None:
        return False
    try:
        subprocess.run(command, input=text.encode("utf-8"), check=False)
    except OSError:
        logger.debug("clipboard command %s unavailable", command[0], exc_info=True)
        return False
    return True
