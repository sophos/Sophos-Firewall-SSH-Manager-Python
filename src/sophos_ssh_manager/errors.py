"""Errors the tool reports to the user as one line instead of a traceback."""


class ToolError(RuntimeError):
    """A problem the user can fix; the message says how."""


class UnsafePathError(ToolError):
    """A file or folder the tool relies on is a link, belongs to someone else or is not a plain file/folder."""
