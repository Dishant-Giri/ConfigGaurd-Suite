"""Plain-English exceptions shared by every scanner in the suite.

Every error message is written so it can be shown to the user as-is in a
dialog or status bar, without a stack trace.
"""


class ScanError(Exception):
    """Raised when an input cannot be scanned. The message is user-facing."""


class PhishScanError(ScanError):
    """Raised when a URL or .eml file cannot be analyzed. The message is user-facing."""
