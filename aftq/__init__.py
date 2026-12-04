"""AFTQ - analyze a project, plan security measures, apply them reversibly."""

__version__ = "1.0.0"


class AftqError(Exception):
    """User-facing error: the CLI prints it and exits with a non-zero status."""
