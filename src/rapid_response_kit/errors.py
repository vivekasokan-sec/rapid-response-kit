"""Errors the CLI maps to exit codes."""


class RrkError(Exception):
    """Base error. Subclasses set exit_code."""

    exit_code = 1


class UsageError(RrkError):
    """The request itself is invalid."""

    exit_code = 2


class SourceError(RrkError):
    """A public source was unreachable or returned data we will not guess through."""

    exit_code = 3


class NotFoundError(RrkError):
    """The CVE is absent from NVD, or NVD has rejected the record."""

    exit_code = 4
