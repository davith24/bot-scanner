"""Application exception hierarchy."""


class AppError(Exception):
    """Base class for expected application errors."""


class ConfigurationError(AppError):
    """Configuration is missing or inconsistent."""


class FileRejectedError(AppError):
    """An upload was refused before scanning. ``code`` is a translation key."""

    def __init__(self, code: str, **params: object) -> None:
        super().__init__(code)
        self.code = code
        self.params = params


class EngineUnavailableError(AppError):
    """A scanning engine cannot be reached."""


class EngineTimeoutError(AppError):
    """A scanning engine exceeded its time budget."""


class EngineProtocolError(AppError):
    """A scanning engine returned something that cannot be interpreted."""


class SandboxError(AppError):
    """An isolated analysis process crashed or returned invalid output."""


class ScanCancelledError(AppError):
    """The user cancelled the scan."""
