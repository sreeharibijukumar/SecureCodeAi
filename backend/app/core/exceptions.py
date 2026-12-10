from __future__ import annotations


class AppError(Exception):
    """Base class for errors that should be shown to the API client."""

    status_code = 400

    def __init__(self, message: str, *, status_code: int | None = None):
        super().__init__(message)
        self.message = message
        if status_code is not None:
            self.status_code = status_code


class IngestionError(AppError):
    """Raised when uploaded or fetched source cannot be accepted."""

    status_code = 400

class PayloadTooLargeError(IngestionError):
    status_code = 413

class NotFoundError(AppError):
    status_code = 404

class ConflictError(AppError):
    status_code = 409


class ProviderError(Exception):
    """An AI provider call failed (network, quota, malformed response ...)."""


class ProviderUnavailableError(ProviderError):
    """The provider is not configured, unreachable or out of quota."""