"""Exception hierarchy and process exit codes.

The taxonomy is deliberately small and stable: the CLI maps exceptions to exit
codes, modules convert exceptions into ``ModuleError`` values, and the engine
decides whether a failure is fatal.
"""

from __future__ import annotations

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_SCOPE_DENIED = 3
EXIT_PARTIAL = 4
EXIT_INTERRUPTED = 130


class ReconForgeError(Exception):
    """Base class for every error raised intentionally by ReconForge."""

    code = "reconforge.error"
    exit_code = EXIT_ERROR

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def __str__(self) -> str:
        if self.detail:
            return f"{self.message} ({self.detail})"
        return self.message


class ConfigError(ReconForgeError):
    """Configuration is missing, malformed, or inconsistent."""

    code = "config.invalid"
    exit_code = EXIT_USAGE


class ValidationError(ReconForgeError):
    """Operator input is syntactically or semantically invalid."""

    code = "input.invalid"
    exit_code = EXIT_USAGE


class ScopeError(ReconForgeError):
    """An operation cannot be performed safely within the declared scope."""

    code = "scope.error"
    exit_code = EXIT_SCOPE_DENIED


class AuthorizationRequired(ScopeError):
    """Active work was requested without an explicit authorization confirmation."""

    code = "scope.authorization_required"


class ScopeViolation(ScopeError):
    """A target, redirect, or resolved address falls outside the scope."""

    code = "scope.denied"

    def __init__(
        self,
        message: str,
        *,
        target: str | None = None,
        reason: str | None = None,
        detail: str | None = None,
    ) -> None:
        super().__init__(message, detail=detail)
        self.target = target
        self.reason = reason


class UnresolvableTarget(ScopeError):
    """A hostname could not be resolved, so the request fails closed."""

    code = "scope.unresolvable"


class NetworkError(ReconForgeError):
    """A network operation failed for a reason other than scope."""

    code = "network.error"


class RequestTimeout(NetworkError):
    code = "network.timeout"


class TLSError(NetworkError):
    code = "network.tls"


class ResponseTooLarge(NetworkError):
    """The peer exceeded the configured response size cap."""

    code = "network.response_too_large"


class ProviderError(ReconForgeError):
    """A third-party data provider failed or refused the request."""

    code = "provider.error"


class ProviderRateLimited(ProviderError):
    code = "provider.rate_limited"


class ProviderUnauthorized(ProviderError):
    code = "provider.unauthorized"


class ProviderMalformedResponse(ProviderError):
    code = "provider.malformed_response"


class ToolError(ReconForgeError):
    """An optional external tool failed or is unavailable."""

    code = "tool.error"


class ToolNotFound(ToolError):
    code = "tool.not_found"


class ToolExecutionError(ToolError):
    code = "tool.execution_failed"


class ToolParseError(ToolError):
    code = "tool.parse_failed"


class StorageError(ReconForgeError):
    code = "storage.error"


class MigrationError(StorageError):
    """The database schema cannot be created or upgraded safely."""

    code = "storage.migration_failed"


class WorkspaceError(ReconForgeError):
    """A workspace is missing, invalid, or cannot be changed."""

    code = "workspace.error"


class WorkspaceNotFound(WorkspaceError):
    code = "workspace.not_found"


class WorkspaceExists(WorkspaceError):
    code = "workspace.exists"


class ScanError(ReconForgeError):
    """A scan cannot be created, resumed, or advanced."""

    code = "scan.error"


class ScanNotFound(ScanError):
    code = "scan.not_found"


class ScanStateError(ScanError):
    """The scan is in a state that does not allow the requested action."""

    code = "scan.invalid_state"


class ProfileError(ReconForgeError):
    """A scan profile is unknown, malformed, or above the hard safety caps."""

    code = "profile.invalid"
    exit_code = EXIT_USAGE


class AuditError(ReconForgeError):
    """An audit record could not be written."""

    code = "audit.error"


class ReportError(ReconForgeError):
    """A report could not be built, rendered, written, or compared."""

    code = "report.error"


class PluginError(ReconForgeError):
    code = "plugin.error"


class ScanCancelled(ReconForgeError):
    """The operator interrupted the scan; partial state has been preserved."""

    code = "scan.cancelled"
    exit_code = EXIT_INTERRUPTED


def exit_code_for(error: BaseException) -> int:
    """Return the documented exit code for an exception."""

    if isinstance(error, ReconForgeError):
        return error.exit_code
    return EXIT_ERROR
