"""
Domain exceptions.

Services raise these framework-agnostic errors. The API layer maps them to
HTTP responses in one place (`app.api.errors`), so business logic never
depends on FastAPI.
"""

from typing import Any, List, Optional


class PhantomError(Exception):
    """
    Base class for every expected, user-facing error.

    Attributes:
        code: Stable machine-readable error code.
        message: Human readable explanation.
        details: Optional structured context for clients.
    """

    code = 'error'

    def __init__(self, message: str, details: Optional[Any] = None):
        super().__init__(message)

        self.message = message
        self.details = details


class NotFoundError(PhantomError):
    """
    Raised when a requested resource does not exist.
    """

    code = 'not_found'

    def __init__(self, resource: str, identifier: Any):
        super().__init__(f'{resource} {identifier} was not found')

        self.resource = resource
        self.identifier = identifier


class ConflictError(PhantomError):
    """
    Raised when an operation conflicts with the current state.
    """

    code = 'conflict'


class ScopeViolationError(PhantomError):
    """
    Raised when an action targets a host outside the workspace scope.
    """

    code = 'out_of_scope'

    def __init__(self, host: str, workspace_name: str):
        excluded = '://' in host
        advice   = 'The user can change its rules' if excluded else 'The user can add it'

        super().__init__(f'{host} is outside the scope. {advice}, or turn the scope off, in Overview under Scope')

        self.host = host
        self.workspace_name = workspace_name


class InvalidValueError(PhantomError):
    """
    Raised when a value is well-formed but not acceptable here.
    """

    code = 'invalid_value'


class PayloadTooLargeError(InvalidValueError):
    """
    Raised when content is larger than a size limit or quota allows.
    """

    code = 'too_large'


class InvalidStateError(PhantomError):
    """
    Raised when a lifecycle transition is not allowed.
    """

    code = 'invalid_state'


class SignatureInvalidError(PhantomError):
    """
    Raised when a signature template fails parsing or validation.
    """

    code = 'signature_invalid'

    def __init__(self, errors: List[str]):
        super().__init__('Signature template is invalid', details=errors)

        self.errors = errors


class ServiceUnavailableError(PhantomError):
    """
    Raised when a runtime component (proxy, runner) cannot serve a request.
    """

    code = 'unavailable'


class PermissionDeniedError(PhantomError):
    """
    Raised when the caller's interface or policy does not permit an action.
    """

    code = 'permission_denied'


class EngagementRefusedError(PermissionDeniedError):
    """
    Raised when a workspace's engagement rules refuse active work: active
    testing off, outside the dates or windows, or the daily budget spent
    (`docs/design/engagement-safety.md`).
    """

    code = 'engagement_refused'


class ApprovalRequiredError(PermissionDeniedError):
    """
    Raised when an agent's active testing waits for the user's approval
    (`docs/guides/agent-approvals.md`).
    """

    code = 'approval_required'


class EgressRefusedError(PermissionDeniedError):
    """
    Raised when a provider request would go somewhere the egress guard
    does not allow (`app.core.agents.egress`).
    """

    code = 'egress_refused'


class ProviderFailedError(PhantomError):
    """
    Raised when a model provider refuses or fails a request. `code` is
    one of `auth`, `rate_limit`, `unavailable`, `invalid_model`,
    `context_exceeded`, `interrupted`, `bad_request`.
    """

    code = 'provider_error'

    def __init__(self, message: str, code: str = 'unavailable', details: Optional[Any] = None):
        super().__init__(message, details)

        self.code = code


class UnsupportedProtocolError(PhantomError):
    """
    Raised when a client asks for a protocol version the server does not
    speak; `details.supported` lists the versions it does.
    """

    code = 'unsupported_protocol'


class AuthenticationError(PhantomError):
    """
    Raised when a credential is missing, malformed, unknown, expired or
    revoked. `code` names which, so clients can tell a typo from a
    revocation: `unauthenticated`, `invalid_token`, `token_expired`,
    `token_revoked`.
    """

    code = 'unauthenticated'

    def __init__(self, message: str, code: str = 'unauthenticated', details: Optional[Any] = None):
        super().__init__(message, details)

        self.code = code


class PluginFailedError(PhantomError):
    """
    Raised when a plugin handler fails: an error, a crash, a timeout or a
    reply Phantom refuses (`docs/plugins/security.md`).
    """

    code = 'plugin_failed'
