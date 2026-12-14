"""Exception hierarchy for apron-auth OAuth operations.

Every error is organized on two axes.
The class says which step failed: the authorization response, the code exchange, a refresh, a revocation,
an identity fetch, or a discovery.
The ``kind`` says what went wrong in a way a caller can act on.
``retryable`` says whether the same request may succeed later, and follows from the kind
unless the class states its own rule.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from apron_auth._error_codes import recognized_error_code

# Well-known OAuth 2.0 error codes (RFC 6749 §5.2 and §4.1.2.1) seen in a token-endpoint
# response and in an authorization response. ``error_code`` is a plain ``str`` because a provider
# may return codes outside this set; these names let callers and this library
# compare against the common values without bare string literals.
INVALID_CLIENT = "invalid_client"
INVALID_GRANT = "invalid_grant"
SERVER_ERROR = "server_error"
TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"
UNAUTHORIZED_CLIENT = "unauthorized_client"


class FailureKind(StrEnum):
    """What went wrong, named by what a caller does about it.

    ``retryable`` is ``True`` for a kind that the same request may get past later.
    Every other kind needs a change: a new credential, a fixed configuration, or a fixed program.
    """

    _retryable: bool

    def __new__(cls, value: str, retryable: bool) -> FailureKind:
        """Create a member that carries whether its failures may pass on retry."""
        member = str.__new__(cls, value)
        member._value_ = value
        member._retryable = retryable
        return member

    @property
    def retryable(self) -> bool:
        """Whether a failure of this kind may pass on retry without any change."""
        return self._retryable

    # This library's caller passed a configuration or an argument that cannot work.
    CONFIGURATION = ("configuration", False)

    # This library refused what the other side sent: a token, a document, or a response that does not validate.
    REFUSED = ("refused", False)

    # The other side refused the request as sent, with a client error status or an OAuth error code.
    REJECTED = ("rejected", False)

    # The other side answered with a server error or a rate limit.
    SERVER_ERROR = ("server_error", True)

    # The request ran out of time.
    TIMEOUT = ("timeout", True)

    # An error this library does not classify, such as a fault in a caller-supplied handler.
    UNEXPECTED = ("unexpected", False)

    # The other side could not be reached: a name lookup, a connection or a transport failure.
    UNREACHABLE = ("unreachable", True)


def _rebuild(cls: type[OAuthError], args: tuple[object, ...], state: dict[str, Any]) -> OAuthError:
    """Rebuild a pickled error without calling its constructor, whose keyword arguments are not in ``args``."""
    error = cls.__new__(cls)
    Exception.__init__(error, *args)
    error.__dict__.update(state)
    return error


class OAuthError(Exception):
    """Base exception for all apron-auth errors.

    ``kind`` says what went wrong and ``retryable`` whether the same request may succeed later.
    A subclass that fails in one way only declares ``default_kind``, and a raise may leave ``kind`` out.
    A subclass that fails in several ways declares none, and a raise should pass ``kind``.
    A raise that passes none gets ``UNEXPECTED``, which is never retryable.
    """

    default_kind: FailureKind | None = None

    def __init__(self, *args: object, kind: FailureKind | None = None) -> None:
        super().__init__(*args)
        if kind is None:
            kind = type(self).default_kind or FailureKind.UNEXPECTED
        if not isinstance(kind, FailureKind):
            msg = f"{type(self).__name__} needs a kind from FailureKind"
            raise TypeError(msg)
        self._kind = kind

    @property
    def kind(self) -> FailureKind:
        """What went wrong, fixed when the error is raised."""
        return self._kind

    def __reduce__(self) -> tuple[Any, ...]:
        """Pickle by class, arguments and attributes, because the constructor arguments are not all in ``args``."""
        return _rebuild, (type(self), self.args, self.__dict__)

    @property
    def retryable(self) -> bool:
        """Whether the same request may succeed later without any change."""
        return self.kind.retryable


# This base precedes the A-Z block below, because Python needs a base defined before its subclasses.
class _CodeCarryingError(OAuthError):
    """An error that reports the code the other side stated for the failure.

    The member a code arrives in admits any printable text of any length, so this class owns the shape
    and no raise decides it. A lowercase identifier is kept, and a value of any other shape, or one
    longer than any code, reports as absent, because it is not comparable against a known code.

    NOTE: The text the other side wrote beside the code is not carried here and is never put in a
    message, because neither its length nor its content is this library's to choose.
    """

    def __init__(self, *args: object, kind: FailureKind | None = None, error_code: str = "") -> None:
        """Record the failure, keeping the error code only where it states one in the shape a code takes."""
        super().__init__(*args, kind=kind)
        self._error_code = recognized_error_code(error_code)

    @property
    def error_code(self) -> str:
        """The code the other side stated for the failure, fixed when the error is raised."""
        return self._error_code


class AuthorizationResponseError(_CodeCarryingError):
    """The authorization response cannot be acted on.

    The server refused the request and said why (RFC 6749 section 4.1.2.1), or answered with neither a
    code nor an error, which RFC 6749 section 4.1.2 does not allow, or stated one parameter more than
    once, which leaves its values in disagreement about one response.
    In every case no code was redeemed, so there is nothing to revoke.
    ``kind`` says what went wrong, and tells a response this library refused from a request the server
    rejected. ``retryable`` is always ``False``: this response states no code, so presenting it again
    can only fail the same way. The recovery is a new authorization request.

    ``error_code`` holds the code RFC 6749 section 4.1.2.1 names, under the rule its base states.
    NOTE: A caller reads the description the server sent off the callback it passed in.
    """

    @property
    def retryable(self) -> bool:
        """Always ``False``. This response is never presented again; the caller starts a new authorization."""
        return False


class ConfigurationError(OAuthError):
    """Provider configuration is invalid or incomplete, or an argument cannot work."""

    default_kind = FailureKind.CONFIGURATION


class IdentityFetchError(_CodeCarryingError):
    """Fetching user identity from the provider failed.

    ``kind`` tells an outage, which may pass, from a refusal, which cannot.
    ``error_code`` holds the code the provider stated, under the rule its base states, and is empty
    where the step that failed read no such member.
    """


class IdentityNotSupportedError(ConfigurationError):
    """No identity handler exists for this provider configuration."""


class IdentityScopeNotGrantedError(IdentityFetchError):
    """The token is known to lack a scope the provider's identity endpoint requires.

    Retrying with the same token cannot succeed.
    The caller must obtain a token that carries the required scope.
    """

    default_kind = FailureKind.REJECTED


class IssuerValidationError(OAuthError):
    """Authorization-response issuer (RFC 9207) did not match the expected issuer.

    Raised when a code exchange is refused because the authorization response's
    ``iss`` parameter is absent where required or names a different authorization
    server than the one the flow was configured for, the signature of an
    authorization-server mix-up.
    """

    default_kind = FailureKind.REFUSED


class McpDiscoveryError(OAuthError):
    """MCP OAuth metadata discovery failed.

    ``retryable`` follows the kind unless a raise states it, because the kind and the retryability of a
    discovery failure are not always decided by the same observation.
    """

    # NOTE: Unpickling bypasses __init__, so an error whose stored state lacks this key still answers.
    _stated_retryable: bool | None = None

    def __init__(self, *args: object, kind: FailureKind | None = None, retryable: bool | None = None) -> None:
        """Record the failure, keeping any retryability stated in place of the kind's."""
        super().__init__(*args, kind=kind)
        if retryable is not None and not isinstance(retryable, bool):
            msg = f"{type(self).__name__} needs a retryable of True or False"
            raise TypeError(msg)
        self._stated_retryable = retryable

    @property
    def retryable(self) -> bool:
        """Whether discovery may succeed later without any change, fixed when the error is raised."""
        if self._stated_retryable is None:
            return self.kind.retryable
        return self._stated_retryable


class McpRegistrationError(OAuthError):
    """MCP OAuth dynamic client registration failed."""


class OidcDiscoveryError(OAuthError):
    """Reading an OpenID provider's configuration document failed.

    It is raised when a URL is refused, or the document cannot be fetched or parsed.
    It is also raised when the document names no URL this library will use for a required member,
    or names another issuer.
    An issuer mismatch is a refusal, not a transport failure.
    OpenID Connect Discovery 1.0 section 4.3 requires the document to name the issuer it was fetched for.
    """


class RevocationError(_CodeCarryingError):
    """Token revocation failed at the provider.

    ``error_code`` holds the code the provider stated for the failure, under the rule its base states.
    """


class StateError(OAuthError):
    """The OAuth state from a callback is missing, invalid, expired, already consumed, or not the pending state's."""

    default_kind = FailureKind.REFUSED


class TokenEndpointError(_CodeCarryingError):
    """A token-endpoint request failed. Base of the exchange and refresh errors, never raised itself.

    ``error_code`` holds the code RFC 6749 section 5.2 names, under the rule its base states.
    """


# NonceValidationError and TokenExpiredError follow their base classes instead of A-Z order, because Python needs
# the base defined first. TokenValidationReason precedes the error whose constructor requires it.
class TokenExchangeError(TokenEndpointError):
    """Authorization code exchange failed: the token endpoint refused the code, or this client refused its response.

    ``kind`` says what went wrong. ``retryable`` is always ``False``, because an authorization code is single-use:
    a request that timed out may have consumed it, and RFC 6749 section 4.1.2 lets the server revoke every token
    issued on a code that is presented twice. The recovery is a new authorization request.
    """

    @property
    def retryable(self) -> bool:
        """Always ``False``. The same exchange is never repeated; the caller starts a new authorization."""
        return False


class IdTokenValidationError(TokenExchangeError):
    """The ID token of a code exchange is not shown to be issued to this client for the request it answers.

    The token may be unreadable, name another audience or authorized party, have expired, or name another issuer.
    """

    default_kind = FailureKind.REFUSED


class NonceValidationError(IdTokenValidationError):
    """A code exchange is not shown to answer the authorization request whose nonce it should carry.

    The response may carry no ID token, or one with no nonce or a different one.
    The token response may answer an authorization request this client did not start.
    """


class TokenRefreshError(TokenEndpointError):
    """Token refresh failed.

    ``retryable`` tells an outage or a rate limit from a dead grant or a client fault.
    Read ``error_code`` to tell a dead grant (``invalid_grant``) from a client or configuration problem.

    NOTE: A provider that rotates refresh tokens may have consumed the token before an outage was reported.
    A retry that then fails with ``invalid_grant`` needs a new sign-in, not another retry.
    """


class TokenValidationReason(StrEnum):
    """Why a signed token was refused, for a caller that counts or branches on refusals without reading text."""

    # The token names an audience other than the one the recipient answers to.
    AUDIENCE = "audience"
    # A claim is missing, has the wrong type, or does not validate.
    CLAIMS = "claims"
    # The token verified but its expiry has passed.
    EXPIRED = "expired"
    # The token is not a signed token, or its header or claims cannot be read.
    MALFORMED = "malformed"
    # No published key verifies the signature.
    SIGNATURE = "signature"
    # The token names an issuer the recipient does not trust.
    UNKNOWN_ISSUER = "unknown_issuer"
    # The token names a key the issuer does not publish.
    UNKNOWN_KEY = "unknown_key"
    # The token uses an algorithm or a header parameter this library does not accept.
    UNSUPPORTED = "unsupported"


class TokenValidationError(IdentityFetchError):
    """A signed token was refused: it is malformed, no published key verifies it, or its claims do not validate.

    Retrying the same token cannot succeed, so ``kind`` is always ``REFUSED``, and ``reason`` says why.
    A failure to fetch the issuer's signing keys is not a refusal, and raises the base class instead.
    """

    default_kind = FailureKind.REFUSED

    def __init__(self, *args: object, reason: TokenValidationReason) -> None:
        super().__init__(*args)
        if not isinstance(reason, TokenValidationReason):
            msg = f"{type(self).__name__} needs a reason from TokenValidationReason"
            raise TypeError(msg)
        self._reason = reason

    @property
    def reason(self) -> TokenValidationReason:
        """Why the token was refused, fixed when the error is raised."""
        return self._reason


class TokenExpiredError(TokenValidationError):
    """A signed token verified but has expired, so the caller must obtain a fresh one."""

    def __init__(self, *args: object) -> None:
        super().__init__(*args, reason=TokenValidationReason.EXPIRED)
