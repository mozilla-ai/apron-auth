"""OAuth 2.0 client for authorization code flows."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import secrets
import time
from collections.abc import Awaitable, Callable, Sequence
from functools import cached_property, partial
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, NamedTuple, assert_never
from urllib.parse import urlencode, urlparse, urlunparse

import httpx
from pydantic import SecretStr

from apron_auth._authorization_params import authorization_query, scope_param, sent_scope_words
from apron_auth._clock import CLOCK_SKEW_SECONDS, PendingAgeRefusalReason, pending_age_refusal
from apron_auth._credentials import refuse_plain_text
from apron_auth._discovery import NoTransportError, chosen_transport
from apron_auth._error_codes import recognized_error_code
from apron_auth._http_errors import http_failure, response_failure, status_failure
from apron_auth._json_body import decode_json_body
from apron_auth._jwt import unverified_claims
from apron_auth._limits import BoundedResponse, httpx_timeout, streamed, within_request_limit
from apron_auth._numbers import finite_number
from apron_auth._urls import AuthorityCredential, authority_credential, uses_allowed_transport
from apron_auth.errors import (
    SERVER_ERROR,
    TEMPORARILY_UNAVAILABLE,
    AuthorizationResponseError,
    ConfigurationError,
    FailureKind,
    IdentityFetchError,
    IdentityNotSupportedError,
    IdTokenValidationError,
    NonceValidationError,
    OAuthError,
    RevocationError,
    StateError,
    TokenExchangeError,
    TokenRefreshError,
)
from apron_auth.models import (
    ID_TOKEN_MEMBER,
    AuthorizationCallback,
    BrowserBoundAuthorization,
    FreshTokenSet,
    IdentityMaterial,
    OAuthPendingState,
    SecretToken,
    TokenEndpointAuthMethod,
    UrlField,
    UserToken,
)
from apron_auth.pkce import generate_code_challenge, generate_code_verifier
from apron_auth.providers import identity_handler_for, revocation_handler_for
from apron_auth.providers._revocation import StandardRevocationHandler

if TYPE_CHECKING:
    from collections.abc import Mapping

    from apron_auth.models import IdentityProfile, ProviderConfig
    from apron_auth.protocols import IdentityHandler, RevocationHandler, StateStore, TransportFactory

logger = logging.getLogger(__name__)

# The refusal of a token-endpoint response carrying no access token, which RFC 6749 section 5.1 requires.
_NO_ACCESS_TOKEN_REFUSAL = "token response states no access token"

# The pending state a callback's state belongs to, which each client answers from wherever it keeps one.
_PendingStateLookup = Callable[[str], Awaitable[OAuthPendingState]]

# The grant fields of a token request that hold a secret.
_SENT_SECRET_FIELDS = ("code", "code_verifier", "refresh_token")

# The headers every token request sends, beside the ones its client authentication adds.
# NOTE: An endpoint may answer a form-encoded body where the request asks for no JSON.
_TOKEN_REQUEST_HEADERS = MappingProxyType({"Accept": "application/json"})

# The number fields a token-endpoint response states: a Unix timestamp and a lifetime in seconds.
_TOKEN_SET_NUMBERS = ("expires_at", "expires_in")

# The string fields a token-endpoint response states, beside the access token.
_TOKEN_SET_STRINGS = ("refresh_token", "scope", "token_type")

# The fields above that name a credential, which is what decides whether one is wrapped as it is read.
# The access token is not here, because it has a read of its own that always wraps.
_TOKEN_SET_CREDENTIALS = frozenset({"refresh_token"})

# The string members of a nested user token, each mapped to the UserToken field that states it.
# NOTE: It decides which member of a response becomes a named credential, so it is read-only.
_USER_TOKEN_STRINGS = MappingProxyType(
    {"id": "user_id", "refresh_token": "refresh_token", "scope": "scope", "token_type": "token_type"}
)


class _ClientAuthentication(NamedTuple):
    """How a token request presents its client credentials: the headers to send, and the fields to add."""

    headers: dict[str, str]
    form: dict[str, str]


class _StatedOAuthError(Exception):
    """Internal signal that a token-endpoint response states an OAuth error, whatever its status."""


class _TokenEndpointError(Exception):
    """Internal exception owning the OAuth error code from the token endpoint and the body it refused.

    NOTE: ``refused_response`` can hold live tokens, so this error must not be chained onto an error
    that reaches a caller.
    """

    def __init__(
        self,
        message: str,
        kind: FailureKind,
        error_code: str = "",
        *,
        refused_response: dict[str, Any] | None = None,
    ) -> None:
        """Create the error.

        Args:
            message: Human-readable description of the failure.
            kind: What went wrong.
            error_code: The OAuth error code from the token endpoint when
                one is available, else an empty string.
            refused_response: The body of a refused response that may carry tokens the endpoint
                issued, or ``None`` where no body named any.
        """
        super().__init__(message)
        self.kind = kind
        self.error_code = error_code
        self.refused_response = refused_response


class _UnreadableBodyError(Exception):
    """Internal signal that a token-endpoint response states no JSON object to read."""


def _audience_names(audience: object) -> set[str] | None:
    """Return the names an ``aud`` claim lists, or ``None`` when it is not a name or a list of names.

    The members are checked before they are collected, because a member that is not a name may not be hashable.
    """
    if isinstance(audience, str):
        return {audience}
    if isinstance(audience, list) and all(isinstance(name, str) for name in audience):
        return set(audience)
    return None


async def _cancel_and_wait(tasks: Sequence[asyncio.Task[None]]) -> None:
    """Cancel the tasks that are still running, and wait for every task to finish.

    NOTE: The wait is cancelable. A cancellation delivered during it raises out of this call, with every
    task cancel-requested and some of them possibly unfinished, so work one started can outlive the call.
    Shielding the wait does not change that, because the outer await still raises. Holding the call open
    until the tasks finish means suppressing the cancellation and waiting again, which is unbounded.

    Args:
        tasks: The tasks to cancel and wait for.
    """
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.wait(tasks)


def _check_claims(claims: Mapping[str, Any], *, client_id: str, issuer: str | None) -> None:
    """Refuse ID token claims that were not issued to this client, or that are no longer valid.

    The checks follow OpenID Connect Core section 3.1.3.7: the issuer must match when one is known,
    the audience must name this client and no other party unless this client is the authorized party,
    and the expiry must lie ahead, within the allowed clock skew.

    Args:
        claims: The ID token's claims.
        client_id: This client's identifier.
        issuer: The issuer the token must name, or ``None`` when no issuer is known.

    Raises:
        IdTokenValidationError: If the claims name another issuer, audience or authorized party,
            the audience is not a name or a list of names, or the expiry is absent, not a number, or in the past.
    """
    if issuer is not None and claims.get("iss") != issuer:
        msg = "ID token issuer does not match the configured issuer"
        raise IdTokenValidationError(msg)
    audiences = _audience_names(claims.get("aud"))
    if audiences is None:
        msg = "ID token audience is not a name or a list of names"
        raise IdTokenValidationError(msg)
    if not audiences:
        msg = "ID token names no audience"
        raise IdTokenValidationError(msg)
    if client_id not in audiences:
        msg = "ID token audience does not include this client"
        raise IdTokenValidationError(msg)
    authorized_party = claims.get("azp")
    if len(audiences) > 1 and authorized_party is None:
        msg = "ID token names several audiences without an authorized party"
        raise IdTokenValidationError(msg)
    if authorized_party is not None and authorized_party != client_id:
        msg = "ID token authorized party is not this client"
        raise IdTokenValidationError(msg)
    expiry = finite_number(claims.get("exp"))
    if expiry is None or expiry + CLOCK_SKEW_SECONDS < time.time():
        msg = "ID token has expired or carries no usable expiry"
        raise IdTokenValidationError(msg)


def _stated_id_token(response: Mapping[str, Any]) -> Any:
    """Return the ID token a token-endpoint response states, wrapped as it is read.

    The wrapping happens here rather than where the token is checked, because a frame that can
    refuse the response must hold no credential as a plain string. This frame refuses nothing, so it
    reaches no traceback.

    Args:
        response: The token-endpoint response to read.

    Returns:
        The ID token wrapped, or what the response stated where that is no string.
    """
    stated = response.get(ID_TOKEN_MEMBER)
    return SecretToken(stated) if isinstance(stated, str) else stated


def _check_id_token(id_token: object, nonce: str | None, *, client_id: str, issuer: str | None) -> None:
    """Refuse a token response whose ID token was not issued to this client for the request it answers.

    Every ID token the response carries has its claims checked. The nonce is checked only when the
    authorization request sent one, which is the OpenID case, and then the ID token is required.

    NOTE: The ID token's signature is not checked, which OpenID Connect Core section 3.1.3.7 allows
    only for a token received from the token endpoint over TLS, so the configured token endpoint must use it.

    Args:
        id_token: The token response's ID token, wrapped, or ``None`` when it states none.
        nonce: The nonce the authorization request sent, or ``None`` when it sent none.
        client_id: This client's identifier.
        issuer: The issuer the token must name, or ``None`` when no issuer is known.

    Raises:
        IdTokenValidationError: If the ID token cannot be read, names another issuer, audience or
            authorized party, or has expired.
        NonceValidationError: If a nonce was sent and the response carries no ID token,
            or an ID token that does not carry that nonce.
    """
    if id_token is None:
        if not nonce:
            return
        # OpenID Connect Core section 3.1.3.3 requires an ID token, and without one no nonce is checked.
        msg = "Token response carries no ID token for the OpenID request"
        raise NonceValidationError(msg)
    claims = _id_token_claims(id_token)
    _check_claims(claims, client_id=client_id, issuer=issuer)
    if nonce:
        _check_nonce(claims, nonce)


def _check_nonce(claims: Mapping[str, Any], nonce: str) -> None:
    """Refuse ID token claims that do not carry the nonce sent with the authorization request.

    Args:
        claims: The ID token's claims.
        nonce: The nonce sent with the authorization request.

    Raises:
        NonceValidationError: If the claims carry no nonce, or a different one.
    """
    claim = claims.get("nonce")
    if claim is None:
        msg = "ID token carries no nonce for the authorization request"
        raise NonceValidationError(msg)
    if not isinstance(claim, str) or not _same_secret(claim, nonce):
        msg = "ID token nonce does not match the authorization request"
        raise NonceValidationError(msg)


def _check_pending_age(pending: OAuthPendingState, *, max_age: float) -> None:
    """Refuse a pending authorization request whose creation time is not current against the system clock.

    Args:
        pending: The pending authorization request to check.
        max_age: The age, in seconds, past which a pending authorization request is refused.
            It must be a positive number of seconds that can be subtracted from a clock reading.

    Raises:
        StateError: If the creation time fails any of the clock conditions for a pending request,
            worded for the condition it fails.
    """
    refusal = pending_age_refusal(pending.created_at, max_age=max_age)
    match refusal:
        case None:
            return
        case PendingAgeRefusalReason.AHEAD_OF_CLOCK:
            msg = "Pending authorization request was created ahead of this clock"
        case PendingAgeRefusalReason.TOO_OLD:
            msg = "Pending authorization request is older than the maximum age"
        case PendingAgeRefusalReason.UNUSABLE:
            msg = "Pending authorization request carries no usable creation time"
        case _:
            assert_never(refusal)
    raise StateError(msg)


def _check_pending_openid(pending: OAuthPendingState) -> None:
    """Refuse a pending authorization request whose nonce does not state what its request asked for.

    A request that asked for the ``openid`` scope sent a nonce, and no other request sent one, so a
    request stating one without the other states nothing the nonce rule can be held to.

    NOTE: Validation refuses such a request, so only construction without it produces one.

    Args:
        pending: The pending authorization request to check.

    Raises:
        StateError: If an OpenID request states no nonce, or another request states one.
    """
    if pending.openid_requested and not pending.nonce:
        msg = "Pending authorization request asked for OpenID and states no nonce"
        raise StateError(msg)
    if not pending.openid_requested and pending.nonce:
        msg = "Pending authorization request states a nonce its request did not ask for"
        raise StateError(msg)


def _client_authentication(config: ProviderConfig) -> _ClientAuthentication:
    """Return how a token request presents the client credentials the method in ``config`` names.

    NOTE: Each credential is sent as configured. RFC 6749 section 2.3.1 asks for form encoding before
    the Basic credentials are encoded, which an endpoint reading the secret verbatim then refuses.

    Args:
        config: The provider configuration, whose token-endpoint authentication method decides where
            the credentials go.

    Returns:
        The headers the request sends, and the form fields it adds to the grant's own.
    """
    client_id = config.client_id
    secret = config.client_secret.get_secret_value() if config.client_secret is not None else ""
    match config.token_endpoint_auth_method:
        case TokenEndpointAuthMethod.CLIENT_SECRET_BASIC:
            credentials = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
            return _ClientAuthentication(headers={"Authorization": f"Basic {credentials}"}, form={})
        case TokenEndpointAuthMethod.CLIENT_SECRET_POST:
            return _ClientAuthentication(headers={}, form={"client_id": client_id, "client_secret": secret})
        case TokenEndpointAuthMethod.NONE:
            return _ClientAuthentication(headers={}, form={"client_id": client_id})
        case _:
            assert_never(config.token_endpoint_auth_method)


def _expires_at(token: Mapping[str, Any]) -> float | None:
    """Return the absolute expiry a token states, derived from its lifetime where it states no expiry.

    Args:
        token: A token-endpoint response, or a member of one that carries a token of its own.

    Returns:
        The expiry as a Unix timestamp, or ``None`` where the token states neither an expiry nor a
        lifetime as a finite number.
    """
    expires_at = finite_number(token.get("expires_at"))
    expires_in = finite_number(token.get("expires_in"))
    if expires_at is None and expires_in is not None:
        return time.time() + expires_in
    return expires_at


def _id_token_claims(id_token: object) -> dict[str, Any]:
    """Return the claims of an ID token from a token response, without checking its signature.

    Args:
        id_token: The token response's ID token, wrapped so this frame states it to no error reporter.

    Returns:
        The token's claims.

    Raises:
        IdTokenValidationError: If the ID token is not a wrapped string, or cannot be read.
    """
    msg = "ID token could not be read"
    if not isinstance(id_token, SecretToken):
        raise IdTokenValidationError(msg)
    try:
        return unverified_claims(id_token)
    except ValueError:
        pass
    # NOTE: This raise stays outside the except block, so the error does not chain the decoder's error.
    raise IdTokenValidationError(msg)


async def _kept_pending_state(pending_state: OAuthPendingState, state: str) -> OAuthPendingState:
    """Return a caller's own pending state, refusing a callback state that is not the one it was issued for.

    Args:
        pending_state: The pending state the caller kept from the authorization request.
        state: The ``state`` the callback carried.

    Returns:
        The given pending state.

    Raises:
        StateError: If ``state`` is not the pending state's own.
    """
    if not _same_secret(state, pending_state.state):
        msg = "OAuth state does not match the pending authorization request"
        raise StateError(msg)
    return pending_state


def _nested_user_token(extras: Mapping[str, Any]) -> tuple[str, UserToken] | None:
    """Return the member of a token response that nests a user token, with the token it carries.

    Args:
        extras: The response's members that no named field of a token set reads.

    Returns:
        The member's name and its token. ``None`` where no member nests a token, and where more than
        one does, because the response then states no single person to read one for.
    """
    nested = [
        (member, token)
        for member, value in extras.items()
        if isinstance(value, dict) and (token := _user_token(value)) is not None
    ]
    return nested[0] if len(nested) == 1 else None


def _object_body(answer: BoundedResponse | None) -> dict[str, Any] | None:
    """Return the JSON object a token-endpoint response states.

    Args:
        answer: The response the endpoint sent and the body it stated, or ``None`` where none arrived.

    Returns:
        The body, or ``None`` where it states no object and so names no token.
    """
    if answer is None:
        return None
    try:
        body = decode_json_body(answer.body)
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _read_task_exception(task: asyncio.Task[None]) -> None:
    """Mark a finished task's exception as retrieved, so asyncio never logs it with its text.

    Args:
        task: The finished task.
    """
    if not task.cancelled():
        task.exception()


def _revocable_tokens(token: Mapping[str, Any], *, label_prefix: str = "") -> list[tuple[str, SecretToken]]:
    """Return the tokens a token-endpoint response or one of its members carries.

    Each token is wrapped as it is read, so no frame it is carried through states it.

    Args:
        token: A token-endpoint response, or a member of one that carries a token of its own.
        label_prefix: A word placed before each label, to tell one member's tokens from another's.

    Returns:
        Each token with the kind a log line names it by, the refresh token first.
    """
    return [
        (f"{label_prefix}{label}", SecretToken(value))
        for field, label in (("refresh_token", "refresh token"), ("access_token", "access token"))
        if isinstance(value := token.get(field), str) and value
    ]


def _sent_form(*fields: Mapping[str, str | SecretStr]) -> dict[str, str]:
    """Return the form a token request sends, with every credential unwrapped for the wire.

    NOTE: The result states every credential the request carries, so it belongs only in a frame
    that raises nothing. A frame that can raise must hold the fields wrapped instead.

    Args:
        *fields: The field mappings to merge, each later one taking precedence.

    Returns:
        The merged form, as the wire states it.
    """
    return {
        name: value.get_secret_value() if isinstance(value, SecretStr) else value
        for part in fields
        for name, value in part.items()
    }


def _stated_token_field(field: str, value: str) -> str | SecretToken:
    """Return a string field of a token response, wrapped where that field names a credential.

    Which fields name one is stated once, so a field added to the model and to the parse cannot
    travel plain because one of the two reads of it was missed.

    Args:
        field: The model field the value was read onto.
        value: The value the response stated.

    Returns:
        The value, wrapped where the field names a credential.
    """
    return SecretToken(value) if field in _TOKEN_SET_CREDENTIALS else value


def _same_secret(given: str, expected: str) -> bool:
    """Return whether two secret strings are equal, in time that does not depend on where they differ.

    Any two strings compare without raising, including ones that are not valid UTF-8 text.

    Args:
        given: The value received from outside.
        expected: The value this client issued.

    Returns:
        ``True`` when the strings are equal.
    """
    return hmac.compare_digest(given.encode("utf-8", "surrogatepass"), expected.encode("utf-8", "surrogatepass"))


def _state_for_browser_token(browser_token: SecretToken) -> str:
    """Return the ``state`` an authorization request sends for a browser token.

    The digest reveals nothing the token can be recovered from, so a request may send it to the
    authorization server while the token stays with the browser the request was built for.

    Args:
        browser_token: The token minted for the browser the authorization request is built for,
            wrapped so this frame states it to no error reporter.

    Returns:
        The state, as hexadecimal digits.
    """
    return hashlib.sha256(browser_token.get_secret_value().encode("utf-8", "surrogatepass")).hexdigest()


def _stated_error_member(answer: BoundedResponse | None) -> object:
    """Return the ``error`` member of a token-endpoint response, as it arrived.

    Args:
        answer: The response the endpoint sent and the body it stated, or ``None`` where none arrived.

    Returns:
        The member, or an empty string when the response carries no JSON object or no such member.
    """
    body = _object_body(answer)
    return body.get("error", "") if body is not None else ""


def _states_an_access_token(response: Mapping[str, Any]) -> bool:
    """Report whether a token-endpoint response carries the access token RFC 6749 section 5.1 requires.

    Args:
        response: The token-endpoint response to read.

    Returns:
        Whether the response states a non-empty access token.
    """
    return isinstance(access_token := response.get("access_token"), str) and bool(access_token)


def _usable_state(state: str | None) -> str:
    """Return the state a callback carried, refusing a response that carries none to match against.

    Args:
        state: The ``state`` the callback carried.

    Returns:
        The state.

    Raises:
        StateError: If the callback carried no state, or an empty one.
    """
    if not isinstance(state, str) or not state:
        msg = "OAuth callback carried no usable state"
        raise StateError(msg)
    return state


def _user_token(nested: Mapping[str, Any]) -> UserToken | None:
    """Return the user token a nested member of a token response carries.

    Args:
        nested: The member the provider issues the authorizing person's token in.

    Returns:
        The token, or ``None`` where the member states no access token.
    """
    access_token = nested.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        return None
    # A member is read onto its field only where it holds what that field states. One of any other
    # type is carried as it arrived, because the token beside it is usable either way and a refusal
    # here would lose a token the response issued.
    named: dict[str, Any] = {"access_token": SecretToken(access_token)}
    extras: dict[str, Any] = {}
    for member, value in nested.items():
        if member == "access_token":
            continue
        field = _USER_TOKEN_STRINGS.get(member)
        lifetime = finite_number(value) if member in {"expires_at", "expires_in"} else None
        if field is not None and isinstance(value, str):
            named[field] = _stated_token_field(field, value)
        elif member == "expires_in" and lifetime is not None:
            named["expires_in"] = int(lifetime)
        elif member == "expires_at" and lifetime is not None:
            named["expires_at"] = lifetime
        else:
            extras[member] = value
    named["expires_at"] = _expires_at(named)
    return UserToken(**named, extras=extras)


class _OAuthClientBase:
    """Everything an OAuth 2.0 authorization code client does apart from where the pending state is kept.

    Each client states its own authorization request and code exchange, because where the pending state
    is kept decides the shape of both.

    NOTE: Callers must not use one client from event loops in several threads at once,
    because the identity handler it builds may keep caches that are not thread-safe.
    """

    DEFAULT_RETRYABLE_ERROR_CODES = frozenset({SERVER_ERROR, TEMPORARILY_UNAVAILABLE})

    def __init__(
        self,
        config: ProviderConfig,
        *,
        revocation_handler: RevocationHandler | None = None,
        identity_handler: IdentityHandler | None = None,
        retryable_error_codes: set[str] | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> None:
        """Create an OAuth client.

        Args:
            config: Provider endpoints, credentials, and behavior.
            revocation_handler: Optional provider-specific token revocation.
            identity_handler: Optional provider-specific identity fetcher.
            retryable_error_codes: Additional OAuth error codes that name an outage rather than a fault
                in the request as sent. They merge with, rather than replace,
                ``DEFAULT_RETRYABLE_ERROR_CODES``, and every other code is a rejection of the request.
                They decide the kind of a token-endpoint failure, where they also decide whether the
                same request may be sent again, and the kind of an authorization response, where no
                code is ever presented again whatever the kind says.
            transport_factory: Optional factory returning an httpx transport for
                a URL, used for token-endpoint requests. Lets the caller control
                the outbound connection (e.g. pin DNS to validated public IPs)
                when the token endpoint comes from untrusted discovery.
        """
        self._config = config
        self._revocation_handler = revocation_handler
        self._identity_handler = identity_handler
        self._retryable_error_codes = self.DEFAULT_RETRYABLE_ERROR_CODES | (retryable_error_codes or set())
        self._transport_factory = transport_factory

    def _authorization_request(
        self,
        state: str,
        redirect_uri: str | None,
        context: dict[str, Any] | None,
    ) -> tuple[str, OAuthPendingState]:
        """Build an authorization URL with state, optional PKCE, and a nonce when the request asks for ``openid``.

        Args:
            state: The ``state`` the request sends, which the authorization response returns unchanged.
            redirect_uri: Override the redirect URI from ``ProviderConfig``.
            context: Opaque caller context attached to the pending state.

        Returns:
            A tuple of the authorization URL and the pending state it was built with.

        Raises:
            ConfigurationError: If no redirect URI is available, or the one in force carries userinfo
                or cannot be read.
                It is also raised when the URI states no ``https`` and names no loopback host, unless
                the config accepts plain HTTP for its redirect URI, or when it carries a fragment,
                which RFC 6749 section 3.1.2 forbids on a redirection endpoint URI.
        """
        effective_redirect_uri = redirect_uri or self._config.redirect_uri
        if not effective_redirect_uri:
            msg = "redirect_uri must be provided either in the method call or in ProviderConfig"
            raise ConfigurationError(msg)
        credential = authority_credential(effective_redirect_uri)
        match credential:
            case AuthorityCredential.ABSENT:
                pass
            case AuthorityCredential.MALFORMED:
                msg = "redirect_uri is malformed"
                raise ConfigurationError(msg)
            case AuthorityCredential.PRESENT:
                msg = "redirect_uri must not carry userinfo"
                raise ConfigurationError(msg)
            case _:
                assert_never(credential)
        if not uses_allowed_transport(
            effective_redirect_uri,
            plain_http_allowed=UrlField.REDIRECT_URI in self._config.allow_insecure_http_for,
        ):
            msg = "redirect_uri must use https, or http on a loopback host"
            raise ConfigurationError(msg)

        code_verifier = None

        params: dict[str, str] = {
            "client_id": self._config.client_id,
            "response_type": "code",
            "redirect_uri": effective_redirect_uri,
            "state": state,
        }

        params.update(self._scope_params())

        if self._config.use_pkce:
            code_verifier = generate_code_verifier()
            params["code_challenge"] = generate_code_challenge(code_verifier)
            params["code_challenge_method"] = "S256"

        query = self._authorization_query(params)

        # The nonce is set on the built query, because the decision depends on its final scope
        # and extra_params must not be able to replace it.
        nonce = None
        openid_requested = self._sends_openid(query)
        if openid_requested:
            nonce = secrets.token_urlsafe(32)
            query["nonce"] = nonce

        parsed = urlparse(self._config.authorize_url)
        url = urlunparse(parsed._replace(query=urlencode(query, doseq=True)))

        pending_state = OAuthPendingState(
            state=state,
            redirect_uri=effective_redirect_uri,
            code_verifier=code_verifier,
            nonce=nonce,
            openid_requested=openid_requested,
            created_at=time.time(),
            context=context or {},
        )

        return url, pending_state

    def _code_to_redeem(self, callback: AuthorizationCallback) -> SecretToken:
        """Return the authorization code to redeem, refusing a response that states none.

        Args:
            callback: The authorization response returned to the redirect URI.

        Returns:
            The code, wrapped so this frame states it to no error reporter.

        Raises:
            AuthorizationResponseError: If the response states no code, or states both a code and an
                error. Its kind tells a response this library refused from a request the server
                rejected. The message states nothing the server sent, because the server chose that text.
                NOTE: No state has been matched when this is raised, so nothing has authenticated the
                response. Whoever reaches the redirect URI chooses the kind and the error code, and
                neither is evidence that the condition it names happened.
        """
        code = callback.code if callback.code else None
        if code is not None and callback.error:
            # NOTE: RFC 6749 section 4.1.2 states one or the other, so a response stating both says
            # two things at once and nothing here may choose between them.
            msg = "the authorization response states both a code and an error"
            raise AuthorizationResponseError(msg, kind=FailureKind.REFUSED)
        if code is not None:
            return code
        if not callback.error:
            msg = "the authorization response states neither a code nor an error"
            raise AuthorizationResponseError(msg, kind=FailureKind.REFUSED)
        error_code = recognized_error_code(callback.error)
        kind = FailureKind.SERVER_ERROR if error_code in self._retryable_error_codes else FailureKind.REJECTED
        msg = "the authorization server refused the authorization request"
        raise AuthorizationResponseError(msg, kind=kind, error_code=error_code)

    async def _redeem(
        self,
        callback: AuthorizationCallback,
        pending_state_for: _PendingStateLookup,
    ) -> FreshTokenSet:
        """Redeem an authorization response for tokens, against the pending state the lookup answers with.

        The order of the checks is itself a rule. A response that states no code is refused before the
        lookup runs, and the issuer is validated before it runs, so neither a forged error response nor a
        mix-up attempt reaches the pending state.

        Args:
            callback: The authorization response returned to the redirect URI.
            pending_state_for: The lookup of the pending state the callback's state belongs to.

        Returns:
            The exchanged token set, carrying any caller context the pending state held.

        Raises:
            StateError: If the callback carried no usable state. Every other failure is raised by the
                lookup, by the age rule, or by the token request.
        """
        code = self._code_to_redeem(callback)
        self._config.validate_issuer(callback.iss)
        pending = await pending_state_for(_usable_state(callback.state))
        return await self._redeem_against(code, pending)

    async def _redeem_against(self, code: SecretToken, pending: OAuthPendingState) -> FreshTokenSet:
        """Redeem an authorization code against the pending state of the request it answers.

        Args:
            code: The authorization code to redeem, wrapped so this frame states it to no error reporter.
            pending: The pending state the authorization request was built with.

        Returns:
            The exchanged token set, carrying any caller context the pending state held.

        Raises:
            NonceValidationError: If the request sent a nonce and the response carries no ID token,
                or an ID token that does not carry that nonce.
            StateError: If the pending state is older than ``max_pending_age_seconds``,
                carries no usable creation time,
                or was created further ahead of this client's clock than the allowed difference,
                or states a nonce its request did not ask for, or asked for OpenID and states none.
            TokenExchangeError: If the token endpoint rejects the exchange, or its response states no access token.
        """
        _check_pending_age(pending, max_age=self._config.max_pending_age_seconds)
        _check_pending_openid(pending)

        data: dict[str, str | SecretStr] = {"grant_type": "authorization_code", "code": code}
        if pending.redirect_uri:
            data["redirect_uri"] = pending.redirect_uri
        if pending.code_verifier:
            data["code_verifier"] = pending.code_verifier
        if self._config.resource is not None:
            data["resource"] = self._config.resource

        try:
            response = await self._token_request(data)
        except _TokenEndpointError as exc:
            failure = (str(exc), exc.kind, exc.error_code, exc.refused_response)
        else:
            failure = None
        if failure is not None:
            # NOTE: This raise stays outside the except block and chains nothing, because the internal error's
            # traceback holds the request frame, whose locals carry the grant and the client secret.
            message, kind, error_code, refused = failure
            if refused is not None:
                # The response issued these tokens to this exchange, so nothing else holds them.
                await self._revoke_refused_tokens(refused)
            raise TokenExchangeError(message, kind=kind, error_code=error_code)
        try:
            _check_id_token(
                _stated_id_token(response), pending.nonce, client_id=self._config.client_id, issuer=self._config.issuer
            )
        except IdTokenValidationError:
            # NOTE: A response whose ID token fails a check may answer a request the client never made.
            await self._revoke_refused_tokens(response)
            raise
        if not _states_an_access_token(response):
            # The response issued these tokens to this exchange, so nothing else holds them.
            await self._revoke_refused_tokens(response)
            raise TokenExchangeError(_NO_ACCESS_TOKEN_REFUSAL, kind=FailureKind.REFUSED)
        return self._parse_token_response(response, context=pending.context)

    async def _revoke_refused_tokens(self, response: dict[str, Any], *, keep: SecretToken | None = None) -> None:
        """Revoke the tokens of a refused token response, where the provider supports revocation.

        Revocation is best effort, and a revocation unfinished at a fixed time limit is canceled.
        Every token the response carries is revoked at once, including one a provider issues inside a
        member of its own.
        A token given as ``keep`` is left alone, for a caller that still holds it and can still use it.
        Each revocation that fails, is canceled on its own, or is unfinished at the limit is logged.
        A log line names the token kind and the host, never error text.
        The error of a revocation unfinished at the limit is not raised.
        If the caller is canceled, the revocations are canceled with it, and nothing is logged.

        NOTE: A revocation handler that ignores cancellation can delay the refusal without bound.

        Args:
            response: The refused token-endpoint response.
            keep: A token the caller presented with the request, which stays valid.

        Raises:
            BaseException: If a revocation that finished before the limit raised an error that is not an exception,
                which revoke_token does not convert.
        """
        tokens = _revocable_tokens(response)
        # A provider can issue a token inside a member of its own, as Slack does under authed_user.
        # The sweep reads the response's shape rather than the config, because a config that names no
        # provider is the one a caller builds by hand and its tokens are no less live.
        for value in response.values():
            if isinstance(value, dict):
                tokens += _revocable_tokens(value, label_prefix="nested ")
        if keep is not None:
            tokens = [
                (label, token)
                for label, token in tokens
                if not _same_secret(token.get_secret_value(), keep.get_secret_value())
            ]
        if not tokens:
            return
        revocation_url = self._config.revocation_url
        if not revocation_url:
            logger.warning(
                "tokens from a refused token response stay valid, because the provider configuration "
                "carries no revocation endpoint"
            )
            return
        await self._revoke_all(tokens, host=urlparse(revocation_url).hostname)

    async def _revoke_all(self, tokens: Sequence[tuple[str, SecretToken]], *, host: str | None) -> None:
        """Revoke every given token at once, under one time limit bound to this call.

        A revocation unfinished at the limit is canceled, as is every revocation still running when
        this call ends for any other reason.
        Each revocation that fails, is canceled on its own, or is unfinished at the limit is logged.
        A log line names the token kind and the host, never error text.
        The error of a revocation unfinished at the limit is not raised.
        If the caller is canceled, the revocations are canceled with it, and nothing is logged.

        Args:
            tokens: Each token to revoke, with the kind a log line names it by.
            host: The revocation endpoint's host, for the log line.

        Raises:
            BaseException: If a revocation that finished before the limit raised an error that is not an exception,
                which revoke_token does not convert.
        """
        # Every task is created inside the try, so the finally bounds one created before a later call fails.
        revocations: list[tuple[str, asyncio.Task[None]]] = []
        try:
            for label, token in tokens:
                task = asyncio.create_task(self._revoke_one_refused_token(label, token, host))
                revocations.append((label, task))
                task.add_done_callback(_read_task_exception)
            _, timed_out = await asyncio.wait(
                [task for _, task in revocations], timeout=self._config.revocation_cleanup_seconds
            )
        finally:
            await _cancel_and_wait([task for _, task in revocations])
        error: BaseException | None = None
        for label, task in revocations:
            if task in timed_out:
                logger.warning(
                    "revoking the %s of a refused token response at %s did not finish within the time limit",
                    label,
                    host,
                )
            elif task.cancelled():
                logger.warning(
                    "the %s of a refused token response could not be revoked at %s (interrupted)", label, host
                )
            elif error is None:
                error = task.exception()
        if error is not None:
            raise error

    async def _revoke_one_refused_token(self, label: str, token: SecretToken, host: str | None) -> None:
        """Revoke one token of a refused token response, and log a failure instead of raising it.

        A configuration that cannot revoke is logged like any other failure, because the refusal
        this cleanup follows is what the caller must see.

        Args:
            label: The token's name for the log line, such as ``refresh token``.
            token: The token to revoke.
            host: The revocation endpoint's host, for the log line.
        """
        try:
            await self.revoke_token(token)
        except (ConfigurationError, RevocationError):
            # NOTE: A handler's error text can repeat the token, so the log line must not include it.
            logger.warning("the %s of a refused token response could not be revoked at %s", label, host)

    async def refresh_token(self, refresh_token: SecretToken) -> FreshTokenSet:
        """Refresh an access token using a refresh token.

        Args:
            refresh_token: The refresh token to exchange for a new access token, wrapped so this
                frame states it to no error reporter.

        Returns:
            The refreshed token set, which identity can be established from.
            Any ID token it carries names the same client and issuer as the one the original
            authentication carried, and has not expired.
            NOTE: OpenID Connect Core section 12.2 also holds the ID token to the subject of the
            original, which this client does not keep, so comparing ``sub`` is the caller's.

        Raises:
            ConfigurationError: If the refresh token is supplied as plain text.
            TokenRefreshError: If the token endpoint refuses the refresh or cannot be reached, if its
                response carries an ID token that was not issued to this client or has expired, or if its
                response states no access token, which RFC 6749 section 5.1 requires. A response refused for
                either reason has every token revoked except ``refresh_token`` itself, which the caller holds.
                Its ``retryable`` says whether the same request may succeed later, and ``error_code``
                tells a dead grant (``invalid_grant``) from a client or configuration problem.
                It does not chain the failed request's error, and its message states nothing the endpoint sent.
        """
        refuse_plain_text(refresh_token, "refresh_token", SecretToken)
        data: dict[str, str | SecretStr] = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        if self._config.resource is not None:
            data["resource"] = self._config.resource
        try:
            response = await self._token_request(data)
        except _TokenEndpointError as exc:
            failure = (str(exc), exc.kind, exc.error_code, exc.refused_response)
        else:
            failure = None
        if failure is not None:
            # NOTE: This raise stays outside the except block and chains nothing, because the internal error's
            # traceback holds the request frame, whose locals carry the refresh token and the client secret.
            message, kind, error_code, refused = failure
            if refused is not None:
                await self._revoke_refused_tokens(refused, keep=refresh_token)
            raise TokenRefreshError(message, kind=kind, error_code=error_code)
        try:
            _check_id_token(
                _stated_id_token(response), None, client_id=self._config.client_id, issuer=self._config.issuer
            )
        except IdTokenValidationError as exc:
            refusal = str(exc)
        else:
            refusal = None
        if refusal is not None:
            # NOTE: This raise stays outside the except block and chains nothing, because the refused
            # error's traceback holds the claim frames, whose locals carry the ID token.
            # A refresh response can repeat the token it was sent, which the caller still holds.
            await self._revoke_refused_tokens(response, keep=refresh_token)
            raise TokenRefreshError(refusal, kind=FailureKind.REFUSED)
        if not _states_an_access_token(response):
            # A refresh response can repeat the token it was sent, which the caller still holds, so
            # that one token is spared and everything the response issued beside it is revoked.
            await self._revoke_refused_tokens(response, keep=refresh_token)
            raise TokenRefreshError(_NO_ACCESS_TOKEN_REFUSAL, kind=FailureKind.REFUSED)
        return self._parse_token_response(response)

    async def revoke_token(self, token: SecretToken) -> bool:
        """Revoke a token via the provider's revocation endpoint.

        A handler passed to this client revokes the token. Otherwise the handler the config's
        provider needs does, and a config naming no provider takes RFC 7009 revocation.

        Args:
            token: The token to revoke, wrapped so this frame states it to no error reporter.

        Returns:
            ``True`` when the provider confirms revocation.

        Raises:
            ConfigurationError: If the token is supplied as plain text, if the config carries no
                revocation endpoint, or if the handler refuses the configuration or the token it
                is given.
                It chains nothing from the handler.
            RevocationError: If the revocation request fails or the
                provider does not confirm it.
                It chains nothing from the handler.
        """
        refuse_plain_text(token, "token", SecretToken)
        # NOTE: A caller's own handler is reached below and is under no obligation to check this, so the
        # rule runs here as well as in the handlers this library supplies.
        if not self._config.revocation_url:
            msg = "the provider configuration carries no revocation endpoint"
            raise ConfigurationError(msg)

        handler = self._revocation_handler
        if handler is None:
            handler = self._provider_revocation_handler
        if handler is None:
            handler = StandardRevocationHandler(transport_factory=self._transport_factory)

        try:
            result = await handler.revoke(token, self._config)
        except RevocationError as exc:
            # NOTE: A handler's own error can chain a request that carries the token, and its traceback holds the
            # handler's frames, whose locals carry it too. All three links are dropped.
            exc.__cause__ = None
            exc.__context__ = None
            raise exc.with_traceback(None) from None
        except ConfigurationError as exc:
            # A fault in the configuration keeps its class, because the caller's configuration is its source.
            failure_class, failure_message, failure_kind = ConfigurationError, str(exc), exc.kind
        except OAuthError as exc:
            failure_class, failure_message, failure_kind = RevocationError, str(exc), exc.kind
        except httpx.HTTPError as exc:
            failure = http_failure(exc)
            failure_class = RevocationError
            failure_message, failure_kind = f"Failed to revoke token: {failure.description}", failure.kind
        except Exception:
            failure_class = RevocationError
            failure_message, failure_kind = "Failed to revoke token", FailureKind.UNEXPECTED
        else:
            if not result:
                msg = "Token revocation failed"
                raise RevocationError(msg, kind=FailureKind.REJECTED)
            return True
        # NOTE: The caught error can hold the request, which carries the token, so this error must not reference it.
        # This raise stays outside the except block, where Python would set __context__ to the caught error.
        raise failure_class(failure_message, kind=failure_kind)

    async def fetch_identity(self, tokens: FreshTokenSet) -> IdentityProfile:
        """Fetch normalized user identity fields from the provider API.

        Only the :class:`FreshTokenSet` that :meth:`exchange_code` or :meth:`refresh_token` returned is accepted.
        An identity handler may accept the ID token in it without a signature check,
        which is safe only for a token the token endpoint returned over TLS,
        so a token set reloaded from storage is refused.
        The fresh token set is narrowed to an :class:`IdentityMaterial` — exposing only the access token,
        the granted scopes, and, for OIDC providers, the ID token — before being handed to the identity handler,
        so handlers never receive the refresh token or caller context.

        Uses the configured identity handler when provided, otherwise the handler of the provider the config names.
        A config that names no provider, such as a generic OpenID or MCP config, has no handler of its own,
        and neither does one that allows none.
        The configured handler is then the only source of identity.

        Args:
            tokens: The fresh token set to establish identity from.

        Returns:
            The normalized identity profile.

        Raises:
            ConfigurationError: If ``tokens`` is not a fresh token set, if no handler is configured
                and either of the config's OAuth endpoints is not a host of the provider it names, or
                if the handler refuses the configuration.
                It chains nothing from the handler.
            IdentityNotSupportedError: If no identity handler is configured, and the config names no
                provider or allows no handler of its own.
            IdentityFetchError: If the handler fails to fetch identity.
                It chains nothing from the handler.
            TypeError: If the named provider states a class that does not fetch identity, which is a
                defect in this library rather than in the config.
        """
        if not isinstance(tokens, FreshTokenSet):
            msg = (
                "Identity needs the token set that the code exchange or refresh returned. "
                "A token set reloaded from storage cannot be used for identity."
            )
            raise ConfigurationError(msg)
        configured = self._identity_handler
        handler = configured if configured is not None else self._provider_identity_handler
        if handler is None:
            msg = "No identity handler is available for this provider configuration"
            raise IdentityNotSupportedError(msg)
        material = IdentityMaterial.from_token_set(tokens)
        try:
            return await handler.fetch_identity(material, self._config)
        except IdentityFetchError as exc:
            # NOTE: A handler's own error can chain a request that carries the token, and its traceback holds the
            # handler's frames, whose locals carry it too. All three links are dropped.
            exc.__cause__ = None
            exc.__context__ = None
            raise exc.with_traceback(None) from None
        except ConfigurationError as exc:
            # A fault in the configuration keeps its class, because the caller's configuration is its source.
            failure_class, failure_message, failure_kind = ConfigurationError, str(exc), exc.kind
        except OAuthError as exc:
            failure_class, failure_message, failure_kind = IdentityFetchError, str(exc), exc.kind
        except httpx.HTTPError as exc:
            failure = http_failure(exc)
            failure_class = IdentityFetchError
            failure_message, failure_kind = f"Failed to fetch identity: {failure.description}", failure.kind
        except Exception:
            failure_class = IdentityFetchError
            failure_message, failure_kind = "Failed to fetch identity", FailureKind.UNEXPECTED
        # NOTE: The caught error can hold the request, which carries the token, so this error must not reference it.
        # This raise stays outside the except block, where Python would set __context__ to the caught error.
        raise failure_class(failure_message, kind=failure_kind)

    @cached_property
    def _provider_identity_handler(self) -> IdentityHandler | None:
        """Return the identity handler of the provider this config names, building it on first use.

        Keeping one handler lets its caches, such as an issuer's signing keys, serve every sign-in.

        Returns:
            The named provider's handler, or ``None`` when the config names no provider or allows
            no handler of its own.

        Raises:
            ConfigurationError: If either of the config's OAuth endpoints is not a host of the
                provider it names.
        """
        return identity_handler_for(self._config, transport_factory=self._transport_factory)

    @cached_property
    def _provider_revocation_handler(self) -> RevocationHandler | None:
        """Return the revocation handler of the provider this config names, building it on first use.

        Returns:
            The named provider's handler, or ``None`` when the config names no provider or declares
            no revocation endpoint.
        """
        return revocation_handler_for(self._config, transport_factory=self._transport_factory)

    def _authorization_query(self, params: dict[str, str]) -> dict[str, str | list[str]]:
        """Return the query of an authorization URL that sends ``params``.

        Args:
            params: The request parameters this client sets.

        Returns:
            The query, with each parameter's value or values.
        """
        return authorization_query(self._config, params)

    def _scope_params(self) -> dict[str, str]:
        """Return the ``scope`` request parameter for the configured scopes.

        Returns:
            The parameter, or no parameter when no scopes are configured.
        """
        return scope_param(self._config)

    def _sends_openid(self, query: Mapping[str, str | list[str]]) -> bool:
        """Return whether an authorization query asks for the ``openid`` scope.

        Args:
            query: The query of an authorization URL.

        Returns:
            ``True`` when a scope word in ``query`` is ``openid``.
        """
        return "openid" in sent_scope_words(query, "scope", self._config.scope_separator)

    def _sent_secrets(self, sent: Mapping[str, str | SecretStr]) -> frozenset[str]:
        """Return the secret values a token request sends, which are the client secret and the grant's own.

        Args:
            sent: The form fields the request sent.

        Returns:
            The values, without any the request left empty.
        """
        # This frame raises nothing, so the unwrapped values it binds reach no traceback.
        form = _sent_form(sent)
        values = {form[field] for field in _SENT_SECRET_FIELDS if field in sent}
        if self._config.client_secret is not None:
            values.add(self._config.client_secret.get_secret_value())
        return frozenset(value for value in values if value)

    def _stated_error_code(self, answer: BoundedResponse | None, sent: Mapping[str, str | SecretStr]) -> str:
        """Return the error code a token response states, or an empty string when it states none to report.

        A value the request sent as a secret is not reported.
        An endpoint may echo what it was sent, and a secret can take the shape a code takes.

        Args:
            answer: The response the endpoint sent and the body it stated, or ``None`` where none arrived.
            sent: The form fields the request sent.

        Returns:
            The error code, or an empty string.
        """
        code = recognized_error_code(_stated_error_member(answer))
        return "" if code in self._sent_secrets(sent) else code

    async def _token_request(self, data: Mapping[str, str | SecretStr]) -> dict[str, Any]:
        """Send a token request to the configured token endpoint.

        An OAuth error the body states names the failure, whatever status carries it. Otherwise an
        error status is the failure, and a success whose body states no object is a refusal.

        Args:
            data: The grant-specific form fields for the request (e.g.
                ``grant_type`` and the authorization code or refresh token).

        Returns:
            The token-endpoint response as a plain dict.

        Raises:
            _TokenEndpointError: If the endpoint returns an OAuth error,
                fails with a non-success status, or the request otherwise
                errors; its ``error_code`` carries the OAuth error code
                when the endpoint states one that this request did not send as a secret.
                Where a response arrived and was refused, the error carries the body it stated, whose
                tokens the endpoint issued and nothing else holds.
                The caught error is not attached as its cause or context.
                Its message is this library's own text and states nothing the endpoint sent.
        """
        answer: BoundedResponse | None = None
        try:
            authentication = _client_authentication(self._config)
            transport = chosen_transport(self._transport_factory, self._config.token_url)
            async with httpx.AsyncClient(
                transport=transport,
                timeout=httpx_timeout(self._config.limits),
                follow_redirects=False,
            ) as client:
                answer = await within_request_limit(
                    streamed(
                        client,
                        "POST",
                        self._config.token_url,
                        data=_sent_form(data, authentication.form),
                        headers={**_TOKEN_REQUEST_HEADERS, **authentication.headers},
                    ),
                    self._config.limits,
                )
            body = _object_body(answer)
            if body is not None and "error" in body:
                raise _StatedOAuthError
            answer.response.raise_for_status()
            if body is None:
                raise _UnreadableBodyError
            return body
        except _StatedOAuthError:
            # An OAuth error body, which an endpoint may send with any status.
            kind, error_code = self._failure_of_token_response(answer, data)
            status_code = answer.response.status_code if answer is not None else None
            if status_code is not None and not httpx.codes.is_success(status_code):
                description = status_failure(status_code).description
            else:
                # An error body can arrive with a status that describes no failure of its own.
                description = "token endpoint returned an error"
            failure = _TokenEndpointError(
                description,
                kind,
                error_code=error_code,
                refused_response=_object_body(answer) if answer is not None else None,
            )
        except httpx.HTTPStatusError as exc:
            # An error status stating no OAuth error of its own.
            # The body may still carry an OAuth error code, which refines a rejection.
            kind, error_code = self._failure_of_token_response(answer, data)
            status = status_failure(exc.response.status_code)
            failure = _TokenEndpointError(
                status.description, kind, error_code=error_code, refused_response=_object_body(answer)
            )
        except httpx.RequestError as exc:
            transport_failure = http_failure(exc)
            failure = _TokenEndpointError(transport_failure.description, transport_failure.kind)
        except _UnreadableBodyError:
            failure = _TokenEndpointError("token response could not be read", FailureKind.REFUSED)
        except NoTransportError:
            failure = _TokenEndpointError("transport_factory returned no transport", FailureKind.UNEXPECTED)
        except Exception:
            failure = _TokenEndpointError("request failed", FailureKind.UNEXPECTED)
        # NOTE: The caught error can hold the request, which carries the client secret and the grant.
        # This raise stays outside the except block, where Python would set __context__ to the caught error.
        raise failure

    def _failure_of_token_response(
        self, answer: BoundedResponse | None, sent: Mapping[str, str | SecretStr]
    ) -> tuple[FailureKind, str]:
        """Return the kind of a failed token-endpoint response, and the error code to report with it.

        Only a rejection the other side made defers to the code its body states.
        A refusal is this library's own decision and a server error is the other side asking to be
        called again, and a body refines neither.
        RFC 6749 section 5.2 defines every token-endpoint code as a fault in the request as sent,
        so only a code in the retryable set, such as ``temporarily_unavailable``, may pass later.

        NOTE: A refusal reports no code. A code the kind did not consult would state a verdict on the
        request that the other side never reached.

        Args:
            answer: The response the endpoint answered with, or ``None`` when none arrived.
            sent: The form fields the request sent.

        Returns:
            The kind, and the error code to report, which is empty where the response states none to
            report or where this library refused the response itself.
        """
        error_code = self._stated_error_code(answer, sent)
        kind = response_failure(answer.response).kind if answer is not None else FailureKind.REJECTED
        if kind is FailureKind.REJECTED and error_code:
            kind = FailureKind.SERVER_ERROR if error_code in self._retryable_error_codes else FailureKind.REJECTED
        return kind, "" if kind is FailureKind.REFUSED else error_code

    def _parse_token_response(self, data: dict[str, Any], context: dict[str, Any] | None = None) -> FreshTokenSet:
        """Parse a token endpoint response into a fresh token set.

        Args:
            data: A token-endpoint response.
            context: Caller context to carry onto :attr:`TokenSet.context`;
                treated as empty when ``None``.

        Returns:
            The parsed token set. Response fields with no named slot are
            collected into :attr:`TokenSet.extras`, including one whose value is
            not of the type its own field states, and ``expires_at`` is
            derived from ``expires_in`` when the response omits it.
            A token the response nests in a member of its own is the token the provider issued for
            the authorizing person, so it is read onto :attr:`TokenSet.user_token` and kept out of
            the extras. A response nesting more than one states no single person, so it states none.
        """
        known_fields = {"access_token", *_TOKEN_SET_NUMBERS, *_TOKEN_SET_STRINGS}
        # The ID token has no field of its own but is a credential this library names and reads, so it
        # is wrapped where the response is parsed rather than left for whoever dumps the extras.
        extras = {
            name: SecretToken(value) if name == ID_TOKEN_MEMBER and isinstance(value, str) else value
            for name, value in data.items()
            if name not in known_fields
        }

        # A field is read onto its attribute only where it holds what that attribute states. One of any
        # other type is carried into the extras, because the access token is usable either way and a
        # refusal here would strand a token the response issued.
        named: dict[str, Any] = {}
        for field in _TOKEN_SET_STRINGS:
            value = data.get(field)
            if value is None:
                continue
            if isinstance(value, str):
                named[field] = _stated_token_field(field, value)
            else:
                extras[field] = value
        for field in _TOKEN_SET_NUMBERS:
            value = data.get(field)
            if value is None:
                continue
            number = finite_number(value)
            if number is None:
                extras[field] = value
            else:
                named[field] = int(number) if field == "expires_in" else number

        # A token left in the extras is a token no caller names, so nothing refreshes or revokes it.
        # The member is read from the response's own shape rather than from the config, because a
        # config that names no provider is the one a caller builds by hand and its token is no less live.
        user_token = None
        if (nested := _nested_user_token(extras)) is not None:
            member, user_token = nested
            del extras[member]

        named["expires_at"] = _expires_at(named)

        return FreshTokenSet(
            access_token=SecretToken(data["access_token"]),
            user_token=user_token,
            extras=extras,
            context=context or {},
            **named,
        )


# OAuthClient and StoredStateClient follow their base class instead of A-Z order, because Python needs the
# base defined first.
class OAuthClient(_OAuthClientBase):
    """OAuth 2.0 client for authorization code flows whose caller keeps the pending state.

    The caller holds the pending state between the authorization request and the callback, so this client
    fits a flow where one process spans both, such as a native or command-line sign-in.
    A browser flow serves the two from separate HTTP requests and should keep the pending state in a
    ``StateStore``, which ``StoredStateClient`` does.
    """

    async def exchange_code(
        self,
        callback: AuthorizationCallback,
        *,
        pending_state: OAuthPendingState,
    ) -> FreshTokenSet:
        """Exchange an authorization response for tokens, against the pending state the caller kept.

        A response whose ``state`` is not the pending state's own, or a pending state older than the
        configured maximum age, is refused before the code is redeemed.
        When the authorization request sent a nonce, the response must carry an ID token with that nonce,
        or no tokens are returned.

        A response that states no code to redeem is refused first, because there is nothing to exchange.
        When the provider carries an expected issuer, the authorization-response ``iss`` (RFC 9207) is
        validated next, so a mix-up attempt is refused before the token endpoint is called.
        The response carries its own ``iss``, so no caller has to remember to pass one.

        NOTE: Callers must keep the pending state where the user cannot change it, because every check
        here trusts it. Callers must also discard it after one exchange attempt, even a failed one,
        because nothing here refuses a pending state that is reused.

        Args:
            callback: The authorization response returned to the redirect URI.
                :meth:`~apron_auth.models.AuthorizationCallback.from_query` reads one from a callback query.
            pending_state: The pending state that :meth:`get_authorization_url` returned.

        Returns:
            The exchanged token set, which identity can be established from.
            Any caller context stored with the pending state is surfaced on :attr:`TokenSet.context`.

        Raises:
            AuthorizationResponseError: If the response states no code to redeem, whether because the
                server refused the request and said why, or because it stated neither a code nor an
                error. Its ``error_code`` carries the code the server named, where it named one in the
                shape a code takes.
            ConfigurationError: If no pending state is passed, which an untyped caller can do by handing
                over a session lookup that found nothing.
            IdTokenValidationError: If the response carries an ID token that cannot be read, names another
                audience or authorized party, has expired, or names another issuer when the config has one.
                Every ID token the response carries is checked, whether or not the request sent a nonce.
                The response's tokens are revoked first.
            IssuerValidationError: If the response's ``iss`` fails validation against the provider's
                expected issuer.
            NonceValidationError: If the request sent a nonce and the response carries no ID token,
                or an ID token that does not carry that nonce.
                The response's tokens are revoked first when it failed the check against the nonce the request sent.
                A revocation unfinished within the configured cleanup limit is canceled,
                but a revocation handler that does not stop when canceled can delay the error longer.
                At some providers a revocation ends the whole grant, so the user has to authorize again.
            StateError: If the callback carried no state, ``state`` is not the pending state's own,
                or the pending state is older than ``max_pending_age_seconds``,
                carries no usable creation time,
                or was created further ahead of this client's clock than the allowed difference,
                or states a nonce its request did not ask for, or asked for OpenID and states none.
            TokenExchangeError: If the token endpoint rejects the exchange, or if its response states no
                access token, which RFC 6749 section 5.1 requires. A response refused for stating none has
                its remaining tokens revoked first, under the same time limit as a refused ID token.
                It does not chain the failed request's error, and its message states nothing the endpoint sent.
        """
        # The annotation states a pending state, and an untyped caller can still pass none. A session
        # lookup that found nothing is the usual way, so the refusal says so rather than failing a read.
        if pending_state is None:
            msg = "Pass the pending state the authorization request returned"
            raise ConfigurationError(msg)
        return await self._redeem(callback, partial(_kept_pending_state, pending_state))

    async def get_authorization_url(
        self,
        redirect_uri: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> tuple[str, OAuthPendingState]:
        """Build an authorization URL with state, optional PKCE, and a nonce when the request asks for ``openid``.

        The pending state is returned rather than kept anywhere, so the caller holds it until the
        callback arrives.

        Args:
            redirect_uri: Override the redirect URI from ``ProviderConfig``.
            context: Opaque caller context attached to the pending state.

        Returns:
            A tuple of the authorization URL and the pending state the exchange needs back.

        Raises:
            ConfigurationError: If no redirect URI is available, or the one in force carries userinfo
                or cannot be read.
                It is also raised when the URI states no ``https`` and names no loopback host, unless
                the config accepts plain HTTP for its redirect URI, or when it carries a fragment,
                which RFC 6749 section 3.1.2 forbids on a redirection endpoint URI.
        """
        # A coroutine although it awaits nothing, because a plain method would break every call site.
        return self._authorization_request(secrets.token_urlsafe(32), redirect_uri, context)


class StoredStateClient(_OAuthClientBase):
    """OAuth 2.0 client for authorization code flows that keeps the pending state in a ``StateStore``.

    The store holds the pending state between the authorization request and the callback, so a browser
    flow can serve the two from separate HTTP requests, and a ``state`` presented twice is refused because
    the store consumes the entry.
    The ``state`` it sends is derived from a token it mints for the browser each request is built for,
    so a callback presented by another browser is refused as well.
    A flow where one process spans both can keep the pending state itself, which ``OAuthClient`` takes.
    """

    def __init__(
        self,
        config: ProviderConfig,
        state_store: StateStore,
        *,
        revocation_handler: RevocationHandler | None = None,
        identity_handler: IdentityHandler | None = None,
        retryable_error_codes: set[str] | None = None,
        transport_factory: TransportFactory | None = None,
    ) -> None:
        """Create an OAuth client that keeps the pending state of every authorization request in a store.

        Args:
            config: Provider endpoints, credentials, and behavior.
            state_store: Persistence for the pending state of each authorization request.
            revocation_handler: Optional provider-specific token revocation.
            identity_handler: Optional provider-specific identity fetcher.
            retryable_error_codes: Additional OAuth error codes that name an outage rather than a fault
                in the request as sent. They merge with, rather than replace,
                ``DEFAULT_RETRYABLE_ERROR_CODES``, and every other code is a rejection of the request.
                They decide the kind of a token-endpoint failure, where they also decide whether the
                same request may be sent again, and the kind of an authorization response, where no
                code is ever presented again whatever the kind says.
            transport_factory: Optional factory returning an httpx transport for
                a URL, used for token-endpoint requests. Lets the caller control
                the outbound connection (e.g. pin DNS to validated public IPs)
                when the token endpoint comes from untrusted discovery.
        """
        super().__init__(
            config,
            revocation_handler=revocation_handler,
            identity_handler=identity_handler,
            retryable_error_codes=retryable_error_codes,
            transport_factory=transport_factory,
        )
        self._state_store = state_store

    async def exchange_code(
        self, callback: AuthorizationCallback, *, browser_token: SecretToken | None
    ) -> FreshTokenSet:
        """Exchange an authorization response for tokens, against the pending state the store holds.

        The pending state for the response's ``state`` is consumed from the store, so a ``state``
        presented a second time finds nothing and is refused. A pending state older than the configured
        maximum age is refused before the code is redeemed.
        When the authorization request sent a nonce, the response must carry an ID token with that nonce,
        or no tokens are returned.

        A response that states no code to redeem is refused first, before the store is consulted, because
        there is nothing to exchange.
        NOTE: The stored pending state is deliberately left alone on that refusal. Consuming it would let
        a forged error response end a live authorization, so the entry stays until a later callback
        consumes it or it ages out.
        When the provider carries an expected issuer, the authorization-response ``iss`` (RFC 9207) is
        validated next, so a mix-up attempt is refused before the store is consumed and before the token
        endpoint is called.
        The response carries its own ``iss``, so no caller has to remember to pass one.

        The response's ``state`` must then be the one ``browser_token`` mints.
        That is the binding to the browser that started the flow, which RFC 6749 section 10.12 asks a
        client for.
        The comparison takes time that does not depend on where two values differ, and it runs before
        the store is consumed and before the token endpoint is called, so a callback presented by any
        other browser redeems nothing and leaves the flow it was taken from live.

        Args:
            callback: The authorization response returned to the redirect URI.
                :meth:`~apron_auth.models.AuthorizationCallback.from_query` reads one from a callback query.
            browser_token: The token :meth:`get_authorization_url` minted for the browser it built the
                authorization request for, as that browser presented it, or ``None`` where it presented
                none.

        Returns:
            The exchanged token set, which identity can be established from.
            Any caller context stored with the pending state is surfaced on :attr:`TokenSet.context`.

        Raises:
            AuthorizationResponseError: If the response states no code to redeem, whether because the
                server refused the request and said why, or because it stated neither a code nor an
                error. Its ``error_code`` carries the code the server named, where it named one in the
                shape a code takes.
            ConfigurationError: If the browser token is supplied as plain text.
            IdTokenValidationError: If the response carries an ID token that cannot be read, names another
                audience or authorized party, has expired, or names another issuer when the config has one.
                Every ID token the response carries is checked, whether or not the request sent a nonce.
                The response's tokens are revoked first.
            IssuerValidationError: If the response's ``iss`` fails validation against the provider's
                expected issuer.
            NonceValidationError: If the request sent a nonce and the response carries no ID token,
                or an ID token that does not carry that nonce.
                The response's tokens are revoked first when it failed the check against the nonce the request sent.
                A revocation unfinished within the configured cleanup limit is canceled,
                but a revocation handler that does not stop when canceled can delay the error longer.
                At some providers a revocation ends the whole grant, so the user has to authorize again.
            StateError: If the callback carried no state,
                its ``state`` is not the one ``browser_token`` mints, which covers a callback
                presenting no token at all,
                the store holds no pending state for it because it is invalid, expired, or already consumed,
                or the pending state is older than ``max_pending_age_seconds``,
                carries no usable creation time,
                or was created further ahead of this client's clock than the allowed difference,
                or states a nonce its request did not ask for, or asked for OpenID and states none.
            TokenExchangeError: If the token endpoint rejects the exchange, or if its response states no
                access token, which RFC 6749 section 5.1 requires. A response refused for stating none has
                its remaining tokens revoked first, under the same time limit as a refused ID token.
                It does not chain the failed request's error, and its message states nothing the endpoint sent.
        """
        refuse_plain_text(browser_token, "browser_token", SecretToken)
        return await self._redeem(callback, partial(self._bound_pending_state, browser_token))

    async def get_authorization_url(
        self,
        redirect_uri: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> BrowserBoundAuthorization:
        """Build an authorization URL for one browser, with optional PKCE and a nonce where it asks for ``openid``.

        The pending state is saved to the store before returning, so the callback can be served by
        another request than the one that built the URL. The ``state`` the request sends is derived from
        a token minted here for the browser this request is for, which is what binds the callback to it.

        Args:
            redirect_uri: Override the redirect URI from ``ProviderConfig``.
            context: Opaque caller context attached to the pending state.

        Returns:
            The authorization URL, the ``state`` it sends, and the browser token the exchange needs back.
            The pending state itself stays in the store.

        Raises:
            ConfigurationError: If no redirect URI is available, or the one in force carries userinfo
                or cannot be read.
                It is also raised when the URI states no ``https`` and names no loopback host, unless
                the config accepts plain HTTP for its redirect URI, or when it carries a fragment,
                which RFC 6749 section 3.1.2 forbids on a redirection endpoint URI.
        """
        browser_token = SecretToken(secrets.token_urlsafe(32))
        url, pending_state = self._authorization_request(_state_for_browser_token(browser_token), redirect_uri, context)
        await self._state_store.save(pending_state)
        return BrowserBoundAuthorization(url=url, state=pending_state.state, browser_token=browser_token)

    async def _bound_pending_state(self, browser_token: SecretToken | None, state: str) -> OAuthPendingState:
        """Consume the stored pending state of a callback whose state the given browser token mints.

        Args:
            browser_token: The token minted for the browser the authorization request was built for,
                wrapped so this frame states it to no error reporter.
            state: The ``state`` the callback carried.

        Returns:
            The consumed pending state.

        Raises:
            StateError: If ``state`` is not the one ``browser_token`` mints, or no token is presented,
                either of which consumes nothing, or the store holds no pending state for it.
        """
        # A callback presenting no token is refused with the same message as a wrong one, because both
        # mean the callback cannot be bound to a browser. An empty token is refused before it is hashed,
        # so no state this client mints is ever compared against the digest of nothing.
        # NOTE: Any secret wrapper is read here. The parameter states the narrower one, so a caller
        # passing the wider one answers to a type checker rather than to a refusal about its browser.
        if (
            not isinstance(browser_token, SecretStr)
            or not browser_token.get_secret_value()
            or not _same_secret(state, _state_for_browser_token(browser_token))
        ):
            msg = "OAuth callback was not returned to the browser that started the authorization request"
            raise StateError(msg)
        return await self._consume_pending_state(state)

    async def _consume_pending_state(self, state: str) -> OAuthPendingState:
        """Consume the stored pending state a callback's state belongs to.

        Args:
            state: The ``state`` the callback carried.

        Returns:
            The consumed pending state.

        Raises:
            StateError: If the store holds no pending state for ``state``, because it is invalid, expired,
                or already consumed.
        """
        pending = await self._state_store.consume(state)
        if pending is None or not _same_secret(state, pending.state):
            msg = "OAuth state is invalid, expired, or already consumed"
            raise StateError(msg)
        return pending
