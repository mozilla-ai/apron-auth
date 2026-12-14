"""Generic Model Context Protocol (MCP) server OAuth support: discover metadata, build a ProviderConfig.

This module discovers a remote MCP server's OAuth endpoints from its RFC 9728 and RFC 8414 metadata.
It folds them together with client credentials into a :class:`~apron_auth.models.ProviderConfig`.
That config names no built-in provider, so it has no identity handler of its own.
An authorization server's host does not decide which identity contract applies to its tokens.
This module is stateless and stores no credentials.

Discovery fetches URLs taken from server-supplied metadata.
It requires HTTPS, refuses userinfo, blocks the name ``localhost`` and names under it, blocks IP-literal
hosts that are not globally reachable, and applies an optional ``url_validator`` to every URL.

OAuth 2.1 section 1.5 states two transport rules, and each URL is held to the one that covers it.
An authorization server endpoint uses HTTPS and has no loopback allowance.
A redirect URI is either loopback or HTTPS.

NOTE: These checks do not stop DNS rebinding.
A caller handling untrusted input should supply a ``transport_factory`` whose transport pins DNS to validated addresses.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import Enum, unique
from typing import Any, Generic, NamedTuple, TypeVar, assert_never
from urllib.parse import ParseResult, unquote, urljoin, urlparse, urlsplit, urlunsplit

import httpx
from pydantic import SecretStr

from apron_auth._client_secrets import stated_client_secret
from apron_auth._discovery import (
    CONFIDENTIAL_AUTH_METHODS,
    IssuerNotDeclaredError,
    IssuerRefusalReason,
    MetadataListNotStringsError,
    NoTransportError,
    ServerMetadataMember,
    discovery_client,
    require_declared_issuer,
    str_list,
    strict_str_list,
)
from apron_auth._http_errors import http_failure, response_failure
from apron_auth._json_body import decode_json_body
from apron_auth._limits import streamed, within_request_limit
from apron_auth._urls import (
    AuthorityCredential,
    ResourceIndicatorFault,
    authority_credential,
    has_fragment,
    has_query,
    host_name,
    is_localhost_name,
    is_loopback_host,
    parse_ip,
    resource_indicator_fault,
    url_host,
    uses_secure_transport,
)
from apron_auth.errors import ConfigurationError, FailureKind, McpDiscoveryError, McpRegistrationError, OAuthError
from apron_auth.models import (
    ApplicationType,
    ClientRegistration,
    ProviderConfig,
    RequestLimits,
    ServerMetadata,
    TokenEndpointAuthMethod,
)
from apron_auth.protocols import TransportFactory

UrlValidator = Callable[[str], None]

logger = logging.getLogger(__name__)

# The response statuses that say the server serves no such document: not found and gone.
_ABSENT_DOCUMENT_STATUSES = (404, 410)

# The IP version whose address literals a URL authority writes inside brackets (RFC 3986 section 3.2.2).
_BRACKETED_IP_VERSION = 6

# The port each scheme makes default, which an origin omits (RFC 3986 section 3.2.3).
_DEFAULT_PORTS = {"https": 443}

# The well-known paths of the discovery documents: authorization server (RFC 8414),
# OpenID provider (OpenID Connect Discovery 1.0) and protected resource (RFC 9728).
_WELL_KNOWN_ASM = "/.well-known/oauth-authorization-server"
_WELL_KNOWN_OIDC = "/.well-known/openid-configuration"
_WELL_KNOWN_PRM = "/.well-known/oauth-protected-resource"

# What a metadata fetch holds the document it finds to: an identifier of its own, or nothing.
_Declares = TypeVar("_Declares", str, None)


@unique
class _MetadataFault(Enum):
    """Each member is one way a candidate URL failed to yield a metadata document.

    A member's value is what the error reports about the document, after the document's name.
    A member's rank is how much the fault says about the document.
    A higher rank says more.
    The members are listed by rank rather than alphabetically.
    """

    rank: int

    def __new__(cls, value: str, rank: int) -> _MetadataFault:
        member = object.__new__(cls)
        member._value_ = value
        member.rank = rank
        return member

    UNPUBLISHED = ("is not published", 0)
    UNAVAILABLE = ("could not be fetched", 1)
    UNREADABLE = ("is not a JSON object", 2)


class _MetadataOutcome(NamedTuple):
    """Why a metadata fetch has no document, and what that says about a retry.

    Attributes:
        fault: What a candidate URL showed.
        kind: What the fault says about a retry.
    """

    fault: _MetadataFault
    kind: FailureKind


class _Candidate(NamedTuple, Generic[_Declares]):
    """One URL a metadata fetch may try, with what its source decides about refusing it.

    The type parameter is what a document served at this URL is held to. A fetch that holds a document
    to an identifier of its own states ``str``, and one that holds it to none states ``None``.

    Attributes:
        url: The URL to try.
        caller_supplied: The caller chose this value, rather than passing on one the other side chose, so
            a refusal of it is a fault in the caller's own configuration.
        is_hint: The URL is a hint, so a refusal of it leaves the remaining candidates to try. A hint is
            what the well-known locations are the fallback for.
        must_declare: What a document served at this URL must declare.
    """

    url: str
    caller_supplied: bool
    is_hint: bool
    must_declare: _Declares


class _DeclaredService(NamedTuple):
    """What a protected-resource document states about the service it describes.

    Attributes:
        authorization_server: The first authorization server the document declares.
        resource: The resource identifier the document declares.
    """

    authorization_server: str
    resource: str


# What a metadata fetch reads out of the document it finds: the service it describes, or nothing.
_Reads = TypeVar("_Reads", _DeclaredService, None)


class _FetchedMetadata(NamedTuple, Generic[_Declares, _Reads]):
    """A metadata document, what the URL that served it holds it to, and what the fetch read from it.

    Attributes:
        document: The decoded document.
        must_declare: What the candidate that served the document holds it to.
        read: What the fetch read out of the document.
    """

    document: dict[str, Any]
    must_declare: _Declares
    read: _Reads


@unique
class _UnusableRegistration(Enum):
    """Each member is one statement a registration response makes that this library cannot use.

    A member's value is what the error reports the response states, after the subject.
    """

    AUTH_METHOD = "a client authentication method this library cannot perform"
    CLIENT_ID = "no usable client_id"
    CLIENT_SECRET = "a client secret this library cannot use"  # pragma: allowlist secret
    CONTRADICTED_SECRET = (
        "a client authentication method that contradicts the secret it issued"  # pragma: allowlist secret
    )


@dataclass(frozen=True, kw_only=True)
class _StatedRegistration:
    """The credentials a registration response issued, each narrowed to a type this library can use.

    A registration response is the only place a client secret reaches this library unwrapped, and the
    other side writes the body around it.

    NOTE: Each member the other side wrote states nothing in a repr, and this is no sequence, because a
    server may echo its secret into any member of that body. The client identifier is no credential and
    is held as a plain string, so suppressing the secret alone would still state one echoed there.

    Attributes:
        auth_method: The token-endpoint authentication method the response registered for this client,
            or ``None`` where it registered none. This library narrowed it from what the response
            stated, so it states nothing the other side wrote.
        client_id: The client identifier the response issued.
        client_secret: The secret the response issued, or ``None`` where it issued none.
    """

    auth_method: TokenEndpointAuthMethod | None
    client_id: str = field(repr=False)
    client_secret: SecretStr | None = field(repr=False)


async def discover(
    server_url: str,
    *,
    resource_metadata_url: str | None = None,
    url_validator: UrlValidator | None = None,
    transport_factory: TransportFactory | None = None,
    limits: RequestLimits | None = None,
) -> ServerMetadata:
    """Discover a remote MCP server's OAuth metadata.

    Fetches the RFC 9728 protected-resource metadata (trying the ``resource_metadata_url`` hint, then
    well-known locations), reads its resource identifier and first authorization server, and fetches that
    server's RFC 8414 metadata (with an OIDC fallback).
    A protected-resource document must declare the resource identifier RFC 9728 requires of it, so a token
    issued through the returned metadata names the audience it is for, and must declare the identifier the
    location that served it stands for, so it cannot name another service.
    A server that states it publishes no protected-resource metadata, and for which the caller named no
    such document, is read as its own authorization server: its RFC 8414 metadata is fetched at its
    origin, and is accepted only where the document declares that origin as its issuer, however it spells
    it. No endpoint is guessed, so an absent one is still a refusal, and no resource identifier is invented.
    The HTTPS requirement and the block on ``localhost`` names and on IP literals that are not globally
    reachable are defense-in-depth.
    They do not stop any other hostname that resolves to an internal address, so untrusted ``server_url``
    values need a ``transport_factory`` that pins DNS to validated addresses.

    Args:
        server_url: Base URL of the MCP server.
        resource_metadata_url: Optional hint from a ``WWW-Authenticate``
            challenge, tried before the well-known locations. Its value is the
            server's, so one that cannot be used loses its turn and the
            well-known locations are still tried. A document that states no
            usable service is one way it cannot be used, and a document
            declaring an authorization server this library will not fetch
            states none. Passing one names a protected-resource document, so
            the server's origin is not read as its own authorization server.
        url_validator: Optional policy invoked on each URL before it is
            requested; raising rejects that URL. Rejecting a URL fails
            discovery, except the ``resource_metadata_url`` hint, which loses
            its turn, and an optional endpoint, which is left absent.
        transport_factory: Optional factory returning an httpx transport for a
            URL, letting the caller control the outbound connection (e.g. pin
            DNS to validated public IPs to prevent SSRF via rebinding).
        limits: The limits on every request this makes.
            Defaults to :class:`~apron_auth.models.RequestLimits`'s own.

    Returns:
        The discovered metadata.

    Raises:
        ConfigurationError: If a URL the caller chose is rejected: ``server_url``, a
            protected-resource metadata URL derived from it, or, where the origin is
            read as the authorization server, that origin and the metadata URLs
            derived from it. ``server_url`` is rejected where it names no resource
            identifier a token's audience could name.
        McpDiscoveryError: If a URL a fetched document declares for a required value is
            rejected, no metadata document can be fetched, a required field is absent,
            the protected-resource metadata declares a resource identifier that is no
            absolute URI without a fragment, the protected-resource metadata declares
            an identifier naming a service other than the one that served it, or the
            authorization server metadata does not declare the server it was fetched
            from as its issuer.
            The first document fetched is authoritative, so a mismatched issuer, and a
            document at a well-known location that states no usable service, end discovery
            rather than trying the next candidate URL.
            A ``transport_factory`` that fails is reported here too, as a fault
            that is never retried.
        OAuthError: As raised by ``url_validator`` or ``transport_factory``, unchanged.
            NOTE: A hint loses its turn however it proves unusable, and one that lost
            its turn still names a document, so the origin is not read as the
            authorization server either way.
    """
    _validate_url(server_url, url_validator, subject="server_url", caller_supplied=True)

    limits = limits or RequestLimits()
    prm_document = "protected resource metadata"
    fetched = await _fetch_first_metadata(
        _prm_candidates(resource_metadata_url, server_url),
        url_validator,
        transport_factory,
        limits,
        prm_document,
        reads=_declared_service,
    )
    # No protected-resource metadata means the server's own origin was read as its authorization server,
    # which declares no resource identifier and leaves none to invent.
    resource_meta: dict[str, Any] | None = None
    resource: str | None = None
    if isinstance(fetched, _MetadataOutcome):
        if not _falls_back_to_origin(fetched, hinted=bool(resource_metadata_url)):
            raise _no_document_error(prm_document, fetched)
        auth_server = _origin(server_url)
        _validate_url(auth_server, url_validator, subject="authorization server", caller_supplied=True)
    else:
        resource_meta = fetched.document
        auth_server = fetched.read.authorization_server
        resource = fetched.read.resource

    asm_document = "authorization server metadata"
    fetched_server_meta = await _fetch_first_metadata(
        _asm_candidates(auth_server, caller_supplied=resource_meta is None),
        url_validator,
        transport_factory,
        limits,
        asm_document,
        reads=_reads_nothing,
    )
    if isinstance(fetched_server_meta, _MetadataOutcome):
        raise _no_document_error(asm_document, fetched_server_meta)
    server_meta = fetched_server_meta.document
    if resource_meta is None:
        auth_server = _origin_issuer(server_meta, auth_server)
    try:
        require_declared_issuer(server_meta, auth_server)
    except IssuerNotDeclaredError as exc:
        match exc.reason:
            case IssuerRefusalReason.ABSENT:
                msg = "authorization server metadata declares no issuer"
            case IssuerRefusalReason.MISMATCHED:
                msg = "authorization server metadata declares a different issuer than the one it was fetched for"
            case _:
                assert_never(exc.reason)
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED) from exc

    authorize_url = _required_endpoint(server_meta, ServerMetadataMember.AUTHORIZATION_ENDPOINT, url_validator)
    token_url = _required_endpoint(server_meta, ServerMetadataMember.TOKEN_ENDPOINT, url_validator)
    registration_url = _optional_endpoint(server_meta, ServerMetadataMember.REGISTRATION_ENDPOINT, url_validator)
    revocation_url = _optional_endpoint(server_meta, ServerMetadataMember.REVOCATION_ENDPOINT, url_validator)

    try:
        code_challenge_methods = strict_str_list(server_meta, ServerMetadataMember.CODE_CHALLENGE_METHODS_SUPPORTED)
        auth_methods = strict_str_list(server_meta, ServerMetadataMember.TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED)
    except MetadataListNotStringsError as exc:
        msg = f"authorization server metadata has a malformed {exc.member.value}"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED) from exc
    stated_iss_support = server_meta.get(ServerMetadataMember.AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED.value)
    stated_cimd_support = server_meta.get(ServerMetadataMember.CLIENT_ID_METADATA_DOCUMENT_SUPPORTED.value)
    return ServerMetadata(
        authorize_url=authorize_url,
        token_url=token_url,
        registration_url=registration_url,
        revocation_url=revocation_url,
        # An advisory list that a server malforms should not fail discovery, so it is read leniently.
        scopes_supported=str_list(server_meta.get(ServerMetadataMember.SCOPES_SUPPORTED.value)),
        code_challenge_methods=code_challenge_methods,
        token_endpoint_auth_methods=auth_methods,
        issuer=auth_server,
        iss_parameter_supported=stated_iss_support is True,
        supports_cimd=stated_cimd_support is True,
        resource=resource,
    )


def to_provider_config(
    metadata: ServerMetadata,
    registration: ClientRegistration,
    *,
    scopes: Sequence[str] = (),
    redirect_uri: str | None = None,
    resource: str | None = None,
    limits: RequestLimits | None = None,
) -> ProviderConfig:
    """Fold discovered metadata and client credentials into a ProviderConfig with no identity handler of its own.

    PKCE is enabled unless the server advertises code-challenge methods that exclude S256.
    Because :class:`~apron_auth.client.OAuthClient` issues only S256 challenges, PKCE is disabled rather than
    downgraded to ``plain``.
    The token-endpoint auth method is taken from the registration's ``token_endpoint_auth_method`` when it
    states one, because that value is authoritative for this specific client and may differ from what the
    server advertises server-wide.
    Absent it, a confidential client's method is chosen from the methods the server advertises (preferring
    ``client_secret_post``) and a secretless public client uses ``none``.
    The discovered issuer and its ``iss``-parameter support carry onto the config so the code exchange can
    validate the authorization-response ``iss`` (RFC 9207).
    The RFC 8707 resource indicator defaults to the discovered protected-resource identifier and can be
    overridden by ``resource``.

    The returned config names no built-in provider and allows no provider's identity handler,
    and no parameter changes either.
    An authorization server's host does not decide which identity contract applies to its tokens.

    NOTE: Callers must supply an explicit identity handler to fetch identity with the returned config.
    They should choose a built-in handler only when that provider's API accepts this server's tokens.

    Args:
        metadata: Metadata from :func:`discover`.
        registration: The client's credentials for this authorization server, from
            :func:`register_client` or built around a pre-registered identifier or
            a CIMD client identifier. It carries a secret only for a confidential
            client, and a token-endpoint auth method only when the server
            registered one for this client.
        scopes: Scopes to request.
        redirect_uri: Redirect URI for the authorization flow.
        resource: RFC 8707 resource indicator to audience-bind issued tokens to,
            overriding the discovered :attr:`ServerMetadata.resource`. ``None``
            (the default) selects the discovered identifier rather than clearing
            it — a discovered resource cannot be suppressed here. The resulting
            config carries no resource indicator only when ``resource`` is
            ``None`` and none was discovered.
        limits: The limits on every request sent for this provider.
            Defaults to :class:`~apron_auth.models.RequestLimits`'s own.

    Returns:
        A provider configuration for :class:`~apron_auth.client.OAuthClient`.

    Raises:
        ConfigurationError: If a URL the metadata states carries a credential in its
            authority, ``redirect_uri`` carries a fragment, the effective
            ``resource`` — supplied or discovered — is not a valid absolute URI
            without a fragment, the registration's method disagrees with its
            secret, or the metadata advertises no method the registration can
            satisfy. No discovery runs here, so every fault is a
            disagreement between the arguments. Metadata reaching here is treated
            as the caller's, whatever produced it.
    """
    secret = registration.client_secret
    methods = metadata.code_challenge_methods
    # Default PKCE on when the server advertises no code-challenge methods. RFC
    # 8414 reads an omitted list as "no PKCE", but the MCP spec requires clients
    # to use PKCE (OAuth 2.1 section 7.5.2) and servers to implement OAuth 2.1,
    # so a conformant MCP server supports it even without advertising, and one
    # that genuinely does not ignores the challenge as an unknown parameter.
    # When methods are advertised, honor them: disable if S256 is absent, since
    # OAuthClient issues only S256 challenges.
    use_pkce = "S256" in methods if methods else True
    auth_method = _select_auth_method(
        secret, metadata.token_endpoint_auth_methods, registered=registration.token_endpoint_auth_method
    )
    return ProviderConfig(
        client_id=registration.client_id,
        client_secret=secret,
        authorize_url=metadata.authorize_url,
        token_url=metadata.token_url,
        revocation_url=metadata.revocation_url,
        redirect_uri=redirect_uri,
        scopes=list(scopes),
        use_pkce=use_pkce,
        token_endpoint_auth_method=auth_method,
        issuer=metadata.issuer,
        require_iss=metadata.iss_parameter_supported,
        resource=resource if resource is not None else metadata.resource,
        use_builtin_identity_handler=False,
        limits=limits or RequestLimits(),
    )


async def register_client(
    registration_url: str,
    redirect_uri: str,
    *,
    client_name: str = "apron-auth",
    application_type: ApplicationType | None = None,
    token_endpoint_auth_method: TokenEndpointAuthMethod | None = None,
    url_validator: UrlValidator | None = None,
    transport_factory: TransportFactory | None = None,
    limits: RequestLimits | None = None,
) -> ClientRegistration:
    """Dynamically register an OAuth client (RFC 7591) and return its credentials.

    POSTs a registration request to ``registration_url`` (an authorization server's registration endpoint) and
    returns the issued ``client_id`` plus, for a confidential client, a ``client_secret``.
    The request asks to be registered as a public client where the application type is ``native``, because a
    native client has nowhere to keep a secret, and as a confidential one otherwise.
    A ``token_endpoint_auth_method`` the response states is captured too when this library can perform it,
    and refused otherwise.
    It is authoritative for this client and may differ from the requested method.
    The URL is validated (HTTPS, no userinfo, host not blocked as non-public, ``url_validator``) and the
    request goes through ``transport_factory`` when supplied.
    An error never echoes the response body, which carries the issued secret, and no frame local on its
    traceback states the secret either.

    Args:
        registration_url: The authorization server's registration endpoint.
        redirect_uri: Redirect URI to register for the authorization flow.
        client_name: Human-readable client name sent in the request.
        application_type: The application type to register. When omitted,
            ``native`` is inferred from a loopback ``redirect_uri`` and
            otherwise left unset. Registering ``native`` lets servers that gate
            ``localhost`` redirects on it accept the registration.
        token_endpoint_auth_method: The client authentication method to ask for.
            When omitted, a ``native`` application type asks for ``none`` and
            every other type asks for ``client_secret_post``. The method the
            response states is authoritative either way.
            NOTE: A stated method pre-empts the application type and is asked
            for as stated, so a caller pairing ``native`` with a method that
            requires a secret asks for a native client that keeps one.
        url_validator: Optional policy invoked on the URL before the request.
        limits: The limits on the registration request. Defaults to :class:`~apron_auth.models.RequestLimits`'s own.
        transport_factory: Optional factory controlling the outbound connection.

    Returns:
        The issued client registration. Its credentials are bound to the
        authorization server that minted them; see
        :class:`~apron_auth.models.ClientRegistration` for the caller's
        persistence obligation.

    Raises:
        ConfigurationError: If ``registration_url`` is rejected, ``redirect_uri`` carries
            a credential in its authority, or ``token_endpoint_auth_method`` names a method
            this library cannot perform.
            It is also raised when ``redirect_uri`` states no ``https`` and names no loopback host,
            because a configuration built from the issued registration would refuse that URI, or when
            it carries a fragment, which RFC 6749 section 3.1.2 forbids on a redirection endpoint URI.
        McpRegistrationError: If the request fails in transit, the endpoint returns
            a non-success status, its response is not a JSON object with a usable
            ``client_id``, or the response states a client secret this library
            cannot use, a token-endpoint authentication method it cannot perform,
            or a method that contradicts the secret the response states. Every
            refusal after a success status leaves a registration standing at the
            authorization server, because the server issued credentials this call
            then discards. A ``transport_factory`` that fails is reported here too,
            as a fault that is never retried.
        OAuthError: As raised by ``url_validator`` or ``transport_factory``, unchanged.
    """
    _validate_url(registration_url, url_validator, subject="registration_url", caller_supplied=True)
    _require_no_fragment(redirect_uri, subject="redirect_uri", caller_supplied=True)
    _require_no_authority_credential(redirect_uri, subject="redirect_uri", caller_supplied=True)
    _require_secure_transport(redirect_uri, subject="redirect_uri", caller_supplied=True)
    if application_type is None:
        application_type = _infer_application_type(redirect_uri)
    requested_method = _requested_auth_method(token_endpoint_auth_method, application_type)
    payload = {
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": requested_method,
    }
    if application_type is not None:
        payload["application_type"] = application_type
    limits = limits or RequestLimits()
    client = _opened_client(
        registration_url,
        transport_factory,
        limits,
        subject="registration_url",
        error_cls=McpRegistrationError,
    )
    async with client:
        try:
            answer = await within_request_limit(streamed(client, "POST", registration_url, json=payload), limits)
        except httpx.InvalidURL as exc:
            # The client refuses a URL it cannot send, so no request was made and the argument is at fault.
            error_cls, error_kind = _url_fault(caller_supplied=True)
            raise error_cls(_malformed_url_message("registration_url"), kind=error_kind) from exc
        except httpx.RequestError as exc:
            transport = http_failure(exc)
            msg = f"client registration request failed: {transport.description}"
            raise McpRegistrationError(msg, kind=transport.kind) from exc
        if answer.response.status_code not in (200, 201):
            status = response_failure(answer.response)
            msg = f"client registration failed: {status.description}"
            raise McpRegistrationError(msg, kind=status.kind)
        try:
            # NOTE: The body is read inside the try so it is bound to no local of this frame. The
            # reader raises nothing, so every error caught here is the decoder's.
            stated = _stated_registration(decode_json_body(answer.body))
        except ValueError:
            stated = None
            failure = "client registration returned a response that could not be read"
        else:
            failure = None
    # NOTE: This raise stays outside the except block, so the error carries no context.
    if failure is not None:
        raise McpRegistrationError(failure, kind=FailureKind.REFUSED)
    if stated is None:
        msg = "client registration returned an unexpected response"
        raise McpRegistrationError(msg, kind=FailureKind.REFUSED)
    return _issued_registration(stated)


def cimd_client_id(url: str) -> str:
    """Validate an HTTPS URL as a Client ID Metadata Document (CIMD) client identifier.

    A CIMD client is identified by an HTTPS URL to a metadata document the client hosts, and that URL is sent
    verbatim as the ``client_id`` in the authorization and token requests.
    This enforces the client-identifier URL rules this library can check locally and returns the URL for use
    as a ``client_id``: an ``https`` scheme, a valid port, a path component naming the document, and none of
    the components the specification forbids, which are userinfo, a fragment, and a ``.`` or ``..`` path
    segment.
    A query string is only discouraged, not forbidden, so it is left alone.

    Unlike :func:`discover` and :func:`register_client`, this does not block non-public hosts.
    The URL is the client's own metadata document, which the authorization server resolves and this library
    never fetches, so blocking non-public hosts would reject a legitimate caller-hosted URL.

    Args:
        url: The HTTPS URL of the client's hosted metadata document.

    Returns:
        The validated URL, unchanged, for use as a ``client_id``.

    Raises:
        ConfigurationError: If the URL is malformed or has an invalid port, is
            not ``https``, has no host, carries userinfo or a fragment, names no
            document path beyond a bare ``/``, or contains a ``.`` or ``..``
            path segment.
    """
    try:
        parsed = _parse_url(url)
    except ValueError as exc:
        msg = "CIMD client_id must be a valid URL"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION) from exc
    if parsed.scheme != "https":
        msg = "CIMD client_id must be an https URL"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    if not parsed.hostname:
        msg = "CIMD client_id must be an https URL with a host"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    credential = authority_credential(url)
    match credential:
        case AuthorityCredential.ABSENT:
            pass
        case AuthorityCredential.MALFORMED:
            msg = "CIMD client_id must be a valid URL"
            raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
        case AuthorityCredential.PRESENT:
            msg = "CIMD client_id must not contain a username or password"
            raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
        case _:
            assert_never(credential)
    if has_fragment(url):
        msg = "CIMD client_id must not contain a fragment"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    if not parsed.path.strip("/"):
        msg = "CIMD client_id must be an https URL with a path component"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    # RFC 3986 section 6.2.2 decodes a percent-encoded dot before dot segments are removed, so a segment
    # is compared in its decoded form.
    if any(unquote(segment) in (".", "..") for segment in parsed.path.split("/")):
        msg = "CIMD client_id must not contain a . or .. path segment"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    return url


def _declared_service(
    document: dict[str, Any], must_declare: str, url_validator: UrlValidator | None
) -> _DeclaredService:
    """Return what a protected-resource document states about the service it describes.

    RFC 9728 section 2 makes both statements required, so a document missing either describes no
    service a client could reach. A declared authorization server this library will not fetch describes
    none either, so it is held to the same rules as every other URL discovery reads.

    Args:
        document: The decoded protected-resource metadata.
        must_declare: The identifier the document must declare.
        url_validator: Optional policy invoked on the authorization server the document declares.

    Returns:
        The statements the document makes about the service it describes.

    Raises:
        McpDiscoveryError: If the document declares no authorization server, declares one carrying a
            query or a fragment, declares no resource identifier it is entitled to, or declares an
            authorization server this library will not fetch.
        OAuthError: As raised by ``url_validator``, unchanged.
    """
    # A document naming another resource is untrusted as a whole, so nothing it states about an
    # authorization server is read and none of it reaches the caller's policy.
    resource = _declared_resource(document, must_declare)
    auth_servers = document.get("authorization_servers")
    auth_server = ""
    if isinstance(auth_servers, list):
        auth_server = next((item for item in auth_servers if isinstance(item, str) and item), "")
    if not auth_server:
        msg = "protected resource metadata declares no authorization server"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    # RFC 8414 section 2: an issuer identifier has no query or fragment, and the metadata URL would
    # drop them.
    if has_query(auth_server) or has_fragment(auth_server):
        msg = "protected resource metadata declares an authorization server with a query or a fragment"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    _validate_url(auth_server, url_validator, subject="authorization server", caller_supplied=False)
    return _DeclaredService(auth_server, resource)


def _declared_resource(document: dict[str, Any], must_declare: str) -> str:
    """Return the resource identifier a protected-resource document declares.

    RFC 9728 section 2 makes ``resource`` required, and RFC 8707 section 2 makes it an absolute URI
    without a fragment, because it is what a token's audience is bound to.
    A document stating none, or stating one no audience could name, is refused rather than carried
    onward as an absent indicator, which would silently drop the binding.

    A document naming a service other than the one it came from is refused, which is the impersonation
    defense of RFC 9728 section 7.3: an identifier naming another service would otherwise bind a token
    to that service and leave it replayable there. The comparison is exact, as RFC 9728 section 6
    requires and as the issuer rule beside it already performs it.

    Args:
        document: The decoded protected-resource metadata.
        must_declare: The identifier the document must declare.

    Returns:
        The resource identifier the document declares.

    Raises:
        McpDiscoveryError: If the document declares no resource identifier, declares one that is no
            absolute URI without a fragment, declares one carrying a credential in its authority, or
            declares one naming a service other than the one that served the document.
    """
    resource = document.get("resource")
    if not isinstance(resource, str) or not resource:
        msg = "protected resource metadata declares no resource identifier"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    fault = resource_indicator_fault(resource)
    if fault is not None:
        match fault:
            case ResourceIndicatorFault.FRAGMENT:
                msg = "protected resource metadata declares a resource identifier with a fragment"
            case ResourceIndicatorFault.MALFORMED:
                msg = "protected resource metadata declares a malformed resource identifier"
            case ResourceIndicatorFault.RELATIVE:
                msg = "protected resource metadata declares a resource identifier that is no absolute URI"
            case _:
                assert_never(fault)
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    _require_no_authority_credential(resource, subject="resource", caller_supplied=False)
    if resource != must_declare:
        msg = "protected resource metadata declares a resource identifier that names another resource"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    return resource


def _reads_nothing(document: dict[str, Any], must_declare: None, url_validator: UrlValidator | None) -> None:
    """Read nothing out of a metadata document, for a fetch that holds it to no statement of its own."""
    del document, must_declare, url_validator


def _issued_registration(stated: _StatedRegistration | _UnusableRegistration) -> ClientRegistration:
    """Return the client registration a registration response issued.

    A credential the response states must be one this library can present, so a refusal here discards the
    credentials the authorization server issued and leaves its registration standing.

    Args:
        stated: The credentials the response issued, or the statement this library cannot use.

    Returns:
        The registration the response issued.

    Raises:
        McpRegistrationError: If the response states anything this library cannot use.
    """
    if isinstance(stated, _UnusableRegistration):
        msg = f"client registration states {stated.value}, so the issued credentials were discarded"
        raise McpRegistrationError(msg, kind=FailureKind.REFUSED)
    return ClientRegistration(
        client_id=stated.client_id,
        client_secret=stated.client_secret,
        token_endpoint_auth_method=stated.auth_method,
    )


def _secret_agrees(method: TokenEndpointAuthMethod, secret: SecretStr | None) -> bool:
    """Return whether a client secret's presence agrees with a token-endpoint auth method.

    A method that requires a secret has one to send, and a method that requires none is a public client,
    which carries none.
    A secret is the string it holds, so one holding nothing is no secret and agrees with a public client.
    """
    return method.requires_secret is (stated_client_secret(secret) is not None)


def _stated_auth_method(value: object) -> TokenEndpointAuthMethod | None:
    """Return the token-endpoint auth method a value names, or None when this library performs no such method."""
    try:
        return TokenEndpointAuthMethod(value)
    except ValueError:
        return None


def _stated_registration(body: object) -> _StatedRegistration | _UnusableRegistration | None:
    """Return the credentials a decoded registration response issued, each narrowed to a usable type.

    This decides every statement the response makes that this library cannot use, so credentials come
    back only from a response that is wholly usable. A response stating more than one unusable member
    is reported for the first of them: the client identifier, then the secret, then the method, then a
    method that contradicts the secret.

    NOTE: This must raise nothing. Its frame holds the body and the string the response stated, and a
    frame that raises is on a traceback, whose locals an error reporter records.

    Args:
        body: The decoded registration response.

    Returns:
        The credentials the response issued, the first statement this library cannot use, or ``None``
        where the body is no JSON object and so issues nothing.
    """
    if not isinstance(body, dict):
        return None
    client_id = body.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        return _UnusableRegistration.CLIENT_ID
    secret = body.get("client_secret")
    if secret is not None and not isinstance(secret, str):
        return _UnusableRegistration.CLIENT_SECRET
    stated_method = body.get("token_endpoint_auth_method")
    auth_method = None if stated_method is None else _stated_auth_method(stated_method)
    if stated_method is not None and auth_method is None:
        return _UnusableRegistration.AUTH_METHOD
    client_secret = SecretStr(secret) if secret is not None else None
    if auth_method is not None and not _secret_agrees(auth_method, client_secret):
        return _UnusableRegistration.CONTRADICTED_SECRET
    return _StatedRegistration(auth_method=auth_method, client_id=client_id, client_secret=client_secret)


def _select_auth_method(
    secret: SecretStr | None, advertised: list[str], registered: TokenEndpointAuthMethod | None = None
) -> TokenEndpointAuthMethod:
    """Choose the token-endpoint authentication method for a discovered server.

    A ``registered`` method is authoritative and takes precedence, because it is the method the server
    assigned this specific client (RFC 7591) and may differ from the server-wide advertised set.
    When it is present it is honored, and the advertised set is not consulted.

    Otherwise the method is derived.
    A secretless client is public and uses ``none``, unless the server publishes an explicit method list that
    omits ``none``, which accepts no public client and raises.
    A confidential client uses the first method in :data:`CONFIDENTIAL_AUTH_METHODS` the server advertises.
    A server advertising only methods this library cannot perform is unusable, so this raises rather than
    yielding a config doomed to fail at token exchange.
    When the server advertises nothing, this defaults to ``client_secret_basic``, which is RFC 8414's stated
    default and the one scheme RFC 6749 requires every authorization server to support.

    Args:
        secret: The client secret, or None for a public client.
        advertised: The server's advertised token-endpoint auth methods.
        registered: The method the server registered for this client, or None
            when the registration states none.

    Returns:
        A token-endpoint authentication method.

    Raises:
        ConfigurationError: If the registered method disagrees with the secret's
            presence, or the advertised list cannot be satisfied — omitting
            ``none`` for a public client, or offering only methods this library
            cannot perform for a confidential client.
    """
    if registered is not None:
        return _honor_registered_auth_method(registered, secret)
    if stated_client_secret(secret) is None:
        # A public client authenticates with no credentials ("none"). An empty
        # advertised list means the server published nothing, which we do not
        # treat as a rejection. But an explicit list that omits "none" means the
        # token endpoint requires client authentication, so a public client
        # cannot use it — fail fast rather than emit a config that would be
        # rejected at token exchange.
        if advertised and TokenEndpointAuthMethod.NONE not in advertised:
            msg = "MCP server does not accept a public client at its token endpoint"
            raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
        return TokenEndpointAuthMethod.NONE
    if not advertised:
        return TokenEndpointAuthMethod.CLIENT_SECRET_BASIC
    for method in CONFIDENTIAL_AUTH_METHODS:
        if method in advertised:
            return method
    msg = "MCP server requires an unsupported client authentication method"
    raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)


def _honor_registered_auth_method(
    registered: TokenEndpointAuthMethod, secret: SecretStr | None
) -> TokenEndpointAuthMethod:
    """Return the method the server registered for this client, if its secret agrees.

    The registered method (RFC 7591) is authoritative for the client, so this honors it.
    It raises rather than yielding an internally inconsistent config when the method and the secret disagree.
    A public client must carry no secret, because the secret would be attached to requests that present no
    client authentication.
    This checks whatever pair it is given, because the method and the secret can come from any registration
    the caller holds.

    Args:
        registered: The method the server registered for this client.
        secret: The client secret, or None for a public client.

    Returns:
        The registered token-endpoint authentication method.

    Raises:
        ConfigurationError: If the method disagrees with the secret's presence.
    """
    if _secret_agrees(registered, secret):
        return registered
    match registered:
        case TokenEndpointAuthMethod.NONE:
            msg = "MCP server registered a public client (none) but issued a client secret"
        case TokenEndpointAuthMethod.CLIENT_SECRET_BASIC | TokenEndpointAuthMethod.CLIENT_SECRET_POST:
            msg = "MCP server registered a confidential auth method but issued no client secret"
        case _:
            assert_never(registered)
    raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)


def _parse_url(url: str) -> ParseResult:
    """Parse a URL and validate its port.

    Raises:
        ValueError: If the URL is malformed, or its port is out of range or not a number.
    """
    parsed = urlparse(url)
    # The parser validates the port only when it is read.
    _ = parsed.port
    return parsed


def _is_blocked_host(host: str) -> bool:
    """Return whether host is empty, localhost, or an IP address that is not globally reachable.

    The address registry decides what is globally reachable, so a range that is neither private
    nor reserved, such as shared address space, is still blocked.
    Reserved and multicast space stay blocked explicitly, because the registry counts parts of
    them as global, such as the NAT64 prefix that embeds any IPv4 address.
    An IPv4-mapped IPv6 address is classified as the IPv4 address it maps.
    """
    host = host_name(host)
    if not host or is_localhost_name(host):
        return True
    address = parse_ip(host)
    if address is None:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not address.is_global or address.is_reserved or address.is_multicast


def _infer_application_type(redirect_uri: str) -> ApplicationType | None:
    """Return ``native`` for a loopback redirect URI, else ``None``.

    A loopback host is the RFC 8252 signature of a native or command-line client.
    Any other redirect leaves the value unset, so the registration request is byte-identical to one
    that never considered it.
    """
    try:
        host = urlparse(redirect_uri).hostname or ""
    except ValueError:
        return None
    return ApplicationType.NATIVE if is_loopback_host(host) else None


def _opened_client(
    url: str,
    transport_factory: TransportFactory | None,
    limits: RequestLimits,
    *,
    subject: str,
    error_cls: type[OAuthError],
) -> httpx.AsyncClient:
    """Return the HTTP client for one fetch, refusing in this phase's terms when it cannot be built.

    Args:
        url: The URL the client will fetch, which selects the transport.
        transport_factory: Optional factory returning the transport for ``url``.
        limits: The limits in force for the fetch.
        subject: What the URL is, for a refusal.
        error_cls: The error this phase refuses with.

    Returns:
        The client, which the caller closes.

    Raises:
        OAuthError: Of ``error_cls``, if the client cannot be built, or as the transport factory raised it
            when that is one of this library's errors, so a caller's own class reaches the caller.
    """
    try:
        return discovery_client(url, transport_factory, limits)
    except OAuthError:
        raise
    except NoTransportError:
        msg = f"MCP OAuth was given no outbound connection ({subject})"
        raise error_cls(msg, kind=FailureKind.UNEXPECTED) from None
    except Exception as exc:
        # Building the client calls the caller's transport factory. Whether it refused the connection by
        # policy or failed, the fault is not the server's and is not an outage, so it is never retried.
        # Its own text can carry detail the caller did not mean to surface, so only the chain holds it.
        msg = f"MCP OAuth could not open a connection ({subject})"
        raise error_cls(msg, kind=FailureKind.UNEXPECTED) from exc


def _malformed_url_message(subject: str) -> str:
    """Return the one wording for a URL this library cannot read or send, naming what the URL is.

    Args:
        subject: What the URL is, which the caller names so a refusal says which URL failed.

    Returns:
        The refusal text.
    """
    return f"MCP OAuth received a malformed URL ({subject})"


def _requested_auth_method(
    stated: TokenEndpointAuthMethod | None, application_type: ApplicationType | None
) -> TokenEndpointAuthMethod:
    """Return the token-endpoint authentication method to ask a registration for.

    A method the caller stated is asked for as stated, so a caller who knows what their server
    registers is not held to the derivation.
    Absent one, a native client cannot keep a client secret (RFC 8252 section 8.4), so it asks to be
    registered as a public client, and every other application type asks for ``client_secret_post``,
    the confidential method this library prefers.

    A stated method is refused here rather than sent, because a server that honored an unperformable
    one would issue credentials this library would then discard, leaving a registration standing.

    Args:
        stated: The method the caller asked for, or None to derive one.
        application_type: The application type the registration declares, or None when it declares none.

    Returns:
        The method to request.

    Raises:
        ConfigurationError: If the caller stated a method this library cannot perform.
    """
    if stated is None:
        if application_type == ApplicationType.NATIVE:
            return TokenEndpointAuthMethod.NONE
        return TokenEndpointAuthMethod.CLIENT_SECRET_POST
    performable = _stated_auth_method(stated)
    if performable is None:
        msg = "token_endpoint_auth_method names a client authentication method this library cannot perform"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    return performable


def _require_no_authority_credential(url: str, *, subject: str, caller_supplied: bool) -> None:
    """Refuse a URL whose authority carries a credential, by the fault class its source decides.

    Args:
        url: The URL to check.
        subject: What the URL is, for the refusal.
        caller_supplied: The URL is an argument of this library's caller, or derives
            from one, not a member of a fetched document.

    Raises:
        ConfigurationError: If a caller-supplied URL carries a credential or cannot be read.
        McpDiscoveryError: If a document-supplied URL carries a credential or cannot be read.
    """
    error_cls, kind = _url_fault(caller_supplied=caller_supplied)
    credential = authority_credential(url)
    match credential:
        case AuthorityCredential.ABSENT:
            return
        case AuthorityCredential.MALFORMED:
            raise error_cls(_malformed_url_message(subject), kind=kind)
        case AuthorityCredential.PRESENT:
            msg = f"MCP OAuth refused a URL that carries userinfo ({subject})"
            raise error_cls(msg, kind=kind)
        case _:
            assert_never(credential)


def _require_no_fragment(url: str, *, subject: str, caller_supplied: bool) -> None:
    """Refuse a URL that carries a fragment, by the fault class its source decides.

    RFC 6749 sections 3.1, 3.1.2 and 3.2 state that an endpoint URI carries no fragment component, and
    RFC 8414 section 2 states it of an issuer identifier. A model refusing the same value cannot name
    the fault, because it does not know whether the value came from the caller or from a document, so
    the rule runs here as well as there.

    Args:
        url: The URL to check.
        subject: What the URL is, for the refusal.
        caller_supplied: The URL is an argument of this library's caller, or derives
            from one, not a member of a fetched document.

    Raises:
        ConfigurationError: If a caller-supplied URL carries a fragment.
        McpDiscoveryError: If a document-supplied URL carries a fragment.
    """
    if has_fragment(url):
        error_cls, kind = _url_fault(caller_supplied=caller_supplied)
        msg = f"MCP OAuth refused a URL that carries a fragment ({subject})"
        raise error_cls(msg, kind=kind)


def _require_secure_transport(url: str, *, subject: str, caller_supplied: bool) -> None:
    """Refuse a URL that states no protection for what a request carries.

    Plain HTTP on a loopback host states protection, under the OAuth 2.1 section 1.5 rule for a redirect
    URI rather than the stricter rule for an authorization server endpoint.
    The fault class is decided by where the URL came from.

    Args:
        url: The URL to check.
        subject: What the URL is, for the refusal.
        caller_supplied: The URL is an argument of this library's caller, or derives
            from one, not a member of a fetched document.

    Raises:
        ConfigurationError: If a caller-supplied URL states no protection.
        McpDiscoveryError: If a document-supplied URL states no protection.
    """
    if uses_secure_transport(url):
        return
    error_cls, kind = _url_fault(caller_supplied=caller_supplied)
    msg = f"MCP OAuth requires HTTPS, or HTTP on a loopback host ({subject})"
    raise error_cls(msg, kind=kind)


def _url_fault(*, caller_supplied: bool) -> tuple[type[OAuthError], FailureKind]:
    """Return the error class and kind for a URL this library will not fetch, by where the URL came from.

    A URL this library's caller passed, or one derived from it, cannot work as
    passed. A URL a fetched document named is refused, and the document's error is
    the discovery error, because discovery is the phase that reads a URL out of a
    document.
    """
    if caller_supplied:
        return ConfigurationError, FailureKind.CONFIGURATION
    return McpDiscoveryError, FailureKind.REFUSED


def _required_endpoint(
    document: dict[str, Any], member: ServerMetadataMember, url_validator: UrlValidator | None
) -> str:
    """Return the URL a required authorization server endpoint states.

    RFC 8414 section 2 requires the endpoint, so metadata stating no URL this library will use for it is
    incomplete and ends discovery. The refusal names the member, which is what an operator reads in the
    document.

    Args:
        document: The decoded authorization server metadata.
        member: The required endpoint member to read.
        url_validator: Optional policy invoked on the URL the member states.

    Returns:
        The URL, once it passes.

    Raises:
        McpDiscoveryError: If the member states no URL, states a value that is not a string, or states
            a URL this library will not use.
        OAuthError: As a caller's own hook raised it.
    """
    # The member is required, so an omitted one, a null and an empty string are the same answer.
    url = document.get(member.value)
    if url is None or url == "":
        msg = f"authorization server metadata states no {member.value}"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    # A value of another type states the member, so it is refused for what it is rather than as a URL
    # this library could not parse.
    if not isinstance(url, str):
        msg = f"authorization server metadata states a {member.value} that is not a URL"
        raise McpDiscoveryError(msg, kind=FailureKind.REFUSED)
    _validate_url(url, url_validator, subject=member.value, caller_supplied=False)
    return url


def _optional_endpoint(
    document: dict[str, Any], member: ServerMetadataMember, url_validator: UrlValidator | None
) -> str | None:
    """Return the URL an optional authorization server endpoint states, or ``None`` where it states none usable.

    RFC 8414 section 2 requires no such endpoint, so the metadata is complete without one. A value this
    library will not use therefore costs that endpoint alone rather than ending discovery, whether this
    library's own rules or the caller's policy refused it, and whether the value is a URL at all.
    A document stating the member at all and a document stating none are different answers, so only the
    first is logged, because the return value cannot tell them apart. A value this library refused is
    logged at WARNING. A member holding no value is logged at DEBUG, because it carries no mistake for
    an operator to correct.

    Args:
        document: The decoded authorization server metadata.
        member: The optional endpoint member to read.
        url_validator: Optional policy invoked on the URL the member states.

    Returns:
        The URL, or ``None`` where the member states none this library will use.
    """
    # A member the document states holds a value, so only an omitted member is silent.
    if member.value not in document:
        return None
    url = document[member.value]
    # A null and an empty string are what a serializer writes for a field it holds no value for, so
    # neither states a mistake an operator could correct. The spelling is named, because the line's one
    # job is to answer why this endpoint is absent.
    if url is None or url == "":
        spelling = "a null" if url is None else "an empty string"
        logger.debug("MCP discovery: authorization server metadata states %s for %s", spelling, member.value)
        return None
    # A refusal's own text can name a caller's policy, so only the member is stated.
    refused = "MCP discovery: authorization server metadata states a %s this library will not use"
    if not isinstance(url, str):
        logger.warning(refused, member.value)
        return None
    try:
        _validate_url(url, url_validator, subject=member.value, caller_supplied=False)
    except OAuthError:
        logger.warning(refused, member.value)
        return None
    return url


def _validate_url(url: str, url_validator: UrlValidator | None, *, subject: str, caller_supplied: bool) -> None:
    """Refuse an MCP OAuth URL that will not be requested, by this library's rules and then the caller's.

    A URL is refused when it is malformed, not HTTPS, carries userinfo, carries a fragment, or targets
    a host that is not globally reachable.
    The caller's policy then sees a URL that passed those, and decides for every URL whatever its source.
    The host is the HTTP client's own, so the host rule answers for the request that would be sent rather
    than for a second reading of the URL. A URL the client cannot read names no host and is malformed.
    Every URL is held to HTTPS, with no loopback allowance and no plain-HTTP waiver, because OAuth 2.1
    section 1.5 requires HTTPS for every authorization server endpoint.

    Args:
        url: The URL to check.
        url_validator: Optional policy invoked on a URL that passed this library's own rules.
        subject: What the URL is, for a refusal.
        caller_supplied: The caller chose this value, rather than passing on one the other side chose.

    NOTE: This refuses one URL. Whether that ends the operation is the caller's to decide, and a metadata
    fetch lets a refused hint cost only its turn.

    Raises:
        ConfigurationError: If a URL the caller chose is refused.
        McpDiscoveryError: If a URL the other side chose is refused.
        OAuthError: As raised by ``url_validator``, unchanged.
    """
    error_cls, kind = _url_fault(caller_supplied=caller_supplied)
    try:
        parsed = _parse_url(url)
    except ValueError as exc:
        raise error_cls(_malformed_url_message(subject), kind=kind) from exc
    if parsed.scheme != "https":
        msg = f"MCP OAuth requires HTTPS URLs ({subject})"
        raise error_cls(msg, kind=kind)
    _require_no_authority_credential(url, subject=subject, caller_supplied=caller_supplied)
    _require_no_fragment(url, subject=subject, caller_supplied=caller_supplied)
    host = url_host(url)
    if not host:
        raise error_cls(_malformed_url_message(subject), kind=kind)
    if _is_blocked_host(host):
        msg = f"MCP OAuth blocked a non-public host ({subject})"
        raise error_cls(msg, kind=kind)
    if url_validator is None:
        return
    try:
        url_validator(url)
    except OAuthError:
        raise
    except Exception as exc:
        # The policy's own text can carry detail the caller did not mean to surface, so the chain holds it
        # and the message does not.
        msg = f"MCP OAuth refused a URL by caller policy ({subject})"
        raise error_cls(msg, kind=kind) from exc


def _without_dot_segments(path: str) -> str:
    """Return a path with its complete ``.`` and ``..`` segments removed, per RFC 3986 section 5.2.4.

    Only a segment that is exactly ``.`` or ``..`` is removed, so ``..;realm=blue`` is an ordinary
    segment. An empty segment is part of the path and is kept, because ``/a//b`` and ``/a/b`` name
    different resources. A path ending in a dot segment keeps its terminating slash.

    Args:
        path: The path component of a URL, which is empty or begins with ``/``.

    Returns:
        The path the segments resolve to.
    """
    segments = path.split("/")
    resolved = [segments[0]]
    for index, segment in enumerate(segments[1:], start=1):
        last = index == len(segments) - 1
        if segment == ".":
            if last:
                resolved.append("")
        elif segment == "..":
            if len(resolved) > 1:
                resolved.pop()
            if last:
                resolved.append("")
        else:
            resolved.append(segment)
    return "/".join(resolved)


def _resource_identifier(server_url: str) -> str:
    """Return the RFC 9728 resource identifier a server URL names, in the one form that identifies it.

    The authority is the origin's, so neither the case of the host nor a port the scheme makes default
    decides which resource is named. The path has its dot segments resolved and any terminating slash
    removed, which RFC 3986 section 5.2.4 and RFC 9728 section 3.1 require. The query is part of the
    identifier, because RFC 9728 section 3 inserts the well-known segment ahead of it.

    Args:
        server_url: A URL whose authority the HTTP client can read, and whose port this library has
            accepted.

    Returns:
        The resource identifier, which a token's audience can name.

    Raises:
        ConfigurationError: If the identifier states a character RFC 3986 does not allow in it. The
            identifier derives from an argument the caller holds, so the fault is the caller's.
    """
    parsed = urlsplit(server_url)
    origin = _origin(server_url)
    path = _without_dot_segments(parsed.path).rstrip("/")
    identifier = f"{origin}{path}?{parsed.query}" if parsed.query else f"{origin}{path}"
    if resource_indicator_fault(identifier) is not None:
        msg = "MCP OAuth requires a server URL that names a resource identifier (server_url)"
        raise ConfigurationError(msg, kind=FailureKind.CONFIGURATION)
    return identifier


def _prm_candidates(resource_metadata_url: str | None, server_url: str) -> list[_Candidate[str]]:
    """Return the ordered RFC 9728 protected-resource-metadata URLs to try, each with its source.

    The hint's value is the server's: the caller reads it out of a ``WWW-Authenticate`` challenge and only
    passes it on. RFC 9728 makes it a hint, and the well-known locations below it are its fallback.

    Each candidate carries the one resource identifier a document served there must declare, which is what
    refuses a document naming another service. RFC 9728 section 3.3 holds a well-known location to the
    identifier the well-known segment was inserted into, and a hint to the identifier ``server_url`` names.

    NOTE: A location is dialed with the authority its own source wrote, so a caller's policy and the
    transport read the string they were given rather than a rewriting of it.

    Raises:
        ConfigurationError: If ``server_url`` names no usable resource identifier.
    """
    parsed = urlsplit(server_url)
    scoped = _resource_identifier(server_url)
    origin = _origin(server_url)
    path = urlsplit(scoped).path

    candidates: list[_Candidate[str]] = []
    if resource_metadata_url:
        candidates.append(_Candidate(resource_metadata_url, caller_supplied=False, is_hint=True, must_declare=scoped))
    if path or parsed.query:
        candidates.append(
            _Candidate(
                urlunsplit((parsed.scheme, parsed.netloc, f"{_WELL_KNOWN_PRM}{path}", parsed.query, "")),
                caller_supplied=True,
                is_hint=False,
                must_declare=scoped,
            )
        )
    candidates.append(
        _Candidate(
            urlunsplit((parsed.scheme, parsed.netloc, _WELL_KNOWN_PRM, "", "")),
            caller_supplied=True,
            is_hint=False,
            must_declare=origin,
        )
    )
    return candidates


def _asm_candidates(auth_server: str, *, caller_supplied: bool) -> list[_Candidate[None]]:
    """Return the ordered RFC 8414 metadata URLs to try, with OIDC fallback, each with its source.

    A terminating slash on the identifier's path is removed before the well-known segment is inserted,
    as RFC 8414 section 3.1 requires. The identifier itself is not changed.

    No candidate is a hint: they differ only in where this library looks, so a refusal applies to all of
    them.

    Args:
        auth_server: The authorization server identifier the URLs derive from.
        caller_supplied: The identifier derives from an argument of this library's caller rather than from
            a fetched document, so a refusal of a URL is a fault in the caller's own configuration.
    """
    parsed = urlsplit(auth_server)
    base = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path.rstrip("/")
    urls = (
        [
            urljoin(base, f"{_WELL_KNOWN_ASM}{path}"),
            urljoin(base, f"{_WELL_KNOWN_OIDC}{path}"),
            urljoin(base, f"{path}{_WELL_KNOWN_OIDC}"),
        ]
        if path
        else [urljoin(base, _WELL_KNOWN_ASM), urljoin(base, _WELL_KNOWN_OIDC)]
    )
    # RFC 8414 section 3.3 holds an authorization server document to its issuer through a separate rule,
    # so no candidate here states an identifier of its own.
    return [_Candidate(url, caller_supplied=caller_supplied, is_hint=False, must_declare=None) for url in urls]


def _reported_outcome(observed: Sequence[_MetadataOutcome]) -> _MetadataOutcome:
    """Return the outcome a metadata fetch reports, given what each candidate showed.

    A retryable outcome decides, because the fallback locations answer a client error as a rule.
    An outage must not be hidden by one of them.
    Among the outcomes that are not retryable, the highest-ranked fault decides.
    The first candidate to show the deciding fault is the one reported.
    An empty sequence reports that no candidate could be fetched.

    Args:
        observed: What each candidate showed, in the order they were tried.

    NOTE: A retryable outcome decides although its own fault may say least about the document. A
    not-found that names a time to come back is reported over a document that did not decode.

    Returns:
        The outcome to report.
    """
    if not observed:
        return _MetadataOutcome(_MetadataFault.UNAVAILABLE, FailureKind.REFUSED)
    retryable = next((outcome for outcome in observed if outcome.kind.retryable), None)
    if retryable is not None:
        return retryable
    return max(observed, key=lambda outcome: outcome.fault.rank)


def _origin(url: str) -> str:
    """Return the origin a URL names, in the one form that identifies it, so that two URLs can be compared.

    NOTE: This is a comparison key, not a prefix to build a request URL on. A candidate URL keeps the
    authority its own source wrote, so a caller's policy and transport see the string they were given.

    The scheme is lowercased and a port the scheme makes default is omitted, which RFC 3986 sections 3.2.3
    and 6.2.2.1 state do not change which server a URL names. The host is read in the form the request
    would dial it, so an internationalized name reads as its ASCII form and an address literal as the
    shortest form of that address (RFC 5952 section 4). The path, query, fragment and any userinfo are
    dropped.

    Args:
        url: A URL whose authority the HTTP client can read, and whose port this library has accepted.

    Returns:
        The origin, with an address literal in the brackets the URL syntax requires.
    """
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = url_host(url)
    address = parse_ip(host)
    if address is not None:
        host = f"[{address}]" if address.version == _BRACKETED_IP_VERSION else str(address)
    port = parsed.port
    authority = host if port is None or port == _DEFAULT_PORTS.get(scheme) else f"{host}:{port}"
    return f"{scheme}://{authority}"


def _origin_issuer(document: dict[str, Any], origin: str) -> str:
    """Return an identifier to hold the document to: its own issuer where that names ``origin``, else ``origin``.

    An origin read as an authorization server is this library's own construction rather than an identifier
    a document declared, so every spelling of that origin names the same server. RFC 6454 section 4 makes
    an origin a scheme, a host and an effective port, and nothing else. The declared spelling becomes the
    identifier, because RFC 9207 compares an authorization response's ``iss`` to it exactly.

    An identifier that states a credential, a path below the root, a query or a fragment states something
    the origin does not, as does an authority no HTTP client can read. None of those names the origin, so
    each yields ``origin`` itself.

    NOTE: This widens what the issuer check accepts; it performs no check of its own. The caller must still
    hold the document to the identifier returned, which is what refuses a document naming another server.

    Args:
        document: The decoded authorization server metadata.
        origin: The origin the document was fetched for.

    Returns:
        The declared issuer where it names ``origin``, and ``origin`` itself otherwise.
    """
    issuer = document.get(ServerMetadataMember.ISSUER.value)
    if not isinstance(issuer, str) or authority_credential(issuer) is not AuthorityCredential.ABSENT:
        return origin
    if has_query(issuer) or has_fragment(issuer) or urlsplit(issuer).path not in ("", "/"):
        return origin
    return issuer if _origin(issuer) == origin else origin


def _falls_back_to_origin(outcome: _MetadataOutcome, *, hinted: bool) -> bool:
    """Return whether a protected-resource metadata fetch that found no document reads the server's origin.

    The MCP authorization specification of 2025-03-26 predates protected-resource metadata, so a server
    that publishes none may still state its OAuth endpoints at its own origin. Only a document the server
    says it does not serve says that, and only where the caller named no document of its own.

    Args:
        outcome: What the fetch showed.
        hinted: The caller passed a protected-resource metadata URL, which names a document and so names a
            server that publishes one.

    Returns:
        Whether the origin is read as the server's own authorization server.

    NOTE: A fault that may pass on retry stops the fallback although the fault itself says the document is
    not published. A not-found that states when to come back is a throttle rather than an answer about the
    document.
    """
    return not hinted and outcome.fault is _MetadataFault.UNPUBLISHED and not outcome.kind.retryable


def _no_document_error(what: str, outcome: _MetadataOutcome) -> McpDiscoveryError:
    """Return the error for a metadata fetch that yielded no document.

    Args:
        what: The document that was fetched.
        outcome: What the fetch showed.

    Returns:
        The error naming the document and the fault that says most about it.
    """
    return McpDiscoveryError(f"{what} {outcome.fault.value}", kind=outcome.kind)


def _costs_only_its_turn(candidate: _Candidate[Any], what: str) -> bool:
    """Return whether this candidate's refusal costs it only its turn.

    A hint is what the well-known locations are the fallback for, so a hint's refusal leaves them to try.
    Every other candidate's refusal decides the fetch.
    The skip is logged.

    Args:
        candidate: The candidate that cannot be used.
        what: The document being fetched, for the debug line.

    Returns:
        Whether the refusal leaves the remaining candidates to try.
    """
    if not candidate.is_hint:
        return False
    logger.debug("MCP discovery: %s hint cannot be used, so the remaining candidates are tried", what)
    return True


async def _fetch_first_metadata(
    candidates: Sequence[_Candidate[_Declares]],
    url_validator: UrlValidator | None,
    transport_factory: TransportFactory | None,
    limits: RequestLimits,
    what: str,
    *,
    reads: Callable[[dict[str, Any], _Declares, UrlValidator | None], _Reads],
) -> _FetchedMetadata[_Declares, _Reads] | _MetadataOutcome:
    """Fetch the first candidate URL that yields a JSON object, or state why none did.

    Tries each URL in order through a per-URL client from ``transport_factory``,
    skipping request errors, non-200 responses, and non-object bodies. A hint that
    cannot be used at all loses its turn the same way, whatever made it unusable,
    so one hint cannot decide the whole fetch. Each skip is logged at debug with a
    non-sensitive reason.

    Args:
        candidates: The URLs to try, in order, each with its source.
        url_validator: Optional policy invoked on each URL before it is requested.
        transport_factory: Optional factory controlling the outbound connection.
        limits: The limits in force for each candidate's fetch.
        what: The document this fetches, for the error and the debug lines.
        reads: What this fetch reads out of a decoded document, which refuses a document it cannot read.
            It is given the same ``url_validator`` as the candidate URLs, so one policy decides both.
            A refusal of a hint's document costs the hint its turn, and a refusal of any other
            candidate's decides the fetch.

    Returns:
        The first candidate's body that is a JSON object, with what the candidate that served it holds
        the document to and what ``reads`` read from it, or, where no candidate yielded one, the fault
        that says most about the document and what it says about a retry.

    Raises:
        ConfigurationError: If a candidate the caller chose, and that is no hint, cannot be used.
        McpDiscoveryError: If a candidate the other side chose, and that is no hint, cannot be used, or
            if ``reads`` refuses the document a candidate that is no hint served.
        OAuthError: As a caller's own hook raised it, for a candidate that is no hint.
    """
    observed: list[_MetadataOutcome] = []
    unreadable = _MetadataOutcome(_MetadataFault.UNREADABLE, FailureKind.REFUSED)
    for candidate in candidates:
        url, caller_supplied = candidate.url, candidate.caller_supplied
        subject = f"{what} URL"
        try:
            _validate_url(url, url_validator, subject=subject, caller_supplied=caller_supplied)
            client = _opened_client(url, transport_factory, limits, subject=subject, error_cls=McpDiscoveryError)
        except OAuthError:
            if not _costs_only_its_turn(candidate, what):
                raise
            continue
        async with client:
            try:
                answer = await within_request_limit(streamed(client, "GET", url), limits)
            except httpx.InvalidURL as exc:
                # A URL the client refuses is malformed input rather than a dead candidate, so it ends the
                # fetch, unless it is the hint, which cannot decide the fetch however it proves unusable.
                if _costs_only_its_turn(candidate, what):
                    continue
                error_cls, error_kind = _url_fault(caller_supplied=caller_supplied)
                raise error_cls(_malformed_url_message(subject), kind=error_kind) from exc
            except httpx.RequestError as exc:
                transport = http_failure(exc)
                logger.debug("MCP discovery: %s request failed (%s)", what, transport.description)
                observed.append(_MetadataOutcome(_MetadataFault.UNAVAILABLE, transport.kind))
                continue
            response = answer.response
            if response.status_code != 200:
                status = response_failure(response)
                logger.debug("MCP discovery: %s returned HTTP %d", what, response.status_code)
                # A refusal may guard a document that exists.
                # A redirect this library will not follow says nothing about one either.
                serves_no_document = response.status_code in _ABSENT_DOCUMENT_STATUSES
                fault = _MetadataFault.UNPUBLISHED if serves_no_document else _MetadataFault.UNAVAILABLE
                observed.append(_MetadataOutcome(fault, status.kind))
                continue
            try:
                payload = decode_json_body(answer.body)
            except ValueError:
                logger.debug("MCP discovery: %s returned a body that could not be read", what)
                observed.append(unreadable)
                continue
            if isinstance(payload, dict):
                try:
                    read = reads(payload, candidate.must_declare, url_validator)
                except OAuthError:
                    if not _costs_only_its_turn(candidate, what):
                        raise
                    continue
                return _FetchedMetadata(payload, candidate.must_declare, read)
            logger.debug("MCP discovery: %s returned a non-object JSON body", what)
            observed.append(unreadable)
    return _reported_outcome(observed)
