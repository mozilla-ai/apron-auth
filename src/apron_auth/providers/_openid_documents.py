"""Fetch an OpenID provider's configuration document and check the issuer and the URLs it publishes."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, assert_never
from urllib.parse import urlparse

import httpx

from apron_auth._discovery import (
    IssuerNotDeclaredError,
    IssuerRefusalReason,
    NoTransportError,
    ServerMetadataMember,
    discovery_client,
    require_declared_issuer,
)
from apron_auth._http_errors import http_failure, response_failure
from apron_auth._json_body import decode_json_body
from apron_auth._limits import streamed, within_request_limit
from apron_auth._urls import AuthorityCredential, authority_credential, has_fragment
from apron_auth.errors import FailureKind, OidcDiscoveryError

if TYPE_CHECKING:
    from apron_auth.models import RequestLimits
    from apron_auth.protocols import TransportFactory

# The logger name is part of the documented interface, so it does not follow __name__.
logger = logging.getLogger("apron_auth.providers.oidc")


def require_url(
    value: Any, *, field: str, allow_insecure_http: bool, caller_supplied: bool, is_issuer: bool = False
) -> str:
    """Require ``value`` to be an absolute URL apron-auth may talk to.

    This is the one URL rule for the issuer, the document URL and every endpoint.
    The value must be a string with a scheme, a host and no fragment.
    A URL that cannot be requested as written is refused here rather than at the fetch.
    It must use ``https`` unless ``allow_insecure_http`` is set.
    It carries no userinfo, because a request would present that as a credential.
    An issuer also has no query (OpenID Connect Discovery 1.0 section 4.1).

    Args:
        value: The raw value to check.
        field: What the value is, for the error and the warning.
        allow_insecure_http: Let an ``http`` URL through, logging a WARNING.
        caller_supplied: The caller chose this value, or this library derived it from one the caller
            chose. A value the other side chose is not the caller's even where the caller passes it on,
            because a refusal of it names no fault the caller can fix.
        is_issuer: Apply the stricter issuer rules.

    Returns:
        ``value``, once it passes.

    Raises:
        OidcDiscoveryError: If ``value`` is not an acceptable URL.
    """
    kind = FailureKind.CONFIGURATION if caller_supplied else FailureKind.REFUSED
    if not isinstance(value, str) or not value:
        msg = f"OpenID {field} is not an absolute URL"
        raise OidcDiscoveryError(msg, kind=kind)
    try:
        parsed = urlparse(value)
        hostname = parsed.hostname
        # The port is parsed only when read, so a port that is not a number surfaces here and not at the fetch.
        parsed.port  # noqa: B018
        # The HTTP client's parser is stricter than urlparse, so a URL it cannot request is refused here.
        httpx.URL(value)
    except (ValueError, httpx.InvalidURL) as exc:
        msg = f"OpenID {field} is malformed"
        raise OidcDiscoveryError(msg, kind=kind) from exc
    if not parsed.scheme or not hostname:
        msg = f"OpenID {field} is not an absolute URL"
        raise OidcDiscoveryError(msg, kind=kind)
    scheme = parsed.scheme.lower()
    if scheme == "http" and allow_insecure_http:
        # The caller's opt-in is not named, because this is also reached for a URL whose transport another
        # rule has already accepted.
        logger.warning("OpenID %s is plain http; use for local development only", field)
    elif scheme != "https":
        # The opt-in is not named, because callers of this rule do not share one.
        msg = f"OpenID {field} must use https (plain http is for local development, and has to be opted into)"
        raise OidcDiscoveryError(msg, kind=kind)
    if has_fragment(value):
        msg = f"OpenID {field} must not carry a fragment"
        raise OidcDiscoveryError(msg, kind=kind)
    credential = authority_credential(value)
    match credential:
        case AuthorityCredential.ABSENT:
            pass
        case AuthorityCredential.MALFORMED:
            msg = f"OpenID {field} is malformed"
            raise OidcDiscoveryError(msg, kind=kind)
        case AuthorityCredential.PRESENT:
            msg = f"OpenID {field} must not carry userinfo"
            raise OidcDiscoveryError(msg, kind=kind)
        case _:
            assert_never(credential)
    if is_issuer and "?" in value:
        msg = f"OpenID {field} must not carry a query"
        raise OidcDiscoveryError(msg, kind=kind)
    return value


def require_openid_issuer(document: dict[str, Any], expected: str) -> None:
    """Require an OpenID provider's configuration document to declare ``expected`` as its issuer.

    OpenID Connect Discovery 1.0 section 4.3 requires the declared issuer to be identical to the one the document
    was fetched for, and it is compared exactly.

    Args:
        document: The decoded configuration document.
        expected: The issuer identifier the document must declare.

    Raises:
        OidcDiscoveryError: If the document declares no issuer or a different one.
    """
    try:
        require_declared_issuer(document, expected)
    except IssuerNotDeclaredError as exc:
        match exc.reason:
            case IssuerRefusalReason.ABSENT:
                msg = "OpenID provider configuration declares no issuer"
            case IssuerRefusalReason.MISMATCHED:
                msg = "OpenID provider configuration declares a different issuer than the one it was fetched for"
            case _:
                assert_never(exc.reason)
        raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED) from exc


def required_member_url(
    document: dict[str, Any], *, member: ServerMetadataMember, field: str, allow_insecure_http: bool
) -> str:
    """Return the URL a required member of a fetched document names.

    The member is required, so a document naming nothing usable there is incomplete and is refused.
    An unacceptable URL is a refusal of what the provider published, not a fault in the
    caller's configuration.

    Args:
        document: The configuration document.
        member: The document member to read.
        field: What the URL is, for the error and the warning.
        allow_insecure_http: Let an ``http`` URL through, logging a WARNING.

    Returns:
        The URL, once it passes.

    Raises:
        OidcDiscoveryError: If the document names nothing at ``member``, or names an unacceptable URL.
    """
    # The member is required, so an omitted one, a null and an empty string are the same answer.
    value = document.get(member.value)
    if value is None or value == "":
        msg = f"OpenID provider configuration names no {field}"
        raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED)
    return require_url(value, field=field, allow_insecure_http=allow_insecure_http, caller_supplied=False)


def optional_member_url(
    document: dict[str, Any], *, member: ServerMetadataMember, field: str, allow_insecure_http: bool
) -> str | None:
    """Return the URL an optional member of a fetched document names, or ``None`` where it names none usable.

    The member is optional, so the document is complete without it. A value this library will not use
    therefore costs that one member rather than the whole document, whether this library refused the URL
    or the value is no URL at all.
    A document stating the member at all and a document omitting it are different answers, so only the
    first is logged, because the return value cannot tell them apart. A value this library refused is
    logged at WARNING. A member holding no value is logged at DEBUG, because it carries no mistake for
    an operator to correct.

    Args:
        document: The configuration document.
        member: The document member to read.
        field: What the URL is, for the warning.
        allow_insecure_http: Let an ``http`` URL through, logging a WARNING.

    Returns:
        The URL, or ``None`` where the document omits the member or names none this library will use.
    """
    # A member the document states holds a value, so only an omitted member is silent.
    if member.value not in document:
        return None
    value = document[member.value]
    # A null and an empty string are what a serializer writes for a field it holds no value for, so
    # neither states a mistake an operator could correct. The spelling is named, because the line's one
    # job is to answer why this endpoint is absent.
    if value is None or value == "":
        spelling = "a null" if value is None else "an empty string"
        logger.debug("OpenID provider configuration states %s for the %s", spelling, field)
        return None
    try:
        return require_url(value, field=field, allow_insecure_http=allow_insecure_http, caller_supplied=False)
    except OidcDiscoveryError:
        # NOTE: A refusal's own text must not be logged, so only the member is named.
        logger.warning("OpenID provider configuration states a %s this library will not use", field)
        return None


async def fetch_document(url: str, transport_factory: TransportFactory | None, limits: RequestLimits) -> dict[str, Any]:
    """Fetch the configuration document at ``url``.

    Redirects are not followed, so the request goes to ``url`` and nowhere else.

    Args:
        url: The document URL, already validated.
        transport_factory: Optional factory controlling the outbound connection.
        limits: The limits in force for the fetch.

    Returns:
        The document as a JSON object.

    Raises:
        OidcDiscoveryError: If the transport factory refuses the connection, the request fails,
            the response is not HTTP 200, or its body is not a JSON object.
    """
    try:
        client = discovery_client(url, transport_factory, limits)
    except NoTransportError:
        msg = "could not fetch the OpenID provider configuration (transport_factory returned no transport)"
        raise OidcDiscoveryError(msg, kind=FailureKind.UNEXPECTED) from None
    except Exception as exc:
        # Building the client calls the caller's transport factory. Whether it refused the connection by policy or
        # failed, the fault is not the provider's and is not an outage, so it is never retried.
        msg = "could not fetch the OpenID provider configuration (outbound connection refused)"
        raise OidcDiscoveryError(msg, kind=FailureKind.UNEXPECTED) from exc
    async with client:
        try:
            answer = await within_request_limit(streamed(client, "GET", url), limits)
        except httpx.RequestError as exc:
            transport = http_failure(exc)
            msg = f"could not fetch the OpenID provider configuration ({transport.description})"
            raise OidcDiscoveryError(msg, kind=transport.kind) from exc
        except httpx.InvalidURL as exc:
            msg = "could not fetch the OpenID provider configuration (invalid URL)"
            raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED) from exc
        response = answer.response
        if response.status_code != 200:
            if 300 <= response.status_code < 400:
                # The target is provider-controlled text, so it is not logged.
                logger.debug("OpenID provider configuration returned HTTP %s", response.status_code)
                msg = (
                    f"OpenID provider configuration returned HTTP {response.status_code}; redirects are not "
                    "followed, so pass the canonical document URL as document_url"
                )
                raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED)
            status = response_failure(response)
            msg = f"OpenID provider configuration returned {status.description}"
            raise OidcDiscoveryError(msg, kind=status.kind)
        try:
            document = decode_json_body(answer.body)
        except ValueError as exc:
            msg = "OpenID provider configuration could not be read"
            raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED) from exc
    if not isinstance(document, dict):
        msg = "OpenID provider configuration was not a JSON object"
        raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED)
    return document
