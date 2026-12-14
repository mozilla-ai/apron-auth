"""Shared building blocks for reading an authorization server's published metadata."""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum, auto
from typing import TYPE_CHECKING

import httpx

from apron_auth._limits import httpx_timeout
from apron_auth.models import TokenEndpointAuthMethod

if TYPE_CHECKING:
    from apron_auth.models import RequestLimits
    from apron_auth.protocols import TransportFactory

# Token-endpoint auth methods this library can perform for a confidential client, in preference order.
CONFIDENTIAL_AUTH_METHODS = (
    TokenEndpointAuthMethod.CLIENT_SECRET_POST,
    TokenEndpointAuthMethod.CLIENT_SECRET_BASIC,
)


class ServerMetadataMember(Enum):
    """Each member is one metadata value this library reads from an authorization server.

    RFC 8414 and OpenID Connect Discovery 1.0 describe one document shape under two names, so one set
    of members answers for both. A protected resource states its own metadata in a different document,
    whose members are not here.

    A member's value is its wire name. A member is not that string, so every use of the wire name
    states the conversion and a member cannot reach a document or a message by accident.
    """

    AUTHORIZATION_ENDPOINT = "authorization_endpoint"
    AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED = "authorization_response_iss_parameter_supported"
    CLIENT_ID_METADATA_DOCUMENT_SUPPORTED = "client_id_metadata_document_supported"
    CODE_CHALLENGE_METHODS_SUPPORTED = "code_challenge_methods_supported"
    ISSUER = "issuer"
    JWKS_URI = "jwks_uri"
    REGISTRATION_ENDPOINT = "registration_endpoint"
    REVOCATION_ENDPOINT = "revocation_endpoint"
    SCOPES_SUPPORTED = "scopes_supported"
    TOKEN_ENDPOINT = "token_endpoint"
    TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED = "token_endpoint_auth_methods_supported"
    USERINFO_ENDPOINT = "userinfo_endpoint"


class IssuerRefusalReason(Enum):
    """Each member is one issuer condition a metadata document can fail."""

    # The document names no issuer, or names one that is not a non-empty string.
    ABSENT = auto()
    # The document names an issuer other than the one it was fetched for.
    MISMATCHED = auto()


class IssuerNotDeclaredError(Exception):
    """Internal refusal of a metadata document that does not declare the issuer it was fetched for.

    NOTE: This is not one of the library's errors, so each caller must wrap it in the error for its own phase.
    """

    def __init__(self, reason: IssuerRefusalReason) -> None:
        """Create the refusal.

        Args:
            reason: Which issuer condition the document failed.
        """
        super().__init__(reason.name)
        self.reason = reason


class MetadataListNotStringsError(Exception):
    """Internal refusal of a metadata list member that gates a decision and is not a list of strings.

    NOTE: This is not one of the library's errors, so each caller must wrap it in the error for its own phase.

    Attributes:
        member: The member that was refused.
    """

    def __init__(self, member: ServerMetadataMember) -> None:
        """Create the refusal.

        Args:
            member: The member that is not a list of strings.
        """
        super().__init__(member.value)
        self.member = member


def require_declared_issuer(document: Mapping[str, object], expected: str) -> None:
    """Check that a metadata document declares ``expected`` as its issuer.

    RFC 8414 section 3.3 and OpenID Connect Discovery 1.0 section 4.3 both require the declared issuer
    to be identical to the issuer identifier.
    It is compared exactly: no normalization is specified, and a trailing slash is part of the identifier.

    Args:
        document: The decoded metadata document.
        expected: The issuer identifier the document must declare.

    Raises:
        IssuerNotDeclaredError: If the document declares no issuer or a different one, naming which in ``reason``.
    """
    issuer = document.get(ServerMetadataMember.ISSUER.value)
    if not isinstance(issuer, str) or not issuer:
        raise IssuerNotDeclaredError(IssuerRefusalReason.ABSENT)
    if issuer != expected:
        raise IssuerNotDeclaredError(IssuerRefusalReason.MISMATCHED)


class NoTransportError(Exception):
    """Raised where a caller's transport factory states no transport for a URL."""


def chosen_transport(transport_factory: TransportFactory | None, url: str) -> httpx.AsyncBaseTransport | None:
    """Return the transport a caller's factory chose for ``url``, or ``None`` where there is no factory.

    A factory shapes or refuses the outbound connection of a request carrying a credential, so a
    factory that states no transport has stated no connection for that URL. There is nothing to fall
    back to, because the default connection is the one the factory was given to replace.

    Args:
        transport_factory: The caller's factory, or ``None`` where the caller gave none.
        url: A URL on the host the client will reach, which selects the transport.

    Returns:
        The transport for ``url``'s host, or ``None`` where there is no factory.

    Raises:
        NoTransportError: If the factory states no transport for ``url``.
    """
    if transport_factory is None:
        return None
    transport = transport_factory(url)
    if transport is None:
        raise NoTransportError
    return transport


def discovery_client(url: str, transport_factory: TransportFactory | None, limits: RequestLimits) -> httpx.AsyncClient:
    """Build the HTTP client for a metadata or registration fetch.

    The client follows no redirects, so a validated URL cannot be bounced to an unvalidated host.

    NOTE: The limits this applies bound each step of a request. A caller must also bound the request
    itself with ``within_request_limit``, because a document arriving slowly outlives every step limit.

    Args:
        url: The URL the client will fetch, which selects the transport.
        transport_factory: Optional factory returning the transport for ``url``.
        limits: The limits in force for the fetch.

    Returns:
        A client that routes through the factory's transport when one is given.
    """
    transport = chosen_transport(transport_factory, url)
    return httpx.AsyncClient(transport=transport, timeout=httpx_timeout(limits), follow_redirects=False)


def str_list(value: object) -> list[str]:
    """Return the string items of ``value`` when it is a list, else an empty list."""
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def strict_str_list(document: Mapping[str, object], member: ServerMetadataMember) -> list[str]:
    """Return a metadata list member that gates a decision, refusing a malformed one.

    A present but malformed value is an error rather than an absence. Read leniently it becomes an empty
    list, which is what an unadvertised member looks like, so a reader cannot tell a server that advertised
    nothing from one whose value it could not read, and the default for the first is applied to the second.

    Args:
        document: The metadata document.
        member: The member to read.

    Returns:
        The strings the member states, or ``[]`` when the document states the member not at all.

    Raises:
        MetadataListNotStringsError: If the member is present and is not a list of strings, a member
            written as ``null`` included.
    """
    if member.value not in document:
        return []
    value = document[member.value]
    if not isinstance(value, list) or not all(isinstance(entry, str) for entry in value):
        raise MetadataListNotStringsError(member)
    # A new list, so a caller cannot reach back into the document through it, as the lenient reader also does not.
    return list(value)
