"""Generic OpenID Connect provider preset, discovery, and identity handler.

An OpenID provider publishes its own configuration document.
:func:`discover` reads the endpoints from the issuer, and :func:`preset` combines them with a client identity.
This covers Keycloak, Okta, Auth0, Entra ID, Authentik, Zitadel, Dex, Ping,
and any other provider that implements OpenID Connect Discovery 1.0.

Always pass :func:`identity_handler` to :class:`~apron_auth.client.OAuthClient`.
A config from :func:`preset` names no built-in provider and allows no provider's identity handler,
because that provider's handler would change every user's ``identity_key()``.
Without a handler, ``OAuthClient.fetch_identity`` raises :class:`~apron_auth.errors.IdentityNotSupportedError`.

ID token signatures are checked against the issuer's published key set,
and the claims are validated per OpenID Connect Core 1.0 section 3.1.3.7.
Every URL here must be ``https``, because the client secret and every token travel over these URLs,
and the signing key set authenticates every ID token.

Limitations
-----------

* Confidential clients only.
  :func:`preset` requires a client secret.
* No per-request authorization parameters, such as ``prompt`` or ``login_hint``.
* No RP-Initiated Logout and no ``response_mode``.
  The query default is used.
* A token response without an ``id_token`` is accepted.
  Identity then falls back to userinfo alone, which has a weaker claim to have vouched for it.
* A signed (``application/jwt``) userinfo response is refused.
* ``https`` is required for the issuer, the document URL and every endpoint.
  :func:`discover`, :func:`preset` and :func:`identity_handler` take ``allow_insecure_http``
  for local development.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from enum import Enum, auto
from typing import TYPE_CHECKING, Any

import httpx
from authlib.oidc.core import CodeIDToken
from authlib.oidc.discovery import get_well_known_url
from joserfc.errors import ClaimError, ExpiredTokenError, JoseError
from pydantic import SecretStr

from apron_auth._claims import stated_boolean, stated_string
from apron_auth._client_secrets import stated_client_secret
from apron_auth._clock import CLOCK_SKEW_SECONDS
from apron_auth._discovery import (
    CONFIDENTIAL_AUTH_METHODS,
    MetadataListNotStringsError,
    ServerMetadataMember,
    str_list,
    strict_str_list,
)
from apron_auth._http_errors import http_failure
from apron_auth._json_body import decode_json_body
from apron_auth._jwt import claim_refusal_reason
from apron_auth._limits import streamed, within_request_limit
from apron_auth._urls import uses_secure_transport
from apron_auth.errors import (
    ConfigurationError,
    FailureKind,
    IdentityFetchError,
    IdentityScopeNotGrantedError,
    OidcDiscoveryError,
    TokenExpiredError,
    TokenValidationError,
    TokenValidationReason,
)
from apron_auth.models import (
    IdentityMaterial,
    IdentityProfile,
    ProviderConfig,
    RequestLimits,
    ScopeMetadata,
    SecretToken,
    ServerMetadata,
    TokenEndpointAuthMethod,
    UrlField,
)
from apron_auth.providers._identity_requests import identity_client, identity_transport
from apron_auth.providers._jwks import IssuerSigningKeys
from apron_auth.providers._openid_documents import (
    fetch_document,
    optional_member_url,
    require_openid_issuer,
    require_url,
    required_member_url,
)
from apron_auth.providers._presets import scope_sequence

if TYPE_CHECKING:
    from collections.abc import Sequence

    from apron_auth.protocols import TransportFactory


logger = logging.getLogger(__name__)

# The scopes the preset always requests, with the labels a consent screen shows.
BASE_SCOPE_METADATA = [
    ScopeMetadata(
        scope="openid",
        label="OpenID",
        description="Sign you in and confirm your identity",
        access_type="read",
        required=True,
    ),
]

# The scope strings that the preset adds to the caller's scopes.
BASE_SCOPES = [meta.scope for meta in BASE_SCOPE_METADATA]

# The RFC 6750 section 3.1 code a resource server answers when the token's scopes do not cover the request.
_INSUFFICIENT_SCOPE = "insufficient_scope"

# These patterns match the ``WWW-Authenticate`` grammar of RFC 9110 section 11.6.1.
# Later patterns build on earlier ones, so their order is fixed.
_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
# The header arrives decoded as text, so obs-text matches any non-ASCII character.
_QUOTED_STRING = r'"(?:[\t \x21\x23-\x5b\x5d-\x7e\x80-\U0010ffff]|\\[\t \x21-\x7e\x80-\U0010ffff])*"'
_AUTH_PARAM = re.compile(rf"({_TOKEN})[ \t]*=[ \t]*({_TOKEN}|{_QUOTED_STRING})")
_AUTH_SCHEME = re.compile(_TOKEN)
_TOKEN68 = re.compile(r"[0-9A-Za-z._~+/-]+=*")


def discovery_url(issuer: str, *, allow_insecure_http: bool = False) -> str:
    """The document URL for ``issuer``, per OpenID Connect Discovery 1.0 section 4.

    The well-known suffix is appended to the issuer including its path, and a trailing slash does not double up.
    A realm at ``https://sso.example.com/realms/acme`` therefore publishes under that path, not at the host root.
    The issuer must be an absolute URL with no query, fragment or userinfo.
    It must use ``https`` unless ``allow_insecure_http`` is set.

    Args:
        issuer: The issuer identifier to derive the document URL from.
        allow_insecure_http: Accept an ``http`` issuer, for local development.

    Returns:
        The configuration document's URL.

    Raises:
        OidcDiscoveryError: If ``issuer`` is not a parseable absolute URL or has a query, fragment or userinfo.
            It is also raised if ``issuer`` is not ``https`` and ``allow_insecure_http`` is unset.
    """
    require_url(issuer, field="issuer", allow_insecure_http=allow_insecure_http, is_issuer=True, caller_supplied=True)
    return get_well_known_url(issuer, external=True)


async def discover(
    issuer: str,
    *,
    document_url: str | None = None,
    transport_factory: TransportFactory | None = None,
    limits: RequestLimits | None = None,
    allow_insecure_http: bool = False,
) -> ServerMetadata:
    """Read an OpenID provider's configuration document.

    A document that does not declare ``issuer`` as its own is refused (OpenID Connect Discovery 1.0, section 4.3).
    Every later ``iss`` check therefore compares against an issuer the caller chose.

    A URL this library will not fetch costs the smallest thing that still leaves a usable answer.
    The authorization endpoint, the token endpoint and the signing key set are required, so one of those
    ends discovery. Every other endpoint is required by nothing, so one of those is stated as ``None``
    and discovery succeeds.

    Args:
        issuer: The issuer identifier, which the document must also name.
            It is the value an operator configures, and an authorization response's ``iss`` is checked against it.
        document_url: Where to fetch the document, when it is not at the standard suffix.
            The issuer check still applies, so an override moves the document without loosening what it may claim.
        transport_factory: Optional factory returning an httpx transport for the document URL.
            Host policy belongs here, because a check on the URL string cannot see where a hostname resolves.
        limits: The limits on the document fetch. Defaults to :class:`~apron_auth.models.RequestLimits`'s own.
        allow_insecure_http: Accept ``http`` for the issuer, the document URL and the endpoints the document names.
            It is off by default, because the client secret and every token travel over these URLs,
            and the signing key set authenticates every ID token.
            Over ``http``, an on-path attacker reads the secret and tokens, and can replace the keys.
            It is for local development only, and it logs a WARNING for each URL it lets through.

    Returns:
        The discovered metadata, stating each optional endpoint the document named a usable URL for.

    Raises:
        OidcDiscoveryError: If the issuer or the document URL is malformed, or is not ``https`` while
            ``allow_insecure_http`` is unset.
            It is also raised if the document cannot be fetched or parsed, does not declare ``issuer``
            as its own, or names no URL this library will use for a required member.
    """
    url = discovery_url(issuer, allow_insecure_http=allow_insecure_http)
    if document_url is not None:
        require_url(document_url, field="document URL", allow_insecure_http=allow_insecure_http, caller_supplied=True)
        url = document_url
    document = await fetch_document(url, transport_factory, limits or RequestLimits())

    require_openid_issuer(document, issuer)

    authorize_url = required_member_url(
        document,
        member=ServerMetadataMember.AUTHORIZATION_ENDPOINT,
        field="authorization endpoint",
        allow_insecure_http=allow_insecure_http,
    )
    token_url = required_member_url(
        document,
        member=ServerMetadataMember.TOKEN_ENDPOINT,
        field="token endpoint",
        allow_insecure_http=allow_insecure_http,
    )
    jwks_url = required_member_url(
        document, member=ServerMetadataMember.JWKS_URI, field="signing key set", allow_insecure_http=allow_insecure_http
    )

    userinfo_url = optional_member_url(
        document,
        member=ServerMetadataMember.USERINFO_ENDPOINT,
        field="userinfo endpoint",
        allow_insecure_http=allow_insecure_http,
    )
    revocation_url = optional_member_url(
        document,
        member=ServerMetadataMember.REVOCATION_ENDPOINT,
        field="revocation endpoint",
        allow_insecure_http=allow_insecure_http,
    )
    registration_url = optional_member_url(
        document,
        member=ServerMetadataMember.REGISTRATION_ENDPOINT,
        field="registration endpoint",
        allow_insecure_http=allow_insecure_http,
    )

    try:
        code_challenge_methods = strict_str_list(document, ServerMetadataMember.CODE_CHALLENGE_METHODS_SUPPORTED)
        auth_methods = strict_str_list(document, ServerMetadataMember.TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED)
    except MetadataListNotStringsError as exc:
        msg = f"OpenID provider configuration has a malformed {exc.member.value}"
        raise OidcDiscoveryError(msg, kind=FailureKind.REFUSED) from exc

    stated_iss_support = document.get(ServerMetadataMember.AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED.value)
    values: dict[str, Any] = {
        "authorize_url": authorize_url,
        "token_url": token_url,
        "registration_url": registration_url,
        "revocation_url": revocation_url,
        # An advisory list that a provider malforms should not fail discovery, so it is read leniently.
        "scopes_supported": str_list(document.get(ServerMetadataMember.SCOPES_SUPPORTED.value)),
        "code_challenge_methods": code_challenge_methods,
        "token_endpoint_auth_methods": auth_methods,
        "issuer": issuer,
        "iss_parameter_supported": stated_iss_support is True,
        "userinfo_url": userinfo_url,
        "jwks_url": jwks_url,
    }
    # NOTE: This is redundant while require_url refuses plain http itself. It states the rule here as
    # well, so a waiver is recorded only when the caller asked for one.
    waived = (
        _fields_needing_a_waiver(
            {
                UrlField.AUTHORIZE_URL: authorize_url,
                UrlField.ISSUER: issuer,
                UrlField.JWKS_URL: jwks_url,
                UrlField.REGISTRATION_URL: registration_url,
                UrlField.REVOCATION_URL: revocation_url,
                UrlField.TOKEN_URL: token_url,
                UrlField.USERINFO_URL: userinfo_url,
            }
        )
        if allow_insecure_http
        else ()
    )
    if waived:
        return ServerMetadata.unsafe.allow_plain_http(*waived, **values)
    return ServerMetadata(**values)


def _fields_needing_a_waiver(urls: Mapping[UrlField, str | None]) -> tuple[UrlField, ...]:
    """Return the URL fields whose value states no protection for what a request carries.

    Args:
        urls: The URL values to read, by the field each one belongs to.

    Returns:
        The fields a model would refuse without a waiver, in the order given.
    """
    return tuple(field for field, url in urls.items() if url is not None and not uses_secure_transport(url))


def preset(
    client_id: str,
    client_secret: SecretStr,
    *,
    scopes: Sequence[str],
    redirect_uri: str | None = None,
    extra_params: dict[str, str] | None = None,
    metadata: ServerMetadata,
    allow_insecure_http: bool = False,
    limits: RequestLimits | None = None,
) -> ProviderConfig:
    """Create a provider configuration from a discovered OpenID provider.

    It takes ``metadata`` as a parameter, so it stays synchronous and the caller can cache, validate or stub the fetch.
    Every parameter after ``client_secret`` is keyword-only, so one added later breaks no caller.

    NOTE: Callers must always pair the returned config with :func:`identity_handler`.
    The module docstring explains why.

    ``openid`` is merged into ``scopes``, because without it the provider returns no ID token.

    PKCE is always on, with ``S256`` challenges.
    A provider whose advertised methods exclude ``S256`` is refused, not configured without PKCE.
    A provider that advertises no methods still gets PKCE, with a WARNING.
    PKCE binds the code only if the provider enforces it.

    Args:
        client_id: The OAuth client identifier registered at the provider.
        client_secret: The OAuth client secret paired with it.
        scopes: Scopes to request, merged with the required ``openid`` scope.
        redirect_uri: The redirect URI for the authorization flow.
        extra_params: Extra authorization-request parameters.
            No defaults are merged under them, because a generic connection has no product-specific behavior to fix.
        metadata: The provider's discovered metadata, from :func:`discover`.
        allow_insecure_http: Accept ``http`` URLs in ``metadata`` for local development, logging a WARNING for each one.
        limits: The limits on every request sent for this provider.
            Defaults to :class:`~apron_auth.models.RequestLimits`'s own.

    Returns:
        The provider configuration. It declares a revocation endpoint where the server
        advertises one, and the client revokes through RFC 7009 revocation.

    Raises:
        ConfigurationError: If ``client_secret`` states no secret,
            or the metadata names no issuer or no signing key set, or names a URL this library refuses.
            Every URL the metadata names is held to that rule, an optional endpoint included, because
            the caller chose it.
            It is also raised if the provider advertises only token-endpoint auth methods this library cannot perform,
            or code-challenge methods that exclude ``S256``.
            These are configuration faults, not discovery failures, so they do not raise :class:`OidcDiscoveryError`.
    """
    if stated_client_secret(client_secret) is None:
        msg = "OpenID provider preset needs a client secret, because it configures a confidential client"
        raise ConfigurationError(msg)
    if metadata.issuer is None:
        msg = "OpenID provider metadata names no issuer; an ID token's iss could not be validated"
        raise ConfigurationError(msg)
    if not metadata.jwks_url:
        msg = "OpenID provider metadata names no signing key set; ID tokens could not be verified"
        raise ConfigurationError(msg)
    try:
        _require_metadata_urls(metadata, allow_insecure_http=allow_insecure_http)
    except OidcDiscoveryError as exc:
        raise ConfigurationError(str(exc)) from exc

    merged_scopes = sorted(set(BASE_SCOPES) | set(scope_sequence(scopes, "scopes")))
    methods = metadata.code_challenge_methods
    if methods and "S256" not in methods:
        msg = "OpenID provider advertises no S256 code-challenge method; PKCE cannot be negotiated"
        raise ConfigurationError(msg)
    if not methods:
        logger.warning(
            "OpenID provider %s does not advertise PKCE support; PKCE is still used, "
            "but it binds the authorization code only if the provider enforces it",
            metadata.issuer,
        )

    values: dict[str, Any] = {
        "client_id": client_id,
        "client_secret": client_secret,
        "authorize_url": metadata.authorize_url,
        "token_url": metadata.token_url,
        "revocation_url": metadata.revocation_url,
        "redirect_uri": redirect_uri,
        "scopes": merged_scopes,
        "use_pkce": True,
        "token_endpoint_auth_method": _select_auth_method(metadata.token_endpoint_auth_methods),
        "extra_params": dict(extra_params) if extra_params else {},
        "scope_metadata": BASE_SCOPE_METADATA,
        "issuer": metadata.issuer,
        "require_iss": metadata.iss_parameter_supported,
        # OpenID Connect standardizes no claim for an organization owning an email domain.
        "can_assert_domain_ownership": False,
        "use_builtin_identity_handler": False,
        "limits": limits or RequestLimits(),
    }
    waived = (
        _fields_needing_a_waiver(
            {
                UrlField.AUTHORIZE_URL: metadata.authorize_url,
                UrlField.ISSUER: metadata.issuer,
                UrlField.REDIRECT_URI: redirect_uri,
                UrlField.REVOCATION_URL: metadata.revocation_url,
                UrlField.TOKEN_URL: metadata.token_url,
            }
        )
        if allow_insecure_http
        else ()
    )
    config = ProviderConfig.unsafe.allow_plain_http(*waived, **values) if waived else ProviderConfig(**values)
    return config


def identity_handler(
    metadata: ServerMetadata,
    *,
    transport_factory: TransportFactory | None = None,
    trust_email_verified: bool = False,
    allow_insecure_http: bool = False,
) -> OidcIdentityHandler:
    """Build the identity handler for a discovered provider.

    The handler caches the issuer's signing keys, so build one per issuer and keep it.
    A new handler fetches the keys again on its first sign-in.

    NOTE: Callers must always pass it to :class:`~apron_auth.client.OAuthClient`.
    The module docstring explains why.

    Args:
        metadata: The provider's discovered metadata, from :func:`discover`.
        transport_factory: Optional factory controlling the outbound connections for userinfo and the signing key set.
        trust_email_verified: Report the issuer's ``email_verified`` claim on the profile.
            It is off by default, so ``email_verified`` is ``None``
            and :meth:`~apron_auth.models.IdentityProfile.verified_email` returns nothing.
            On a self-run IdP the claim is whatever its admin set.
            Enabling this means "I trust this issuer's admin to verify addresses".
            A multi-tenant application must not enable it for a tenant-supplied issuer,
            because one tenant could assert an address in another tenant's domain.
            Key users on ``identity_key()`` instead.
        allow_insecure_http: Accept an ``http`` issuer, userinfo endpoint and signing key set for local development.
            Each one logs a WARNING.

    Returns:
        The identity handler for this provider.

    Raises:
        ConfigurationError: If the metadata names no issuer or no signing key set,
            or its issuer, userinfo endpoint or signing key set is a URL this library refuses.
    """
    if metadata.issuer is None:
        msg = "OpenID provider metadata names no issuer; an identity handler could not be bound to one"
        raise ConfigurationError(msg)
    if not metadata.jwks_url:
        msg = "OpenID provider metadata names no signing key set; ID tokens could not be verified"
        raise ConfigurationError(msg)
    return OidcIdentityHandler(
        issuer=metadata.issuer,
        userinfo_url=metadata.userinfo_url,
        jwks_url=metadata.jwks_url,
        transport_factory=transport_factory,
        trust_email_verified=trust_email_verified,
        allow_insecure_http=allow_insecure_http,
    )


class OidcIdentityHandler:
    """Establish identity from an ID token's claims and the userinfo endpoint.

    The handler is bound to one issuer, and it refuses a config that names another.
    It caches the issuer's signing keys, so one handler per issuer serves every sign-in.

    The ID token is the trust-bearing source.
    Its signature is checked against the issuer's published keys before any claim is read.
    Its ``iss``, ``aud``, ``azp``, ``exp`` and ``sub`` are then validated.
    ``sub`` is taken from it in preference to userinfo, because the caller makes access decisions on it.
    Userinfo supplies display fields, and it stands in entirely when the provider returns no ID token.
    OpenID Connect Core 1.0 section 3.1.3.3 requires an ID token when ``openid`` was requested.
    A provider that omits it is out of spec, but userinfo still says who signed in, with a weaker guarantee.

    When an ID token validated, the userinfo call only adds detail.
    If it fails, a WARNING is logged and identity rests on the ID token.
    With no ID token, userinfo is the only source, so its failure raises.
    An ID token that does not verify raises, and identity never falls back to userinfo for it.

    A userinfo response whose ``sub`` is missing or differs from the ID token's is refused, not reconciled.
    OpenID Connect Core 1.0 section 5.3.2 requires the two to match.

    NOTE: Callers must pass only tokens taken from a token-endpoint response, never a stored or front-channel token.
    The handler checks no ``nonce``, so a validly signed token replayed from elsewhere passes.

    NOTE: Callers must not use one handler from event loops in several threads at once,
    because its key cache is unguarded.
    """

    def __init__(
        self,
        *,
        issuer: str,
        userinfo_url: str | None,
        jwks_url: str,
        transport_factory: TransportFactory | None = None,
        trust_email_verified: bool = False,
        allow_insecure_http: bool = False,
    ) -> None:
        """Bind this handler to an issuer and configure where it reads userinfo from.

        Args:
            issuer: The issuer this handler serves. It refuses a config that names any other issuer.
            userinfo_url: The provider's userinfo endpoint, or ``None`` where there is none to use.
                This handler then reads no userinfo, and identity rests on the ID token alone.
            jwks_url: The issuer's signing key set, which every ID token must verify against.
            transport_factory: Optional factory controlling the outbound connections for userinfo and the key set.
            trust_email_verified: Report the issuer's ``email_verified`` claim, as :func:`identity_handler` describes.
                When ``False``, the claim is reported as ``None``.
            allow_insecure_http: Accept an ``http`` issuer, userinfo endpoint and signing key set for local development.
                Each one logs a WARNING.

        Raises:
            ConfigurationError: If the issuer, the userinfo endpoint or the signing key set is a URL
                this library refuses.
        """
        try:
            require_url(
                issuer, field="issuer", allow_insecure_http=allow_insecure_http, is_issuer=True, caller_supplied=True
            )
            if userinfo_url is not None:
                require_url(
                    userinfo_url,
                    field="userinfo endpoint",
                    allow_insecure_http=allow_insecure_http,
                    caller_supplied=True,
                )
            require_url(
                jwks_url, field="signing key set", allow_insecure_http=allow_insecure_http, caller_supplied=True
            )
        except OidcDiscoveryError as exc:
            raise ConfigurationError(str(exc)) from exc
        self._issuer = issuer
        self._trust_email_verified = trust_email_verified
        self._userinfo_url = userinfo_url
        self._transport_factory = transport_factory
        self._signing_keys = IssuerSigningKeys(jwks_url, transport_factory=transport_factory)

    async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
        """Fetch normalized identity fields for a generic OpenID sign-in.

        Args:
            material: The access token, and the ID token whose validated claims are preferred where they overlap.
            config: The provider configuration the tokens were issued under.
                The ID token is validated against its ``issuer`` and ``client_id``.

        Returns:
            The identity profile.
            ``provider`` is namespaced by issuer, and ``tenancies`` is always empty.

        Raises:
            ConfigurationError: If ``config`` names no issuer, or names one other than this handler's.
                Either way, no request is sent.
            IdentityScopeNotGrantedError: If there is no usable ID token,
                and the userinfo endpoint answers 403 ``insufficient_scope`` (RFC 6750).
            TokenExpiredError: If the ID token verifies but has expired.
            TokenValidationError: If the ID token's signature or claims do not validate,
                or its ``sub`` is not a non-empty string.
            IdentityFetchError: If the issuer's signing keys cannot be fetched or read.
                It is also raised when userinfo fails and there is no validated ID token,
                when userinfo names no subject or a different one than the ID token, or when neither yields a subject.
        """
        if config.issuer is None:
            msg = "OpenID provider config names no issuer; an ID token's iss could not be validated"
            raise ConfigurationError(msg)
        if config.issuer != self._issuer:
            msg = "OpenID identity handler was built for a different issuer than the provider config names"
            raise ConfigurationError(msg)
        issuer = config.issuer
        claims = (
            await self._validated_claims(material.id_token, material.access_token, config)
            if material.id_token
            else None
        )
        userinfo: dict[str, Any] = {}
        userinfo_fetched = False
        if self._userinfo_url:
            try:
                userinfo = await self._fetch_userinfo(self._userinfo_url, material.access_token, config.limits)
                userinfo_fetched = True
            except IdentityFetchError as exc:
                if claims is None:
                    raise
                # Userinfo only enriches a subject the ID token already gave.
                if isinstance(exc, IdentityScopeNotGrantedError):
                    logger.warning(
                        "OpenID userinfo refused the token for lack of scope, identity rests on the ID token alone"
                    )
                else:
                    logger.warning("OpenID userinfo request failed, identity rests on the ID token alone")

        claims_subject = _claim_str(claims, "sub")
        if claims is not None and claims_subject is None:
            # Authlib only requires ``sub`` to be present, so a non-string would read as a userinfo mismatch.
            msg = "OpenID ID token has an invalid sub claim"
            raise TokenValidationError(msg, reason=TokenValidationReason.CLAIMS)
        subject = claims_subject or _claim_str(userinfo, "sub")
        if subject is None:
            msg = "OpenID sign-in returned no subject"
            raise IdentityFetchError(msg, kind=FailureKind.REFUSED)
        if claims is not None and userinfo_fetched:
            # Section 5.3.2: userinfo ``sub`` must match the ID token's, and an absent one does not.
            userinfo_subject = _claim_str(userinfo, "sub")
            if userinfo_subject is None:
                msg = "OpenID userinfo response names no subject to match the ID token's"
                raise IdentityFetchError(msg, kind=FailureKind.REFUSED)
            if userinfo_subject != claims_subject:
                msg = "OpenID userinfo response names a different subject than the ID token"
                raise IdentityFetchError(msg, kind=FailureKind.REFUSED)

        email, email_verified = _email_fields(claims, userinfo)
        if not self._trust_email_verified:
            email_verified = None
        return IdentityProfile(
            provider=_provider_name(issuer),
            subject=subject,
            email=email,
            email_verified=email_verified,
            name=_claim_str(claims, "name") or _claim_str(userinfo, "name"),
            username=_claim_str(claims, "preferred_username") or _claim_str(userinfo, "preferred_username"),
            avatar_url=_claim_str(claims, "picture") or _claim_str(userinfo, "picture"),
            tenancies=(),
            # Keyed rather than merged, so a caller can tell issuer-asserted claims from userinfo's.
            raw={"id_token": claims or {}, "userinfo": userinfo},
        )

    async def _validated_claims(
        self, id_token: SecretToken, access_token: SecretToken, config: ProviderConfig
    ) -> dict[str, Any]:
        """Return the ID token's claims once its signature and claims check out.

        The signature is checked against the issuer's published keys before any claim is read.
        Claims are then validated per OpenID Connect Core 1.0 section 3.1.3.7.
        ``iss``, ``sub``, ``aud``, ``exp`` and ``iat`` are essential.
        ``azp`` is required when the audience is not solely this client.
        ``at_hash`` is checked against the access token.

        Args:
            id_token: The ID token from the token-endpoint response.
            access_token: The access token from the same response.
                A present ``at_hash`` is verified against it.
            config: The provider configuration, which states the client the token's ``aud`` must name
                and the limits on a key set fetch. The ``iss`` is checked against this handler's issuer.

        Returns:
            The validated claims.

        Raises:
            IdentityFetchError: If the signature or any claim does not validate,
                or the issuer's signing keys cannot be fetched or read.
        """
        issuer, client_id = self._issuer, config.client_id
        verified = await self._signing_keys.verify(id_token, config.limits)
        header, claims = verified.header, verified.claims
        token = CodeIDToken(
            claims,
            # The real header: ``at_hash`` validation reads ``alg`` from it.
            header,
            # ``CodeIDToken`` does not compare ``aud`` to ``client_id`` itself, so it is declared here.
            {
                "iss": {"values": [issuer], "essential": True},
                "aud": {"values": [client_id], "essential": True},
            },
            {"client_id": client_id, "access_token": access_token.get_secret_value()},
        )
        try:
            token.validate(leeway=CLOCK_SKEW_SECONDS)
        except ClaimError as exc:
            if isinstance(exc, ExpiredTokenError):
                raise TokenExpiredError(_claim_error_message(exc)) from exc
            raise TokenValidationError(_claim_error_message(exc), reason=claim_refusal_reason(exc.claim)) from exc
        except (JoseError, TypeError, ValueError) as exc:
            # A malformed header or claim shape can raise ``TypeError``, which must surface as a refusal.
            msg = "OpenID ID token claims did not validate"
            raise TokenValidationError(msg, reason=TokenValidationReason.CLAIMS) from exc
        # OpenID Connect Core 1.0 section 2 makes ``iss`` one string, but the validator accepts a list holding it.
        if claims.get("iss") != issuer:
            msg = "OpenID ID token has an invalid iss claim"
            raise TokenValidationError(msg, reason=TokenValidationReason.UNKNOWN_ISSUER)
        return claims

    async def _fetch_userinfo(
        self, userinfo_url: str, access_token: SecretToken, limits: RequestLimits
    ) -> dict[str, Any]:
        """Fetch the userinfo payload for display fields.

        Args:
            userinfo_url: The userinfo endpoint.
            access_token: The bearer access token for the userinfo request.
            limits: The limits in force for the request.

        Returns:
            The userinfo payload as a JSON object.

        Raises:
            IdentityScopeNotGrantedError: If the endpoint answers 403 ``insufficient_scope``.
            IdentityFetchError: If the transport factory refuses the connection, the request fails,
                or the response is signed, cannot be parsed, or is not a JSON object.
                A refusal chains the factory's exception.
                Any other failure attaches neither the failed request's error nor the decoder's as its cause or context.
        """
        transport = identity_transport(self._transport_factory, userinfo_url, "OpenID identity")
        failure: IdentityFetchError | None = None
        try:
            async with identity_client(limits, transport=transport) as client:
                answer = await within_request_limit(
                    streamed(
                        client,
                        "GET",
                        userinfo_url,
                        headers={"Authorization": f"Bearer {access_token.get_secret_value()}"},
                    ),
                    limits,
                )
                answer.response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            if (
                exc.response.status_code == 403
                and _bearer_error(exc.response.headers.get("www-authenticate", "")) == _INSUFFICIENT_SCOPE
            ):
                failure = IdentityScopeNotGrantedError(
                    "OpenID userinfo refused the token for lack of scope", error_code=_INSUFFICIENT_SCOPE
                )
            else:
                status = http_failure(exc)
                failure = IdentityFetchError(f"Failed to fetch OpenID identity: {status.description}", kind=status.kind)
        # NOTE: httpx.InvalidURL is not an httpx.HTTPError, so it needs its own clause.
        except httpx.InvalidURL:
            failure = IdentityFetchError(
                "Failed to fetch OpenID identity: invalid userinfo URL", kind=FailureKind.REFUSED
            )
        except httpx.RequestError as exc:
            transport = http_failure(exc)
            failure = IdentityFetchError(
                f"Failed to fetch OpenID identity: {transport.description}", kind=transport.kind
            )
        except Exception:
            # A token that is not ASCII cannot go in a header, and the encoding error repeats it.
            failure = IdentityFetchError("Failed to fetch OpenID identity: request failed", kind=FailureKind.UNEXPECTED)
        else:
            media_type = answer.response.headers.get("content-type", "").split(";")[0].strip().lower()
            if media_type == "application/jwt":
                # Its signing algorithm is agreed at client registration, which this handler does not know.
                msg = "OpenID provider returned a signed userinfo response, which is not supported"
                raise IdentityFetchError(msg, kind=FailureKind.REFUSED)
            try:
                payload = decode_json_body(answer.body)
            except ValueError:
                failure = IdentityFetchError("Failed to parse OpenID identity response", kind=FailureKind.REFUSED)
        if failure is not None:
            # NOTE: The caught error holds the token-bearing request or the response, so this error must not chain it.
            # This raise stays outside the except blocks, where Python would set __context__ to the caught error.
            raise failure
        if not isinstance(payload, dict):
            msg = "OpenID identity response was not a JSON object"
            raise IdentityFetchError(msg, kind=FailureKind.REFUSED)
        return payload


class _ChallengeElement(Enum):
    """Each member is one kind of element in a ``WWW-Authenticate`` header."""

    AUTH_PARAM = auto()
    AUTH_SCHEME = auto()
    TOKEN68 = auto()


def _bearer_error(header: str) -> str | None:
    """Return the ``error`` parameter of a ``WWW-Authenticate`` header's ``Bearer`` challenge.

    The header must parse in full as RFC 9110 section 11.6.1 challenges, so a malformed header never yields a code.
    Text inside another parameter or another scheme's challenge is never read as the code (RFC 6750 section 3).

    Args:
        header: The ``WWW-Authenticate`` header value, which may hold several challenges.

    Returns:
        The error code, or ``None`` when the header does not parse or has no single ``Bearer`` error code.
    """
    error: str | None = None
    scheme: str | None = None
    previous: _ChallengeElement | None = None
    position = 0
    while True:
        start = position
        while position < len(header) and header[position] in " \t,":
            position += 1
        separator = header[start:position]
        if position == len(header):
            return error
        has_comma = "," in separator
        # Credentials follow their scheme after spaces, and a comma straight after the scheme ends the challenge.
        opens_credentials = (
            previous is _ChallengeElement.AUTH_SCHEME
            and separator.startswith(" ")
            and (has_comma or not separator.strip(" "))
        )
        if param := _AUTH_PARAM.match(header, position):
            if not (opens_credentials or (previous is _ChallengeElement.AUTH_PARAM and has_comma)):
                return None
            name, value = param.groups()
            if scheme == "bearer" and name.lower() == "error":
                if error is not None:
                    return None
                error = re.sub(r"\\(.)", r"\1", value[1:-1]) if value.startswith('"') else value
            previous, position = _ChallengeElement.AUTH_PARAM, param.end()
        elif opens_credentials and not has_comma and (token68 := _TOKEN68.match(header, position)):
            previous, position = _ChallengeElement.TOKEN68, token68.end()
        elif (previous is None or has_comma) and (challenge := _AUTH_SCHEME.match(header, position)):
            scheme = challenge.group().lower()
            previous, position = _ChallengeElement.AUTH_SCHEME, challenge.end()
        else:
            return None


def _claim_error_message(exc: ClaimError) -> str:
    """Our own wording for a failed claim, naming the claim and never its value.

    Args:
        exc: The validator's claim error, which carries the claim name and kind.

    Returns:
        The message to raise.
    """
    kind = getattr(exc, "error", "invalid_claim")
    if kind == "missing_claim":
        return f"OpenID ID token is missing the {exc.claim} claim"
    if kind == "expired_token":
        return "OpenID ID token has expired"
    return f"OpenID ID token has an invalid {exc.claim} claim"


def _provider_name(issuer: str) -> str:
    """The ``IdentityProfile.provider`` string for a generic OpenID connection.

    The string carries the issuer.
    A ``sub`` is unique only within one issuer (OpenID Connect Core 1.0, section 2).
    With a bare ``"oidc"``, two issuers could collide on the ``(provider, subject)`` pair.
    That pair is what :meth:`~apron_auth.models.IdentityProfile.identity_key` returns.

    Args:
        issuer: The validated issuer identifier.

    Returns:
        The provider string, of the form ``oidc:<issuer>``.
    """
    return f"oidc:{issuer}"


def _email_fields(claims: dict[str, Any] | None, userinfo: dict[str, Any]) -> tuple[str | None, bool | None]:
    """The ``email`` and ``email_verified`` pair, taken from a single document.

    Both fields come from one source: the ID token when it carries an ``email``, and userinfo otherwise.
    They are one assertion, so an address from one document never pairs with a verification flag from the other.

    ``email_verified`` is honored only as a JSON boolean, because a bare ``bool()`` reads ``"false"`` as ``True``.
    It is ``None`` when the chosen document omits it, because an unasserted value differs from an asserted ``false``.
    An ``email_verified`` with no ``email`` beside it asserts nothing and is dropped.

    Args:
        claims: The validated ID-token claims, or ``None`` when absent.
        userinfo: The userinfo payload, empty when none was fetched.

    Returns:
        The address and its verification flag, both from one document.
        It is ``(None, None)`` when neither document carries an address.
    """
    for source in (claims, userinfo):
        if source is None:
            continue
        email = _claim_str(source, "email")
        if email is None:
            continue
        return email, stated_boolean(source.get("email_verified"))
    return None, None


def _claim_str(source: dict[str, Any] | None, name: str) -> str | None:
    """Return a claim when it is a non-empty string, else ``None``."""
    return None if source is None else stated_string(source.get(name))


def _select_auth_method(advertised: Sequence[str]) -> TokenEndpointAuthMethod:
    """Choose the token-endpoint auth method for a confidential client.

    Prefers ``client_secret_post`` among the methods the provider advertises.
    When the provider advertises none, it uses ``client_secret_basic``.
    That is the default in OpenID Connect Discovery 1.0 section 3.
    RFC 6749 section 2.3.1 also requires every server to support that method.

    Args:
        advertised: The methods the provider advertises support for.

    Returns:
        The method to authenticate the token request with.

    Raises:
        ConfigurationError: If the provider advertises only methods this library cannot perform.
            The document is valid, so this is a configuration error, not a discovery failure.
    """
    if not advertised:
        return TokenEndpointAuthMethod.CLIENT_SECRET_BASIC
    for method in CONFIDENTIAL_AUTH_METHODS:
        if method in advertised:
            return method
    msg = "OpenID provider advertises no token-endpoint auth method this library can perform"
    raise ConfigurationError(msg)


def _require_metadata_urls(metadata: ServerMetadata, *, allow_insecure_http: bool) -> None:
    """Require every URL in ``metadata`` to pass :func:`require_url`.

    The metadata is the caller's own argument, whatever produced it, so a URL it holds is a
    configuration fault rather than a refusal of what a provider sent.
    This requires an absolute URL with no fragment, and an issuer with neither a query nor a
    fragment.

    Args:
        metadata: The metadata to check.
        allow_insecure_http: Accept ``http`` URLs, logging a WARNING for each one.

    Raises:
        OidcDiscoveryError: If any URL is not acceptable.
    """
    require_url(
        metadata.issuer, field="issuer", allow_insecure_http=allow_insecure_http, is_issuer=True, caller_supplied=True
    )
    require_url(
        metadata.authorize_url,
        field="authorization endpoint",
        allow_insecure_http=allow_insecure_http,
        caller_supplied=True,
    )
    require_url(
        metadata.token_url, field="token endpoint", allow_insecure_http=allow_insecure_http, caller_supplied=True
    )
    optional_urls = (
        ("registration endpoint", metadata.registration_url),
        ("revocation endpoint", metadata.revocation_url),
        ("signing key set", metadata.jwks_url),
        ("userinfo endpoint", metadata.userinfo_url),
    )
    for field, url in optional_urls:
        if url is not None:
            require_url(url, field=field, allow_insecure_http=allow_insecure_http, caller_supplied=True)


__all__ = [
    "BASE_SCOPES",
    "BASE_SCOPE_METADATA",
    "OidcIdentityHandler",
    "discover",
    "discovery_url",
    "identity_handler",
    "preset",
]
