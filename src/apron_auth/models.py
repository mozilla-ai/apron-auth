"""Data models for OAuth configuration, tokens, and state.

A rule a model enforces runs as the model is built, and :meth:`with_changes` rebuilds a frozen model so
that a change runs them too. The framework's own ``model_copy``, ``model_construct`` and the :mod:`copy`
functions run no validator, so an instance built through one of them carries values a model states it
refuses. The rules that decide where a credential is sent are checked again where the request is built,
so such an instance is refused there rather than reaching a provider. A rule a model documents as its
caller's obligation is enforced on no path, and says so where it is stated.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum, StrEnum, auto, unique
from typing import Annotated, Any, Literal, NamedTuple, NoReturn, Self, TypeVar, assert_never

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    Field,
    ModelWrapValidatorHandler,
    SecretStr,
    ValidationError,
    ValidationInfo,
    model_validator,
)

from apron_auth._client_secrets import stated_client_secret
from apron_auth._clock import DEFAULT_MAX_AGE_SECONDS
from apron_auth._credentials import arrives_wrapped
from apron_auth._urls import (
    AuthorityCredential,
    ResourceIndicatorFault,
    authority_credential,
    has_fragment,
    host_name,
    matches_suffix,
    query_parameters,
    resource_indicator_fault,
    url_host,
    uses_allowed_transport,
)
from apron_auth.errors import AuthorizationResponseError, ConfigurationError, FailureKind, IssuerValidationError
from apron_auth.scopes import resolve_implicit_scopes as _resolve_implicit_scopes

logger = logging.getLogger(__name__)

AccessType = Literal["read", "write", "admin"]

# The member a token-endpoint response and a token set's extras state the ID token in. It has no field
# of its own, so the name is what both the parse and the narrowing find it by.
ID_TOKEN_MEMBER = "id_token"

# A client secret, which arrives wrapped and is read for the string it holds rather than trusted for the
# wrapper around it. The presence rule runs on the value as it arrives and again on the one the field
# settled on, because the field converts.
ClientSecret = Annotated[
    SecretStr | None,
    BeforeValidator(arrives_wrapped(SecretStr)),
    BeforeValidator(stated_client_secret),
    AfterValidator(stated_client_secret),
]

_ModelT = TypeVar("_ModelT", bound=BaseModel)

# The facts a config takes from the provider it names, rather than repeating them.
FACTS_TAKEN_FROM_PROVIDER = ("can_assert_domain_ownership", "disconnect_fully_revokes", "scope_separator")

# The authorization request parameters that bind the request to the client, plus the request object parameters
# that would replace them all. extra_params must not set them.
RESERVED_AUTHORIZATION_PARAMS = frozenset(
    {
        "client_id",
        "code_challenge",
        "code_challenge_method",
        "nonce",
        "redirect_uri",
        "request",
        "request_uri",
        "resource",
        "response_type",
        "state",
    }
)

# The default limit, in bytes, on the decoded body one outbound request may read.
_DEFAULT_BODY_BYTES = 1_048_576

# The default wall clock, in seconds, allowed for revoking the tokens of a refused response.
_DEFAULT_REVOCATION_CLEANUP_SECONDS = 10.0

# The default limit, in seconds, on establishing the connection for an outbound request.
_DEFAULT_CONNECT_SECONDS = 5.0

# The default limit, in seconds, on a whole outbound request.
_DEFAULT_REQUEST_SECONDS = 10.0

# The part a validation refusal puts in a field's path for a mapping key, which names no field of ours.
_DICT_KEY_MARKER = "[key]"

# The field that records which URL fields a model was built accepting plain HTTP for.
_PLAIN_HTTP_WAIVER = "allow_insecure_http_for"

# The token that states a plain-HTTP waiver was built in code. It is compared by identity, so a
# waiver arriving as data cannot state it.
_WAIVER_SENTINEL = object()


class BasicAuthCredential(NamedTuple):
    """The client credential a request presents as HTTP Basic.

    The two values only mean something together, and which one is the secret has to be read off the
    name rather than off a position.

    Attributes:
        client_id: The client identifier, which states no secret.
        client_secret: The client secret, wrapped so a local holding this credential states nothing.
    """

    client_id: str
    client_secret: SecretStr


class SecretToken(SecretStr):
    """A token that states nothing as text, so no accident can put it on the wire or in a log.

    A plain secret wrapper renders a row of asterisks wherever text is wanted, which keeps a token
    out of a log and out of a captured frame local. It also means code that forgets to unwrap sends
    the asterisks instead, and an endpoint that answers the same status for a token it does not
    recognize reports that as a revocation. Refusing the conversion turns that silence into a
    failure at the point of the mistake.

    NOTE: Reading the token is :meth:`get_secret_value` and nothing else. Formatting one, printing
    one, or putting one in a request without that call raises :class:`TypeError`.
    """

    def __str__(self) -> str:
        """Refuse to state the token as text.

        Returns:
            Never returns.

        Raises:
            TypeError: Always, because a token states nothing as text.
        """
        msg = "A token states nothing as text. Read it with get_secret_value()."
        raise TypeError(msg)


# A token this library holds, which arrives wrapped so no frame local between here and the wire states it.
# It is stated here rather than with the other constants, because it names the class above.
Credential = Annotated[SecretToken, BeforeValidator(arrives_wrapped(SecretToken))]

# The same, for a token a provider need not state.
OptionalCredential = Annotated[SecretToken | None, BeforeValidator(arrives_wrapped(SecretToken))]


@unique
class UrlTransport(Enum):
    """Each member is one rule for what a URL field's scheme has to state about its transport."""

    # The field names an endpoint a request is sent to, and what travels there needs TLS.
    TLS_REQUIRED = auto()
    # The field identifies something rather than naming an endpoint, so its scheme states no transport.
    UNCHECKED = auto()


@unique
class UrlField(StrEnum):
    """Every URL field of this library's models, named by the field it stands for.

    None may carry a credential in its authority.
    A member's transport is required of it on a model that declares endpoints, and nowhere else.
    A provider's profile image is no member, because this library only ever reads it back out.

    Attributes:
        transport: What this field's scheme has to state about its transport.
    """

    _transport: UrlTransport

    def __new__(cls, value: str, transport: UrlTransport) -> UrlField:
        """Create a member from its field name and what that field's scheme has to state."""
        member = str.__new__(cls, value)
        member._value_ = value
        member._transport = transport
        return member

    @property
    def transport(self) -> UrlTransport:
        """What this field's scheme has to state about its transport."""
        return self._transport

    AUTHORIZE_URL = ("authorize_url", UrlTransport.TLS_REQUIRED)
    ISSUER = ("issuer", UrlTransport.TLS_REQUIRED)
    JWKS_URL = ("jwks_url", UrlTransport.TLS_REQUIRED)
    REDIRECT_URI = ("redirect_uri", UrlTransport.TLS_REQUIRED)
    REGISTRATION_URL = ("registration_url", UrlTransport.TLS_REQUIRED)
    RESOURCE = ("resource", UrlTransport.UNCHECKED)
    REVOCATION_URL = ("revocation_url", UrlTransport.TLS_REQUIRED)
    TOKEN_URL = ("token_url", UrlTransport.TLS_REQUIRED)
    USERINFO_URL = ("userinfo_url", UrlTransport.TLS_REQUIRED)


@unique
class TokenEndpointAuthMethod(StrEnum):
    """Each member is one token-endpoint authentication method this library can perform.

    A member's value is the method's registered name (RFC 7591/8414), which is what goes on the wire, and a
    member is declared as ``(value, requires_secret)``.

    Attributes:
        requires_secret: Whether a client authenticating with this method sends a client secret.
            A client that does not is a public client, which presents no client authentication.
    """

    _requires_secret: bool

    def __new__(cls, value: str, requires_secret: bool) -> TokenEndpointAuthMethod:
        """Create a member that carries whether its client sends a secret."""
        member = str.__new__(cls, value)
        member._value_ = value
        member._requires_secret = requires_secret
        return member

    @property
    def requires_secret(self) -> bool:
        """Whether a client authenticating with this method sends a client secret."""
        return self._requires_secret

    CLIENT_SECRET_BASIC = ("client_secret_basic", True)  # pragma: allowlist secret
    CLIENT_SECRET_POST = ("client_secret_post", True)  # pragma: allowlist secret
    NONE = ("none", False)


@unique
class ApplicationType(StrEnum):
    """Each member is one client application type a registration request can declare.

    A member's value is the type's registered name (RFC 7591/OpenID Connect Dynamic Client Registration 1.0).
    """

    NATIVE = "native"
    WEB = "web"


@dataclass(frozen=True, kw_only=True)
class ProviderFacts:
    """The facts that differ between the providers this library knows by name.

    Attributes:
        can_assert_domain_ownership: Whether the provider's tokens can carry a tenancy that asserts the
            authenticated user belongs to the email's domain, such as Google Workspace's ``hd`` claim.
            :attr:`ProviderConfig.can_assert_domain_ownership` describes what a consumer does with it.
        disconnect_fully_revokes: Whether revoking a token removes the user's portal-level OAuth grant.
            :attr:`ProviderConfig.disconnect_fully_revokes` describes the consequences.
        display_name: The provider's name as it appears in messages and documentation.
        host_suffixes: The provider's own OAuth endpoint hosts, matched on a label boundary.
            They decide whether a config that names the provider may use its identity handler, and
            which hosts such a config may revoke a token at, so they decide where a token may be sent.
            NOTE: A config that names the provider may have endpoints outside them, such as a
            Salesforce org on a custom login domain.
        identity_handler_class_name: The name of the class in the provider's module that fetches identity.
            The class takes no constructor arguments.
            A member names it rather than holding it, because every provider module imports this one.
        revocation_handler_class_name: The name of the class in the provider's module that revokes a
            token, named rather than held for the same reason. The class takes ``transport_factory``
            as its only constructor argument, keyword-only.
            ``None`` where the provider needs no revocation of its own, which leaves a config that
            declares a revocation endpoint to the standard RFC 7009 revocation.
        scope_separator: The string the provider's scope parameter is joined with.
            NOTE: It must not be empty, as :attr:`ProviderConfig.scope_separator` requires.
        user_token_response_field: The member of a token-endpoint response that carries the token the
            provider issued for the authorizing person, beside the application's own.
            ``None`` where the provider issues one token per response.
    """

    can_assert_domain_ownership: bool
    disconnect_fully_revokes: bool
    display_name: str
    host_suffixes: tuple[str, ...]
    identity_handler_class_name: str
    revocation_handler_class_name: str | None
    scope_separator: str
    user_token_response_field: str | None


@unique
class Provider(StrEnum):
    """The OAuth providers this library knows by name, each with the facts that differ between them.

    A member's value is its module name under ``apron_auth.providers``, and a member is declared as
    ``(value, facts)``. Each fact is read through the property of its own name, and nothing supported
    changes a member's facts, because they decide where an access token may be sent.
    """

    _facts: ProviderFacts

    def __new__(cls, value: str, facts: ProviderFacts) -> Provider:
        """Create a member from its module name and the facts that differ between providers."""
        member = str.__new__(cls, value)
        member._value_ = value
        member._facts = facts
        return member

    @property
    def can_assert_domain_ownership(self) -> bool:
        """Whether the provider's tokens can carry a tenancy that asserts ownership of an email's domain."""
        return self._facts.can_assert_domain_ownership

    @property
    def disconnect_fully_revokes(self) -> bool:
        """Whether revoking a token removes the user's portal-level OAuth grant."""
        return self._facts.disconnect_fully_revokes

    @property
    def display_name(self) -> str:
        """The provider's name as it appears in messages and documentation."""
        return self._facts.display_name

    @property
    def host_suffixes(self) -> tuple[str, ...]:
        """The provider's own OAuth endpoint hosts, matched on a label boundary."""
        return self._facts.host_suffixes

    @property
    def identity_handler_class_name(self) -> str:
        """The name of the class in the provider's module that fetches identity."""
        return self._facts.identity_handler_class_name

    @property
    def revocation_handler_class_name(self) -> str | None:
        """The name of the class in the provider's module that revokes a token."""
        return self._facts.revocation_handler_class_name

    @property
    def scope_separator(self) -> str:
        """The string the provider's scope parameter is joined with."""
        return self._facts.scope_separator

    @property
    def user_token_response_field(self) -> str | None:
        """The member of a token-endpoint response carrying the token issued for the authorizing person."""
        return self._facts.user_token_response_field

    ATLASSIAN = (
        "atlassian",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="Atlassian",
            host_suffixes=("auth.atlassian.com",),
            identity_handler_class_name="AtlassianIdentityHandler",
            revocation_handler_class_name=None,
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    GITHUB = (
        "github",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=True,
            display_name="GitHub",
            host_suffixes=("github.com",),
            identity_handler_class_name="GitHubIdentityHandler",
            revocation_handler_class_name="GitHubRevocationHandler",
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    GOOGLE = (
        "google",
        ProviderFacts(
            can_assert_domain_ownership=True,
            disconnect_fully_revokes=True,
            display_name="Google",
            host_suffixes=("google.com", "googleapis.com"),
            identity_handler_class_name="GoogleIdentityHandler",
            revocation_handler_class_name="GoogleRevocationHandler",
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    HUBSPOT = (
        "hubspot",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="HubSpot",
            host_suffixes=("api.hubapi.com", "app.hubspot.com"),
            identity_handler_class_name="HubSpotIdentityHandler",
            revocation_handler_class_name="HubSpotRevocationHandler",
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    LINEAR = (
        "linear",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="Linear",
            host_suffixes=("linear.app",),
            identity_handler_class_name="LinearIdentityHandler",
            revocation_handler_class_name=None,
            scope_separator=",",
            user_token_response_field=None,
        ),
    )
    MICROSOFT = (
        "microsoft",
        ProviderFacts(
            can_assert_domain_ownership=True,
            disconnect_fully_revokes=False,
            display_name="Microsoft",
            host_suffixes=("login.microsoftonline.com",),
            identity_handler_class_name="MicrosoftIdentityHandler",
            revocation_handler_class_name=None,
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    NOTION = (
        "notion",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="Notion",
            host_suffixes=("api.notion.com",),
            identity_handler_class_name="NotionIdentityHandler",
            revocation_handler_class_name="NotionRevocationHandler",
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    SALESFORCE = (
        "salesforce",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="Salesforce",
            host_suffixes=("salesforce.com",),
            identity_handler_class_name="SalesforceIdentityHandler",
            revocation_handler_class_name=None,
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )
    SLACK = (
        "slack",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="Slack",
            host_suffixes=("slack.com",),
            identity_handler_class_name="SlackIdentityHandler",
            revocation_handler_class_name="SlackRevocationHandler",
            scope_separator=",",
            user_token_response_field="authed_user",
        ),
    )
    TYPEFORM = (
        "typeform",
        ProviderFacts(
            can_assert_domain_ownership=False,
            disconnect_fully_revokes=False,
            display_name="Typeform",
            host_suffixes=("api.typeform.com",),
            identity_handler_class_name="TypeformIdentityHandler",
            revocation_handler_class_name=None,
            scope_separator=" ",
            user_token_response_field=None,
        ),
    )


def _build_allowing_plain_http(
    cls: type[_ModelT], fields: tuple[UrlField | str, ...], values: dict[str, Any]
) -> _ModelT:
    """Build a model that accepts plain HTTP for the named URL fields, and say so in the log.

    NOTE: Nothing is logged for a build that is refused, so a line in the log names the fields a waiver
    is in force for.

    Args:
        cls: The model to build.
        fields: The URL fields plain HTTP is accepted for.
        values: The field values to build from.

    Returns:
        The built model, recording the fields it accepts plain HTTP for.

    Raises:
        ConfigurationError: If the values are refused, or a name is no URL field.
    """
    waiver = frozenset(fields)
    model = cls.model_validate({**values, _PLAIN_HTTP_WAIVER: waiver}, context={_PLAIN_HTTP_WAIVER: _WAIVER_SENTINEL})
    logger.warning("plain http accepted for %s; use this for local development only", sorted(str(f) for f in waiver))
    return model


def _refusal_text(error: ValidationError) -> str:
    """Return a model's refusals as one line, dropping the value the framework attached to each.

    NOTE: A refusal a model's own validator wrote is passed through as it stands, so a validator
    that interpolates a value into its message still carries that value here.

    Args:
        error: The refusal raised while validating the model.

    Returns:
        One line naming each refused field and why, or the model-level reason when a refusal names no field.
    """
    refusals: list[str] = []
    for entry in error.errors(include_url=False, include_input=False, include_context=False):
        reason = entry["msg"].removeprefix("Value error, ")
        # NOTE: A mapping key of the marker's own text in the marker's own position is dropped with it.
        path = entry["loc"]
        if path and path[-1] == _DICT_KEY_MARKER:
            path = path[:-1]
        field = ".".join(str(part) for part in path)
        refusals.append(f"{field}: {reason}" if field else reason)
    return "; ".join(refusals)


def _refuse_a_url_carrying_a_credential(model: BaseModel) -> BaseModel:
    """Refuse a URL field whose authority carries a credential, naming the field that carries it.

    A field of :class:`UrlField` that the model does not hold is skipped, so one rule covers models
    holding different subsets of them.

    Args:
        model: The model to read the URL fields of.

    Returns:
        The model, unchanged.

    Raises:
        ValueError: If a URL field carries userinfo, or its authority cannot be read.
    """
    for field in UrlField:
        url = getattr(model, field.value, None)
        if url is None:
            continue
        credential = authority_credential(url)
        match credential:
            case AuthorityCredential.ABSENT:
                continue
            case AuthorityCredential.MALFORMED:
                msg = f"{field} is malformed"
                raise ValueError(msg)
            case AuthorityCredential.PRESENT:
                msg = f"{field} must not carry userinfo"
                raise ValueError(msg)
            case _:
                assert_never(credential)
    return model


def _refuse_a_url_carrying_a_fragment(model: BaseModel) -> BaseModel:
    """Refuse a URL field that carries a fragment, naming the field that carries it.

    No field of :class:`UrlField` may carry one. RFC 6749 sections 3.1, 3.1.2 and 3.2 state it of the
    authorization, redirection and token endpoints, RFC 8414 section 2 of the issuer, and RFC 8707
    section 2 of a resource indicator. The rule holds for the rest because a fragment names a part of
    a retrieved document, so a value carrying one states something no request can carry.

    A field of :class:`UrlField` that the model does not hold is skipped, and so is one stating no
    value, so one rule covers models holding different subsets of them.

    Args:
        model: The model to read the URL fields of.

    Returns:
        The model, unchanged.

    Raises:
        ValueError: If a URL field carries a fragment.
    """
    for field in UrlField:
        url = getattr(model, field.value, None)
        if url is not None and has_fragment(url):
            msg = f"{field} must not contain a fragment"
            raise ValueError(msg)
    return model


def _refuse_a_url_without_tls(model: BaseModel) -> BaseModel:
    """Refuse a URL field stating a transport this model does not accept.

    A field naming an endpoint must state ``https``, the only scheme that protects what a request
    carries.
    A loopback host is accepted over ``http`` with no waiver, because a request to it reaches no
    network.
    Every other scheme is refused, including one this library cannot send, and so is an empty value.
    A field of :class:`UrlField` that the model does not hold is skipped, so one rule covers models
    holding different subsets of them.

    Args:
        model: The model to read the URL fields of.

    Returns:
        The model, unchanged.

    Raises:
        ValueError: If a URL field states a transport this model does not accept, or is empty, or a
            recorded waiver names a field that needs none.
    """
    waived: frozenset[UrlField] = getattr(model, _PLAIN_HTTP_WAIVER, frozenset())
    for field in sorted(waived):
        if field.value not in type(model).model_fields or field.transport is UrlTransport.UNCHECKED:
            msg = f"{field} needs no waiver"
            raise ValueError(msg)
    for field in UrlField:
        url = getattr(model, field.value, None)
        if url is None or field.transport is UrlTransport.UNCHECKED:
            continue
        if not url:
            msg = f"{field} must not be empty"
            raise ValueError(msg)
        if uses_allowed_transport(url, plain_http_allowed=field in waived):
            continue
        msg = f"{field} must use https, or http on a loopback host"
        raise ValueError(msg)
    return model


def _refuse_a_waiver_that_did_not_come_from_code(model: BaseModel, info: ValidationInfo) -> BaseModel:
    """Refuse a plain-HTTP waiver that was not stated in code.

    A waiver read back out of storage would carry one machine's exception to wherever the data was
    moved.

    NOTE: The waiver is read off the built model, because an input validated from attributes states
    no mapping to read.

    Args:
        model: The model to read the waiver of.
        info: The validation this runs within.

    Returns:
        The model, unchanged.

    Raises:
        ValueError: If the model records a waiver that was not stated in code.
    """
    waived = getattr(model, _PLAIN_HTTP_WAIVER, frozenset())
    context = info.context if isinstance(info.context, Mapping) else {}
    if waived and context.get(_PLAIN_HTTP_WAIVER) is not _WAIVER_SENTINEL:
        msg = f"{_PLAIN_HTTP_WAIVER} is stated through unsafe.allow_plain_http, not as data"
        raise ValueError(msg)
    return model


def _refuse_without_repeating_the_value(
    cls: type[BaseModel], data: Any, handler: ModelWrapValidatorHandler[Any]
) -> Any:
    """Validate a model, refusing with a configuration error that repeats no value it was given.

    A validation refusal carries the raw value it was given, which for a model that holds a
    credential means a caller recording the refusal records the credential with it.

    NOTE: Attach this as a model's last validator, so it wraps the others. One attached to a base
    class does not wrap a subclass's own validators, whose refusals would then escape unscrubbed.

    NOTE: A model validated as a field of another model refuses with this error rather than one the
    outer model can collect. The refusal names the field inside this model and not the path to it.
    Any other refusal the outer model would have reported is lost.

    Args:
        cls: The model being validated.
        data: The value to validate, as it arrived.
        handler: The validation this wraps.

    Returns:
        The validated model.

    Raises:
        ConfigurationError: If validation refuses the value.
    """
    refusals: str | None = None
    try:
        return handler(data)
    except ValidationError as error:
        refusals = _refusal_text(error)
    # NOTE: This raise stays outside the except block, so the refusal it replaces is not reachable from it.
    raise ConfigurationError(refusals)


# Attach this as a model's last validator, so it wraps the others. It is shared rather than written in
# each model, so it types against the base and not each concrete model.
_REPEATS_NO_VALUE = model_validator(mode="wrap")(
    classmethod(_refuse_without_repeating_the_value)  # ty: ignore[invalid-argument-type]
)

# Attach this to every model that holds a URL field, so one rule decides what any of them may carry.
_URLS_CARRY_NO_FRAGMENT = model_validator(mode="after")(_refuse_a_url_carrying_a_fragment)

# Attach this to every model that holds a URL field, so one rule decides what any of them may carry.
_URLS_CARRY_NO_USERINFO = model_validator(mode="after")(_refuse_a_url_carrying_a_credential)

# Attach this to every model that declares endpoints, so one rule decides what their schemes must state.
_URLS_STATE_THEIR_TRANSPORT = model_validator(mode="after")(_refuse_a_url_without_tls)

# Attach this to every model that records a plain-HTTP waiver, so only code can state one.
_WAIVER_COMES_FROM_CODE = model_validator(mode="after")(_refuse_a_waiver_that_did_not_come_from_code)


def _stated_values(query: Mapping[str, Any], name: str) -> list[Any]:
    """Return every value ``query`` states for ``name``.

    A query may state one name more than once, and a mapping built from one keeps those values in its
    own way: through a reader for repeated values, or as a sequence under the name. A mapping that
    kept only one of them states only that one, and nothing here can tell that it did.
    NOTE: The readers are named by convention rather than by any protocol, so the spellings are listed
    rather than derived. ``get_list`` is the one this library's own HTTP client uses, ``getall`` is
    aiohttp's and WebOb's, and ``getlist`` is Starlette's, Werkzeug's and Django's. A mapping naming
    its reader a fourth way reads as having kept one value, which cannot be told apart from having
    been given one.

    Args:
        query: The query to read, which must state ``name``.
        name: The parameter to read.

    Returns:
        The values, in the order the query states them.
    """
    for reader in ("get_list", "getall", "getlist"):
        read_every = getattr(query, reader, None)
        if callable(read_every):
            return list(read_every(name))
    value = query[name]
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray | memoryview):
        return list(value)
    return [value]


# The callback parameters that carry a credential, which are read wrapped so no frame of the reader
# binds one as a plain string.
_CALLBACK_CREDENTIALS = frozenset({"code"})


def _stated_callback_values(query: Mapping[str, Any], name: str) -> list[Any]:
    """Return every value a callback query states for one parameter, wrapping a credential as it is read.

    The wrapping happens here rather than where the values are checked, because a frame that can
    refuse the query must hold no credential as a plain string.

    Args:
        query: The query to read, which must state ``name``.
        name: The parameter to read.

    Returns:
        The values, in the order the query states them, with a credential wrapped.
    """
    values = _stated_values(query, name)
    if name not in _CALLBACK_CREDENTIALS:
        return values
    return [SecretToken(value) if isinstance(value, str) else value for value in values]


def _stated_extra_token(extras: Mapping[str, Any], name: str) -> SecretToken | None:
    """Return a token an extras mapping states under one name, wrapped as it is read.

    The wrapping happens here rather than where the token is used, because a frame that can refuse
    what it was given must hold no credential as a plain string. This frame refuses nothing, so it
    reaches no traceback.

    Args:
        extras: The extras to read.
        name: The member to read.

    Returns:
        The token wrapped, or ``None`` where the mapping states none under that name or states one
        that is no string.
    """
    stated = extras.get(name)
    if isinstance(stated, SecretToken):
        return stated
    return SecretToken(stated) if isinstance(stated, str) else None


class _RefusesWithoutRepeating(BaseModel):
    """A model that refuses without repeating the value it was given, at each entry point of its own.

    A framework refusal carries the raw value it was given, which for a model that holds a credential
    means a caller recording the refusal records the credential with it. Each entry point here raises a
    configuration error stating what it refused, naming the field where the refusal names one.

    NOTE: A model must also attach the shared wrap validator as its last member, which covers the entry
    points the framework owns. A wrap validator attached here would not wrap a subclass's own validators.
    """

    def __reduce__(self) -> Any:
        """Reduce for pickling, refusing a model that records a plain-HTTP waiver.

        A waiver states one machine's exception, and pickling carries it to wherever the bytes go.

        Returns:
            What the framework reduces this model to.

        Raises:
            ConfigurationError: If the model records a waiver.
        """
        if getattr(self, _PLAIN_HTTP_WAIVER, frozenset()):
            msg = f"a model that accepts plain http cannot be stored; state {_PLAIN_HTTP_WAIVER} in code instead"
            raise ConfigurationError(msg)
        return super().__reduce__()

    def __setattr__(self, name: str, value: Any) -> None:
        """Set an attribute, refusing without repeating the value it was given.

        NOTE: Only a validation refusal is scrubbed. A model that is not frozen can refuse a change with
        another error class, which passes through as the framework wrote it.

        Args:
            name: The name of the attribute to set.
            value: The value to set it to.

        Raises:
            ConfigurationError: If the change is refused.
        """
        refusals: str | None = None
        try:
            super().__setattr__(name, value)
        except ValidationError as error:
            refusals = _refusal_text(error)
        else:
            return
        # NOTE: This raise stays outside the except block, so the refusal it replaces is not reachable from it.
        raise ConfigurationError(refusals)

    @classmethod
    def model_validate_json(cls, json_data: str | bytes | bytearray, **kwargs: Any) -> Self:
        """Validate a JSON document, refusing without repeating the value it was given.

        A document the parser refuses is refused before any field of it is read, so the framework's
        refusal carries the whole document rather than one field's value.

        Args:
            json_data: The document to validate.
            **kwargs: The validation options, passed on as given.

        Returns:
            The validated model.

        Raises:
            ConfigurationError: If validation refuses the document.
        """
        refusals: str | None = None
        try:
            return super().model_validate_json(json_data, **kwargs)
        except ValidationError as error:
            refusals = _refusal_text(error)
        # NOTE: This raise stays outside the except block, so the refusal it replaces is not reachable from it.
        raise ConfigurationError(refusals)

    @classmethod
    def model_validate_strings(cls, obj: Any, **kwargs: Any) -> Self:
        """Validate a mapping of strings, refusing without repeating the value it was given.

        A value that is not a mapping is refused before any field of it is read, so the framework's
        refusal carries the whole value rather than one field's.

        Args:
            obj: The value to validate.
            **kwargs: The validation options, passed on as given.

        Returns:
            The validated model.

        Raises:
            ConfigurationError: If validation refuses the value.
        """
        refusals: str | None = None
        try:
            return super().model_validate_strings(obj, **kwargs)
        except ValidationError as error:
            refusals = _refusal_text(error)
        # NOTE: This raise stays outside the except block, so the refusal it replaces is not reachable from it.
        raise ConfigurationError(refusals)

    def with_changes(self, **updates: Any) -> Self:
        """Return a copy stating ``updates``, validated as a model built from its values is.

        A frozen model refuses a change in place, and the framework's own copy runs no validator, so a
        change made any other way keeps none of the rules this model enforces.

        NOTE: A plain-HTTP waiver this model holds is carried into the copy, because such a waiver was
        stated in code. Neither the waiver nor a URL it covers can be changed here, because a waiver
        was stated for the URL it accepted, and pointing it elsewhere would state one no code stated.

        Args:
            **updates: The field values the copy states instead of this model's own. Each must name a
                field of this model that no plain-HTTP waiver covers.

        Returns:
            The validated copy.

        Raises:
            ConfigurationError: If an update names no field of this model, if one names the plain-HTTP
                waiver or a URL the waiver covers, or if the copy is refused.
        """
        fields = type(self).model_fields
        unknown = sorted(name for name in updates if name not in fields)
        if unknown:
            msg = f"{', '.join(unknown)}: no such field"
            raise ConfigurationError(msg)
        if _PLAIN_HTTP_WAIVER in updates:
            msg = f"{_PLAIN_HTTP_WAIVER} is stated through unsafe.allow_plain_http, not changed"
            raise ConfigurationError(msg)
        waived: frozenset[UrlField] = getattr(self, _PLAIN_HTTP_WAIVER, frozenset())
        covered = sorted(str(field) for field in waived if str(field) in updates)
        if covered:
            msg = f"{', '.join(covered)}: accepts plain http, so state the URL through unsafe.allow_plain_http"
            raise ConfigurationError(msg)
        # A field the framework's own build left unset states no value, and validation names it.
        values = {name: getattr(self, name) for name in fields if hasattr(self, name)}
        context = {_PLAIN_HTTP_WAIVER: _WAIVER_SENTINEL} if waived else None
        return type(self).model_validate({**values, **updates}, context=context)


class RequestLimits(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """What this library spends on one outbound request, in time and in memory.

    One set of limits governs every request this library sends. Each limit is positive and finite, so no
    limit can be turned off.

    Attributes:
        connect_seconds: The limit on establishing a connection, which counts toward the whole-request
            limit and so cannot exceed it.
        max_body_bytes: The limit on the decoded body a response may state. It is counted as the body
            arrives, so no more than this is retained however far a compressed body would expand.
        request_seconds: The limit on a whole request, however many steps it takes, including reading
            the body it answers with.
    """

    connect_seconds: float = _DEFAULT_CONNECT_SECONDS
    max_body_bytes: int = _DEFAULT_BODY_BYTES
    request_seconds: float = _DEFAULT_REQUEST_SECONDS

    @model_validator(mode="after")
    def _every_limit_is_positive_and_finite(self) -> RequestLimits:
        """Reject a limit that bounds nothing or refuses every request.

        Returns:
            The validated limits, unchanged.

        Raises:
            ValueError: If a limit is zero, negative, infinite, or not a number.
        """
        for name in type(self).model_fields:
            limit = getattr(self, name)
            if not math.isfinite(limit) or limit <= 0:
                msg = f"{name} must be a positive finite number"
                raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _connecting_fits_inside_the_request(self) -> RequestLimits:
        """Reject a connect limit the whole-request limit would cancel before it could ever elapse.

        Returns:
            The validated limits, unchanged.

        Raises:
            ValueError: If ``connect_seconds`` is longer than ``request_seconds``.
        """
        if self.connect_seconds > self.request_seconds:
            msg = "connect_seconds must not exceed request_seconds"
            raise ValueError(msg)
        return self

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class ScopeMetadata(_RefusesWithoutRepeating, frozen=True):
    """Consent-UI metadata for a single OAuth scope.

    Field shape mirrors apron-tools' ``ScopeMetadata`` so a consumer can
    concatenate ``CapabilityGroup.metadata()`` from apron-tools with
    :attr:`ProviderConfig.scope_metadata` to produce a complete
    ``list[ScopeMetadata]`` for a consent picker. apron-auth declares
    metadata only for the cross-cutting scopes its presets inject;
    apron-tools owns metadata for tool-level scopes.

    Attributes:
        scope: The OAuth scope string sent to the provider, exactly as it
            appears in :attr:`ProviderConfig.scopes`.
        label: Short human-readable name for the consent picker.
        description: Longer explanation of what granting this scope does;
            should match the provider's authorize-page wording where
            possible so the consent picker stays in sync with what the
            user sees at the provider.
        access_type: Coarse classification used for visual grouping in
            the consent picker.
        required: When ``True``, the consumer's UI should not allow the
            user to deselect the scope — typically because the OAuth
            flow itself depends on it (e.g. ``openid`` for identity,
            ``offline_access`` for refresh tokens).
    """

    scope: str
    label: str
    description: str
    access_type: AccessType
    required: bool = False

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class ProviderConfig(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """OAuth provider configuration — endpoints, credentials, behavior.

    Construction and validation refuse a field this model does not define, so a renamed or mistyped
    one cannot be dropped silently and leave the config weaker than the caller asked for.

    No URL field carries userinfo, because each one is sent to the provider, handed to a browser,
    or recorded wherever the config is.
    None carries a fragment either, which each endpoint's specification forbids and which names a
    part of a retrieved document rather than anything a request can carry.

    Attributes:
        client_secret: The client secret for a confidential client, and ``None`` for a public one.
            A secret is the string it holds, so a wrapper holding nothing and a string with no
            non-blank character both state no secret and read as ``None``.
        scope_separator: The delimiter the ``scope`` request parameter is joined with,
            and the one a granted scope string is split on.
            An empty value is refused.
            Defaults to a single space (RFC 6749 section 3.3).
        extra_params: Fixed parameters added to every authorization request.
            A reserved parameter is refused, and the error names it.
            Reserved parameters bind the request to the client, such as ``state`` and ``code_challenge``,
            or replace the request as a whole, such as ``request_uri``.
        disconnect_fully_revokes: Whether ``revoke_token`` removes the
            user's portal-level OAuth grant.

            When ``True``, calling
            :meth:`~apron_auth.client.OAuthClient.revoke_token` is
            sufficient to force a fresh consent screen on the next
            authorization flow — enabling automatic scope-reduction
            (tier 1) end-to-end inside the OAuth flow.

            When ``False``, revocation only invalidates the current
            token. A subsequent authorization flow reuses the existing
            portal-level grant and the user keeps their previously-
            granted scopes regardless of what's requested. Consumers
            must surface a deep link to the provider's app-management
            settings (tier 3) for the user to remove the grant
            manually.

            Defaults to ``False``. Over-claiming silently breaks scope
            reduction; under-claiming harmlessly falls back to the
            manual deep-link path.
        scope_metadata: Consent-UI metadata for the cross-cutting scopes
            the preset injects into :attr:`scopes` (e.g. ``openid``,
            ``offline_access``). Empty when the preset does not inject
            any scopes of its own. Consumers building a consent picker
            should concatenate apron-tools' ``CapabilityGroup.metadata()``
            with this list to cover both tool-level and cross-cutting
            scopes without a parallel hand-maintained table.
        required_scope_families: Set-level scope constraints expressing
            "at least one of these scope sets must be requested".  Each
            inner list is an "at-least-one-of" group; the constraint is
            satisfied when the final scope selection contains at least
            one scope drawn from at least one family.  Used by providers
            (e.g. Slack) whose token endpoint applies a set-level OR
            rule that cannot be expressed as per-scope
            :attr:`ScopeMetadata.required`.  A consent picker can
            enforce the constraint generically without provider-specific
            knowledge.  Defaults to empty (no set-level constraint).
        can_assert_domain_ownership: ``True`` only for providers whose
            tokens can in principle carry a tenancy that asserts the
            authenticated user belongs to the email's domain (e.g.
            Google Workspace via the ``hd`` claim). Taken from
            :attr:`provider` when the config names one, and set by the
            preset otherwise. Consumers building domain-gated tenancy
            can refuse to wire up an incapable provider at startup
            rather than discovering the gap at login time.
            Defaults to ``False``.
        implicit_scopes: Mapping from a high-level scope to the
            finer-grained scopes it implicitly includes — used to avoid
            false "missing scope" reports. Holding a high-level scope
            often implies holding narrower ones: a token with GitHub's
            ``repo`` implicitly holds ``public_repo``, so checking that
            token for ``public_repo`` alone would wrongly report it as
            missing. :meth:`resolve_implicit_scopes` expands a granted set
            against this mapping. Set by the preset; empty when a provider
            has no such relationships.
        issuer: Expected issuer identifier (RFC 8414) of the authorization
            server, used to validate the authorization-response ``iss``
            parameter (RFC 9207) before a code is redeemed, and the ``iss``
            claim of an ID token the code exchange returns. Both are compared
            exactly, so a templated or scheme-less value does not belong here.
            ``None`` when no issuer is known, which disables both checks —
            the default for presets that do not opt in.
        require_iss: Whether an authorization response that omits ``iss``
            must be rejected. Set ``True`` when the authorization server
            advertises support for the ``iss`` parameter, so a stripped
            ``iss`` cannot silently bypass the mix-up check. Ignored when
            :attr:`issuer` is ``None``. Defaults to ``False``.

            The default leaves a hand-built config that sets :attr:`issuer`
            but not this flag catching only a *mismatched* ``iss``, not a
            *stripped* one — an attacker who removes ``iss`` slips past. A
            caller that knows its authorization server emits ``iss`` should
            set this ``True`` to close that gap; :func:`apron_auth.mcp.to_provider_config`
            does so automatically from the discovered metadata.
        resource: RFC 8707 resource indicator identifying the service the
            issued token is audience-bound to. When set, it must be an
            absolute URI without a fragment (RFC 8707); an invalid value is
            rejected. It is sent on the authorization request
            and on the token-exchange and refresh requests, so the
            authorization server can restrict the token's audience to this
            resource. ``None`` (the default) emits no ``resource`` parameter
            anywhere, preserving behavior for providers that do not use
            resource indicators.
        use_builtin_identity_handler: Whether this library may establish identity with the identity
            handler of the provider :attr:`provider` names.
            Set ``False`` to leave a handler passed to :class:`~apron_auth.client.OAuthClient` as the
            only source of identity. A config that names no provider has no handler of its own either
            way. Defaults to ``True``.
        max_pending_age_seconds: The age, in seconds, past which a pending authorization request is refused
            at the code exchange. A pending state exactly this old still passes that check.
            Must be a positive finite number. Defaults to 600 (ten minutes).
        revocation_cleanup_seconds: The wall clock allowed for revoking the tokens of a response this
            library refuses. Each revocation is canceled past it.
            NOTE: A revocation handler that does not stop when it is canceled can still delay the
            refusal, because this library waits for the cancellation it asked for.
            Must be a positive finite number. Defaults to 10.
        limits: The limits on every request sent for this provider.
            This library reads them wherever it sends one.
            An identity or revocation handler of a caller's own reads them from the config it is given.
            Defaults to :class:`RequestLimits`'s own limits.
        provider: The built-in provider this config is labeled with, which every preset sets to its own.
            ``None`` for a hand-built config, and for a generic OpenID or MCP config.
            When set, each fact :data:`FACTS_TAKEN_FROM_PROVIDER` names must equal the member's, and a
            config that contradicts one is refused.
            NOTE: The label is not an attestation. Nothing else about a config is checked against the
            member, so a caller must not read this as proof of where the endpoints lead.
            NOTE: A member's facts are taken as a config is built and are not taken again, so this
            field cannot be changed. A preset builds a config labeled with its own provider, and a
            config naming none is built by hand.
        allow_insecure_http_for: The URL fields this config accepts plain HTTP for. Empty by
            default, and stated only through :meth:`unsafe.allow_plain_http`, so a waiver read back
            out of storage is refused. A loopback host needs no waiver, because a request to one
            reaches no network.
            NOTE: A config recording a waiver cannot be validated as a field of another model,
            because that validation cannot tell a waiver stated in code from one read out of data.
    """

    client_id: str
    client_secret: ClientSecret = None
    authorize_url: str
    token_url: str
    revocation_url: str | None = None
    redirect_uri: str | None = None
    scopes: list[str] = []
    scope_separator: str = " "
    use_pkce: bool = True
    token_endpoint_auth_method: TokenEndpointAuthMethod = TokenEndpointAuthMethod.CLIENT_SECRET_POST
    extra_params: dict[str, str] = {}
    disconnect_fully_revokes: bool = False
    scope_metadata: list[ScopeMetadata] = []
    required_scope_families: list[list[str]] = []
    can_assert_domain_ownership: bool = False
    implicit_scopes: dict[str, frozenset[str]] = {}
    issuer: str | None = None
    require_iss: bool = False
    resource: str | None = None
    use_builtin_identity_handler: bool = True
    max_pending_age_seconds: float = DEFAULT_MAX_AGE_SECONDS
    revocation_cleanup_seconds: float = _DEFAULT_REVOCATION_CLEANUP_SECONDS
    limits: RequestLimits = RequestLimits()
    provider: Provider | None = None
    allow_insecure_http_for: frozenset[UrlField] = Field(default=frozenset(), json_schema_extra={"readOnly": True})

    # The name is lowercase because it reads as a namespace at the call site, not as a type.
    class unsafe:  # noqa: N801
        """Builders that give up a protection this config otherwise requires."""

        @staticmethod
        def allow_plain_http(*fields: UrlField | str, **values: Any) -> ProviderConfig:
            """Build a configuration that accepts plain HTTP for the named URL fields.

            Every other URL field still has to state TLS, so a waiver reaches no field it does not name.
            A loopback host needs no waiver, because a request to it reaches no network.
            A waiver states what this configuration accepts, not what its values happen to be, so one
            naming a field that holds ``https`` is accepted and recorded.

            NOTE: This builds a :class:`ProviderConfig`, including when it is reached through a subclass.

            Args:
                *fields: The URL fields plain HTTP is accepted for.
                **values: The field values to build from.

            Returns:
                The built configuration, recording the fields it accepts plain HTTP for.

            Raises:
                ConfigurationError: If the values are refused, or a name is no URL field.
            """
            return _build_allowing_plain_http(ProviderConfig, fields, values)

    @model_validator(mode="after")
    def _client_secret_presence_matches_auth_method(self) -> ProviderConfig:
        """Reject a config whose secret presence contradicts its auth method.

        The ``token_endpoint_auth_method`` decides the client type, and the secret must agree.
        A method that requires no secret is a public client, and presenting one would attach client
        credentials to requests a public client must send unauthenticated.
        Every other method requires the secret it sends.
        A secret that states nothing has already read as absent by the time this runs, so a config
        carrying one is refused here rather than failing at the token endpoint.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If a public client carries a secret, or a
                confidential client lacks one.
        """
        is_public = not self.token_endpoint_auth_method.requires_secret
        if is_public and self.client_secret is not None:
            msg = f"client_secret must be omitted when token_endpoint_auth_method is '{TokenEndpointAuthMethod.NONE}'"
            raise ValueError(msg)
        if not is_public and self.client_secret is None:
            msg = f"client_secret is required unless token_endpoint_auth_method is '{TokenEndpointAuthMethod.NONE}'"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _authorize_url_does_not_set_reserved_parameters(self) -> ProviderConfig:
        """Reject an authorization URL whose own query sets a parameter reserved for the request itself.

        A reserved parameter binds the request to the client, or replaces the request as a whole.
        The request drops such a parameter rather than sending it, so a configuration that sets one
        never sends what it states, and refusing such a config reports that before any sign-in.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If the ``authorize_url`` query holds a reserved authorization request parameter.
        """
        refused = sorted(RESERVED_AUTHORIZATION_PARAMS & query_parameters(self.authorize_url).keys())
        if refused:
            msg = f"authorize_url must not set reserved authorization request parameters: {', '.join(refused)}"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _extra_params_do_not_set_reserved_parameters(self) -> ProviderConfig:
        """Reject an extra parameter that is reserved for the authorization request itself.

        A reserved parameter binds the request to the client, or replaces the request as a whole.
        Refusing such a config reports the misconfiguration before any sign-in.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``extra_params`` holds a reserved authorization request parameter.
        """
        refused = sorted(RESERVED_AUTHORIZATION_PARAMS & self.extra_params.keys())
        if refused:
            msg = f"extra_params must not set reserved authorization request parameters: {', '.join(refused)}"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _max_pending_age_is_positive_and_finite(self) -> ProviderConfig:
        """Reject a maximum pending age that would refuse every pending state or none.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``max_pending_age_seconds`` is zero, negative, infinite, or not a number.
        """
        if not math.isfinite(self.max_pending_age_seconds) or self.max_pending_age_seconds <= 0:
            msg = "max_pending_age_seconds must be a positive finite number"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _revocation_cleanup_is_positive_and_finite(self) -> ProviderConfig:
        """Reject a cleanup limit that would cancel every revocation or wait forever for one.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``revocation_cleanup_seconds`` is zero, negative, infinite, or not a number.
        """
        if not math.isfinite(self.revocation_cleanup_seconds) or self.revocation_cleanup_seconds <= 0:
            msg = "revocation_cleanup_seconds must be a positive finite number"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _resource_is_absolute_uri(self) -> ProviderConfig:
        """Reject a resource indicator that is not an absolute URI without a fragment.

        RFC 8707 requires a resource indicator to be an absolute URI (RFC 3986
        section 4.3): it carries a scheme and no fragment.
        ``None`` is allowed and disables the indicator. Validating at
        construction keeps an empty, relative, or fragment-bearing value from
        reaching the authorization server, where it would silently weaken or
        break audience binding.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``resource`` is set but is not an absolute URI, or
                carries a fragment.
        """
        if self.resource is None:
            return self
        fault = resource_indicator_fault(self.resource)
        if fault is None:
            return self
        match fault:
            case ResourceIndicatorFault.FRAGMENT:
                msg = "resource must not contain a fragment"
            case ResourceIndicatorFault.MALFORMED:
                msg = "resource is malformed"
            case ResourceIndicatorFault.RELATIVE:
                msg = "resource must be an absolute URI when set"
            case _:
                assert_never(fault)
        raise ValueError(msg)

    @model_validator(mode="after")
    def _scope_separator_is_not_empty(self) -> ProviderConfig:
        """Reject a separator that no scope string can be split on.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``scope_separator`` is empty.
        """
        if not self.scope_separator:
            msg = "scope_separator must not be empty"
            raise ValueError(msg)
        return self

    @model_validator(mode="before")
    @classmethod
    def _take_provider_facts_from_member(cls, data: Any) -> Any:
        """Fill the facts a provider member states, for a config that names one and leaves them out.

        The member is the one statement of a provider's facts, so a config that names it need not
        repeat them. A value given explicitly is left alone, and the check after this one refuses
        one that contradicts the member.

        Args:
            data: The raw input, which is a mapping when the config is built from keywords or JSON.

        Returns:
            A mapping with each stated fact filled in where it was left out, leaving the caller's own
            mapping as it was.
        """
        if not isinstance(data, Mapping):
            return data
        try:
            member = Provider(data["provider"])
        except (KeyError, ValueError):
            return data
        data = dict(data)
        for fact in FACTS_TAKEN_FROM_PROVIDER:
            data.setdefault(fact, getattr(member, fact))
        return data

    @model_validator(mode="after")
    def _provider_facts_match_member(self) -> ProviderConfig:
        """Reject a config whose per-provider facts contradict its provider.

        The member states a provider's facts once. A config that named a member and carried a different
        value for one of them would answer one way from the config and another from the member.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``provider`` is set and a fact the config takes from it differs from the
                member's.
        """
        if self.provider is None:
            return self
        for fact in FACTS_TAKEN_FROM_PROVIDER:
            stated = getattr(self.provider, fact)
            carried = getattr(self, fact)
            if carried != stated:
                msg = f"{fact} must be {stated!r} for provider {self.provider.display_name}, got {carried!r}"
                raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _revocation_endpoint_sits_with_the_token_endpoint(self) -> ProviderConfig:
        """Reject a config whose revocation endpoint is on a host revocation is not permitted at.

        :meth:`permits_revocation_at` states the rule, and refusing such a config reports a
        configuration that breaks it before it sends a token anywhere.

        Returns:
            The validated config, unchanged.

        Raises:
            ValueError: If ``provider`` is set and revocation is not permitted at the revocation
                endpoint's host. The message names the hosts alone, because a rejected authority
                can carry a credential.
        """
        if self.provider is None or self.revocation_url is None:
            return self
        revocation_host = url_host(self.revocation_url)
        if self.permits_revocation_at(revocation_host):
            return self
        msg = (
            f"revocation_url names {revocation_host} and token_url names {url_host(self.token_url)}. "
            f"A token is revoked where it was issued, so both must name one host, or both must name "
            f"{self.provider.display_name} hosts."
        )
        raise ValueError(msg)

    def permits_revocation_at(self, host: str) -> bool:
        """Report whether a token this configuration's token endpoint issued may be revoked at ``host``.

        A revocation request carries the token, so the host has to answer for it: the one that
        issued it, or another of the named provider's own hosts. A subdomain of the issuing host is
        a separate authority, so only that host itself answers for what it issued. A trailing dot
        names the same host, and so does a different case, so neither makes one host two.
        A configuration naming no provider permits every host, because it states no provider whose
        hosts the rule could name. The caller passing such a configuration holds the only statement
        of where its token may be sent.

        Args:
            host: The hostname a revocation request would be sent to.

        Returns:
            Whether a revocation request may be sent to the host.
        """
        if self.provider is None:
            return True
        host = host_name(host).lower()
        token_host = host_name(url_host(self.token_url)).lower()
        if host and host == token_host:
            return True
        suffixes = self.provider.host_suffixes
        return matches_suffix(host, suffixes) and matches_suffix(token_host, suffixes)

    def basic_auth(self) -> BasicAuthCredential | None:
        """Return the client's HTTP Basic credential, or None for a public client.

        A public client declares a ``token_endpoint_auth_method`` of ``"none"``, presents no client
        authentication, and returns None.
        A confidential client authenticates with its ``client_id`` and ``client_secret``.
        The declared method drives the decision, so a public client presents no credential even if a secret
        lingers on the config.
        The secret stays wrapped, so whatever holds the pair states nothing an error reporter records.

        Returns:
            The credential for a confidential client, or ``None`` for a public client.
        """
        # NOTE: This compares the value rather than reading the member's facts, because a config built
        # without validation holds whatever was passed, which may be a plain string.
        if self.token_endpoint_auth_method == TokenEndpointAuthMethod.NONE:
            return None
        if self.client_secret is None:
            return None
        return BasicAuthCredential(self.client_id, self.client_secret)

    def validate_issuer(self, received_iss: str | None) -> None:
        """Validate an authorization-response ``iss`` (RFC 9207) against :attr:`issuer`.

        Guards against an authorization-server mix-up: a code minted by one
        authorization server must not be redeemed at another. Validation applies
        only when :attr:`issuer` is set; without a known issuer there is nothing
        to compare against and this is a no-op. A present ``iss`` must match the
        expected issuer exactly; an absent one is rejected only when
        :attr:`require_iss` is set, so a stripped parameter cannot bypass the
        check against a server known to send it.

        Args:
            received_iss: The ``iss`` parameter from the authorization response,
                or ``None`` when the response carried none.

        Raises:
            IssuerValidationError: If ``received_iss`` is present and does not
                match :attr:`issuer`, or is absent while :attr:`require_iss` is
                set.
        """
        if self.issuer is None:
            return
        if received_iss is None:
            if self.require_iss:
                msg = "authorization response is missing the required iss parameter"
                raise IssuerValidationError(msg)
            return
        if received_iss != self.issuer:
            msg = "authorization response iss does not match the expected issuer"
            raise IssuerValidationError(msg)

    def resolve_implicit_scopes(self, granted: set[str]) -> set[str]:
        """Return ``granted`` expanded with every scope it transitively implies.

        Implications come from this provider's :attr:`implicit_scopes`, so a
        token holding a high-level scope also holds the finer-grained scopes
        nested under it. The input set is not mutated.

        Args:
            granted: The scopes a token was granted.

        Returns:
            A new set: ``granted`` plus every scope it transitively implies.
        """
        return _resolve_implicit_scopes(granted, self.implicit_scopes)

    def with_changes(self, **updates: Any) -> Self:
        """Return a copy stating ``updates``, refusing a change to the provider label.

        The label decides which rules a config is held to and which hosts a token may be sent to, so
        stating another one states a different configuration rather than a changed one. A preset
        builds a config labeled with its own provider, and a config naming none is built by hand.

        Args:
            **updates: The field values the copy states instead of this config's own.

        Returns:
            The validated copy.

        Raises:
            ConfigurationError: If an update names ``provider``, or the copy is refused for any
                reason a change to another model is.
        """
        if "provider" in updates:
            msg = "provider is stated by the preset that builds a config, not changed"
            raise ConfigurationError(msg)
        return super().with_changes(**updates)

    _urls_carry_no_fragment = _URLS_CARRY_NO_FRAGMENT
    _urls_carry_no_userinfo = _URLS_CARRY_NO_USERINFO
    _waiver_comes_from_code = _WAIVER_COMES_FROM_CODE
    _urls_state_their_transport = _URLS_STATE_THEIR_TRANSPORT
    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class ServerMetadata(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """OAuth metadata discovered for an authorization server.

    Construction and validation refuse a field this model does not define, so a renamed or mistyped
    one cannot be dropped silently and leave an issuer check weaker than the document stated.

    Mirrors the RFC 8414 authorization-server metadata fields relevant to an
    authorization-code flow, plus the registration endpoint from RFC 7591 and
    the RFC 9728 protected-resource identifier. Holds no client identity — only
    the server-advertised facts.

    A field with no value in force is left at its default.

    Attributes:
        authorize_url: The authorization endpoint URL.
        token_url: The token endpoint URL.
        registration_url: The dynamic client registration endpoint to use,
            or ``None`` where there is none to use.
        revocation_url: The token revocation endpoint to use, or ``None``
            where there is none to use. A token this metadata's issuer granted
            cannot be revoked through it then.
        scopes_supported: The scopes the server advertises support for;
            empty when it advertises none.
        code_challenge_methods: The PKCE code-challenge methods the server
            advertises; empty when it advertises none.
        token_endpoint_auth_methods: The token-endpoint authentication
            methods the server advertises; empty when it advertises none.
        issuer: The authorization server's issuer identifier, or ``None``
            when the metadata was built by hand rather than discovered. Used to validate the
            authorization-response ``iss`` parameter (RFC 9207).
        iss_parameter_supported: Whether the server advertises support for
            returning the ``iss`` parameter on the authorization response;
            ``False`` when the metadata omits the flag.
        supports_cimd: Whether the authorization server advertises support
            for Client ID Metadata Documents (CIMD) via
            ``client_id_metadata_document_supported``; ``False`` when the
            metadata omits the flag.
        resource: The protected resource's RFC 8707 resource identifier, taken
            from the RFC 9728 protected-resource metadata ``resource`` field;
            ``None`` when this metadata was built by hand, or discovered from a
            server that publishes no protected-resource document.
            This is the canonical URI to which a token's audience is bound.
        userinfo_url: The OpenID Connect userinfo endpoint, or ``None`` when the metadata omits it.
            An OpenID provider need not advertise one.
        jwks_url: The issuer's JSON Web Key Set (JWKS) URL, or ``None`` when the metadata omits it.
        allow_insecure_http_for: The URL fields this metadata accepts plain HTTP for. Empty by
            default, and stated only through :meth:`unsafe.allow_plain_http`, so a waiver read back
            out of storage is refused. A loopback host needs no waiver, because a request to one
            reaches no network.
            NOTE: A metadata recording a waiver cannot be validated as a field of another model,
            because that validation cannot tell a waiver stated in code from one read out of data.
    """

    authorize_url: str
    token_url: str
    registration_url: str | None = None
    revocation_url: str | None = None
    scopes_supported: list[str] = []
    code_challenge_methods: list[str] = []
    token_endpoint_auth_methods: list[str] = []
    issuer: str | None = None
    iss_parameter_supported: bool = False
    supports_cimd: bool = False
    resource: str | None = None
    userinfo_url: str | None = None
    jwks_url: str | None = None
    allow_insecure_http_for: frozenset[UrlField] = Field(default=frozenset(), json_schema_extra={"readOnly": True})

    # The name is lowercase because it reads as a namespace at the call site, not as a type.
    class unsafe:  # noqa: N801
        """Builders that give up a protection this metadata otherwise requires."""

        @staticmethod
        def allow_plain_http(*fields: UrlField | str, **values: Any) -> ServerMetadata:
            """Build a metadata that accepts plain HTTP for the named URL fields.

            Every other URL field still has to state TLS, so a waiver reaches no field it does not name.
            A loopback host needs no waiver, because a request to it reaches no network.
            A waiver states what this metadata accepts, not what its values happen to be, so one naming
            a field that holds ``https`` is accepted and recorded.

            NOTE: This builds a :class:`ServerMetadata`, including when it is reached through a subclass.

            Args:
                *fields: The URL fields plain HTTP is accepted for.
                **values: The field values to build from.

            Returns:
                The built metadata, recording the fields it accepts plain HTTP for.

            Raises:
                ConfigurationError: If the values are refused, or a name is no URL field.
            """
            return _build_allowing_plain_http(ServerMetadata, fields, values)

    _urls_carry_no_fragment = _URLS_CARRY_NO_FRAGMENT
    _urls_carry_no_userinfo = _URLS_CARRY_NO_USERINFO
    _waiver_comes_from_code = _WAIVER_COMES_FROM_CODE
    _urls_state_their_transport = _URLS_STATE_THEIR_TRANSPORT
    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class ClientRegistration(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """A client's credentials at one authorization server.

    RFC 7591 dynamic client registration issues them, and a caller that registered out of band or hosts a
    Client ID Metadata Document (CIMD) states its own.

    Construction and validation refuse a field this model does not define, so a renamed or mistyped
    one cannot be dropped silently and load a confidential client as a public one.

    NOTE: Credentials an authorization server issued are not valid at any other authorization server.
    A caller that persists them must store them keyed by the minting issuer (the ``issuer`` of the
    ``ServerMetadata`` whose ``registration_url`` produced them) and must not present them to a different
    authorization server. This library is stateless and holds no credentials, so it cannot enforce the
    binding on the caller's behalf.

    Attributes:
        client_id: The client identifier, issued by a registration endpoint, registered out of band, or a
            CIMD client identifier URL.
        client_secret: The client secret for a confidential client, and ``None`` for a public one.
            A secret is the string it holds, so a wrapper holding nothing and a string with no
            non-blank character both state no secret and read as ``None``.
        token_endpoint_auth_method: The token-endpoint authentication method the server registered for this
            client. It is authoritative for this client and may differ from the server's advertised set,
            and is ``None`` when no method was registered.
    """

    client_id: str
    client_secret: ClientSecret = None
    token_endpoint_auth_method: TokenEndpointAuthMethod | None = None

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class UserToken(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """The token a provider issues for the person who authorized an application, beside the application's own.

    A provider that grants an application its own token and the authorizing person a second one
    returns the person's token in a member of its own, as Slack does in ``authed_user``.
    This model is that token, so a caller can read, refresh and revoke it by name.

    Construction and validation refuse a field this model does not define, so a renamed or mistyped
    one cannot be dropped silently and lose what the provider sent.

    NOTE: A nested member stating no access token carries no user token, so the token set states
    none and keeps the member in its extras.

    Attributes:
        access_token: The access token issued for the person, wrapped so no frame local states it.
        token_type: Token type, as the provider states it.
        refresh_token: The refresh token for this token, where the provider rotates it.
            It is wrapped so no frame local states it.
        expires_in: Token lifetime in seconds as reported by the provider.
        expires_at: Absolute expiry time as a Unix timestamp.
        scope: Scopes granted for this token, delimited by the provider's scope separator.
        user_id: The provider's identifier for the person the token acts as.
        extras: Fields of the provider's nested member that the named attributes above do not
            capture, including one whose value is not of the type its own field states.
            Populated automatically.
            NOTE: An attribute above states what this library read, and takes precedence over a
            field of the same name here, which states only what the provider sent.
    """

    access_token: Credential
    token_type: str = "Bearer"
    refresh_token: OptionalCredential = None
    expires_in: int | None = None
    expires_at: float | None = None
    scope: str | None = None
    user_id: str | None = None
    extras: dict[str, Any] = {}

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class TokenSet(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """Token data returned from code exchange or refresh.

    Construction and validation refuse a field this model does not define, so a renamed or mistyped
    one cannot be dropped silently and lose what the provider or the caller attached.

    Attributes:
        access_token: The access token issued by the provider, wrapped so no frame local states it.
        token_type: Token type, typically ``"Bearer"``.
        refresh_token: Optional refresh token for obtaining new access tokens.
            It is wrapped so no frame local states it.
        expires_in: Token lifetime in seconds as reported by the provider.
        expires_at: Absolute expiry time as a Unix timestamp.
        scope: Scopes granted by the provider, delimited by the
            provider's scope separator.
        user_token: The token the provider issued for the authorizing person, where it issues one
            beside the application's own. Populated automatically.
        extras: Fields of the provider's token-endpoint response that the named attributes above do not
            capture, such as Slack's ``team_id``, including one whose value is not of the type its own
            field states. Populated automatically.
            NOTE: An attribute above states what this library read, and takes precedence over a
            field of the same name here, which states only what the provider sent.
            NOTE: A field carried here can hold credential material, such as a refresh token a
            provider sent as a list, so it is as sensitive as the named attributes above.
        context: Caller-supplied context carried opaquely from ``OAuthPendingState.context``.
            It is empty for a token set that does not come from a code exchange.
    """

    access_token: Credential
    token_type: str = "Bearer"
    refresh_token: OptionalCredential = None
    expires_in: int | None = None
    expires_at: float | None = None
    scope: str | None = None
    user_token: UserToken | None = None
    extras: dict[str, Any] = {}
    context: dict[str, Any] = {}

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class FreshTokenSet(TokenSet):
    """A token set that a code exchange or a refresh returned in this process.

    It is the only token set identity can be established from.
    An identity handler may accept the ID token in it without a signature check,
    which is safe only for a token the token endpoint returned over TLS.
    Deserializing one is refused, through this model's own entry points and as a field of another model,
    so a persisted token set reloads as a plain :class:`TokenSet`, and a refresh produces a fresh one again.
    Pickling one is refused, because freshness does not survive being stored.

    NOTE: Keyword construction is how this library issues one.
    A caller who builds, copies or validates one directly must establish that freshness itself.
    """

    def __reduce__(self) -> NoReturn:
        """Refuse to pickle a fresh token set.

        Raises:
            ConfigurationError: Always.
        """
        msg = "A fresh token set cannot be stored. Persist its fields, and refresh when identity is needed again."
        raise ConfigurationError(msg)

    @model_validator(mode="before")
    @classmethod
    def _refuse_reload_as_a_field(cls, data: Any, info: ValidationInfo) -> Any:
        # NOTE: Pydantic sets field_name only when another model validates this one as a field.
        # That is how a persisted model reloads it. Keyword construction has no field name.
        if info.field_name is not None:
            raise cls._stored_data_refusal()
        return data

    @classmethod
    def model_validate(cls, obj: Any, **kwargs: Any) -> NoReturn:
        """Refuse to build a fresh token set from stored data.

        Raises:
            ConfigurationError: Always.
        """
        raise cls._stored_data_refusal()

    @classmethod
    def model_validate_json(cls, json_data: Any, **kwargs: Any) -> NoReturn:
        """Refuse to build a fresh token set from stored JSON.

        Raises:
            ConfigurationError: Always.
        """
        raise cls._stored_data_refusal()

    @classmethod
    def model_validate_strings(cls, obj: Any, **kwargs: Any) -> NoReturn:
        """Refuse to build a fresh token set from stored strings.

        Raises:
            ConfigurationError: Always.
        """
        raise cls._stored_data_refusal()

    def model_copy(self, *, update: Mapping[str, Any] | None = None, deep: bool = False) -> Self:
        """Copy a fresh token set, refusing a copy that states other values.

        Freshness states the response these tokens came from. No rule anywhere else can establish
        it, so a copy stating other values would carry the statement without the response.

        Args:
            update: The values a copy would state instead of this model's own. A copy states none.
            deep: Whether to copy the values themselves rather than share them.

        Returns:
            The copy, stating this model's own values.

        Raises:
            ConfigurationError: If ``update`` states any value.
        """
        if update:
            raise self._changed_copy_refusal()
        return super().model_copy(deep=deep)

    def with_changes(self, **updates: Any) -> NoReturn:
        """Refuse to change a fresh token set.

        Freshness states the response these tokens came from, which a copy stating other values does
        not answer for.

        Raises:
            ConfigurationError: Always.
        """
        raise self._changed_copy_refusal()

    @staticmethod
    def _changed_copy_refusal() -> ConfigurationError:
        msg = "A fresh token set cannot state other values. Its freshness states the response it came from."
        return ConfigurationError(msg)

    @staticmethod
    def _stored_data_refusal() -> ConfigurationError:
        msg = "A fresh token set cannot be built from stored data. Only a code exchange or a refresh produces one."
        return ConfigurationError(msg)

    # NOTE: The name differs from the base's. Re-using that name keeps the base's place in the chain,
    # which is ahead of any after or wrap rule of this model's own, whose refusals would then escape.
    _repeats_no_value_last = _REPEATS_NO_VALUE


class IdentityMaterial(_RefusesWithoutRepeating, frozen=True):
    """The material an identity handler establishes a user's identity from.

    Constructed from a :class:`FreshTokenSet` immediately before dispatching
    to a provider's identity handler, this type is the single boundary
    that decides what token material crosses into handler code. It
    deliberately exposes only the fields identity resolution needs — the
    bearer access token, the granted scopes, and, for OpenID Connect
    (OIDC) providers, the ID token — and omits the refresh token and
    caller-supplied context carried on :class:`TokenSet`. Identity
    handlers can be consumer- or third-party-supplied, so withholding the
    refresh token and opaque caller context from them is defense in
    depth: the omitted fields are structurally absent, not merely blanked.

    Each token is wrapped, because an error reporter records the local variables of every frame a
    traceback holds and a handler's own frame is one of them.

    NOTE: A handler must unwrap a token only into the request it sends, and must bind the unwrapped
    value to no local of its own, because that local is what such a reporter records.

    NOTE: a provider-specific token-endpoint extra that a future handler
    needs (e.g. an instance URL) should be added here as a named field
    and populated in :meth:`from_token_set`, rather than widening the
    handler interface to the full :class:`TokenSet`.

    Attributes:
        access_token: The bearer access token used to call the
            provider's identity or directory APIs.
        id_token: The OIDC ID token from the token-endpoint response
            when present, else ``None``. Carries the issuer-asserted
            identity and tenancy claims a handler can validate as a
            trust boundary. ``None`` for non-OIDC providers or when the
            ``openid`` scope was not granted.
        scope: The granted scopes, delimited by the provider's scope
            separator. ``None`` when no scope information is available.
            A handler must treat ``None`` or a blank value as an unknown
            grant and must not infer one.
    """

    access_token: Credential
    id_token: OptionalCredential = None
    scope: str | None = None

    @model_validator(mode="after")
    def _each_token_states_a_value(self) -> IdentityMaterial:
        """Refuse material whose token states nothing, which no request could carry.

        A token stating nothing is absent rather than empty, so it is refused here and the
        difference never reaches a handler as a value it has to test.

        Raises:
            ValueError: If the access token states nothing, or an ID token is present and states
                nothing.
        """
        if not self.access_token.get_secret_value():
            msg = "access_token must state a value"
            raise ValueError(msg)
        if self.id_token is not None and not self.id_token.get_secret_value():
            msg = "id_token must state a value when it is present"
            raise ValueError(msg)
        return self

    @classmethod
    def from_token_set(cls, tokens: FreshTokenSet) -> IdentityMaterial:
        """Narrow a :class:`FreshTokenSet` to the material identity handlers may use.

        The refresh token and caller context are intentionally not carried over.

        Args:
            tokens: The fresh token set to narrow.

        Returns:
            The identity material: the access token, the granted scopes,
            and, when the response carried one, the OIDC ID token.
        """
        # A token set this library built carries the ID token wrapped. One a caller built by hand
        # carries whatever they put in the extras, which the reader below wraps as it arrives.
        id_token = _stated_extra_token(tokens.extras, ID_TOKEN_MEMBER)
        return cls(
            access_token=tokens.access_token,
            id_token=id_token if id_token is not None and id_token.get_secret_value() else None,
            scope=tokens.scope,
        )

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class TenancyContext(_RefusesWithoutRepeating, frozen=True):
    """Scoping container an OAuth access token operates within.

    The generic name covers SaaS vernacular variants — workspace,
    organization, team, instance, portal, site, tenant — without
    privileging one term. Three normalized fields cover the common
    cross-provider consumer needs (account binding, display, deep-
    linking); provider-specific extras fall through to :attr:`raw`.

    Each normalized field may independently be ``None`` when the
    provider's response does not expose that fact. Callers must not
    assume any of ``id`` / ``name`` / ``domain`` are populated.

    Attributes:
        id: Tenant identifier as exposed by the provider (e.g. Slack
            ``team_id``, Linear organization id, Atlassian ``cloudId``,
            HubSpot ``hub_id``). Cast to ``str`` where the provider
            returns a numeric identifier so the contract is stable. It
            is a provider-assigned identifier for binding and display —
            not itself an authorization grant. Consumers gating
            domain or tenant access must do so on
            :attr:`owns_email_domain` (via
            :meth:`IdentityProfile.owns_domain`), never on the mere
            presence of an ``id``.
        name: Human-readable display name for the tenant (e.g. Slack
            ``team_name``, Linear organization name).
        domain: Domain or canonical URL for the tenant (e.g. Slack
            ``team_domain``, HubSpot ``hub_domain``, Atlassian site URL,
            Salesforce MyDomain host).
        raw: Provider-specific payload for this tenant (Slack-namespaced
            claims, Notion ``workspace_id``, Atlassian ``avatarUrl`` /
            ``scopes``, etc.). Used as the escape hatch for fields not
            covered by the three normalized slots above.
        owns_email_domain: ``True`` only when the provider asserts that
            this tenancy controls the email domain of the authenticated
            user (e.g. Google with the ``hd`` claim present). Set per
            identity at ``fetch_identity`` time by the provider handler.
            It must be set only from a verified, non-mutable assertion
            (a domain-authority claim or an admin-verified directory
            lookup) — never from a self-assertable claim such as a raw
            email address or UPN. A provider may set it on several
            tenancies at once when it asserts several domains for one
            tenant, so callers gating domain-bound tenant grants should
            use :meth:`IdentityProfile.owns_domain` rather than
            inspecting this flag directly. Defaults to ``False``.
    """

    id: str | None = None
    name: str | None = None
    domain: str | None = None
    raw: dict[str, Any] = {}
    owns_email_domain: bool = False

    def _verified_domain(self) -> str | None:
        """Return the domain this tenancy owns, normalized for comparison.

        ``None`` if the tenancy asserts no ownership, and if it asserts
        ownership without naming a domain — neither leaves anything to
        compare against.

        Returns:
            The normalized (trimmed, lowercased) owned domain, or ``None``
            when the tenancy owns no domain to compare against.
        """
        if not self.owns_email_domain or self.domain is None:
            return None
        return self.domain.strip().lower() or None

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class IdentityProfile(_RefusesWithoutRepeating, frozen=True):
    """Normalized identity fields fetched from a provider.

    ``IdentityProfile`` answers "who authenticated?". The companion
    :attr:`tenancies` field answers "what scope of resources does this
    token operate within?" — the workspace, organization, tenant,
    instance, portal, or site the token is bound to. The two facts
    are kept distinct because most multi-tenant SaaS providers return
    both on the same userinfo response and conflating them forces
    handlers to make lossy "pick one" decisions for tokens that span
    multiple tenants (Atlassian's accessible-resources is the canonical
    example).

    Attributes:
        provider: The OAuth provider that issued this profile.
            A provider with a built-in preset is its :class:`Provider` member, and the member's value validates
            back into the member, so a profile rebuilt from a dump holds the member too.
            Any other provider is a string naming it, such as ``oidc:<issuer>``.
            Either form compares equal to its string value.
            Used by :meth:`identity_key` to produce a ``(provider, subject)``
            tuple suitable for keying a consumer's user table without
            cross-provider collision.
        subject: Provider user identifier when available.
        email: User email address when available.
        email_verified: Whether the provider reports the email as verified.
        name: Human-readable display name.
        username: Provider handle/login where available.
        avatar_url: Provider profile image URL when available.
        tenancies: Scoping containers the token operates within. Empty
            for providers with no tenancy concept (GitHub OAuth Apps,
            Typeform, personal Google). One entry for single-tenant
            providers. Multiple entries are possible for providers
            whose tokens span several tenants (Atlassian).
        raw: Full provider response payload(s) for advanced callers.
    """

    provider: Provider | str | None = Field(default=None, union_mode="left_to_right")
    subject: str | None = None
    email: str | None = None
    email_verified: bool | None = None
    name: str | None = None
    username: str | None = None
    avatar_url: str | None = None
    tenancies: tuple[TenancyContext, ...] = ()
    raw: dict[str, Any] = {}

    def verified_email(self) -> str | None:
        """Return ``email`` if the provider asserts it as verified, otherwise ``None``.

        NOTE: a verified email proves the user controlled the inbox at
        the time of verification. It does NOT prove ongoing control or
        current employment. Callers must not use this as proof of
        domain affiliation — see :meth:`owns_domain` for that question.

        Returns:
            The email when the provider reports it verified, else ``None``.
        """
        if self.email_verified and self.email:
            return self.email
        return None

    def identity_key(self) -> tuple[str, str] | None:
        """Return ``(provider, subject)``, the recommended primary key for users.

        Both parts are plain strings, whether :attr:`provider` holds a member or a string.
        Returns ``None`` if either field is missing or empty. Consumers
        should key their user/identity tables on this tuple rather than
        on ``email`` to avoid cross-provider account hijack via email
        collision.

        Returns:
            The ``(provider, subject)`` pair, or ``None`` when either
            field is missing or empty.
        """
        if self.provider and self.subject:
            return (str(self.provider), self.subject)
        return None

    def domain_owning_tenancies(self) -> tuple[TenancyContext, ...]:
        """Return every tenancy that verifiably owns the domain it names.

        A directory tenant asserting several admin-verified domains
        contributes one entry per domain, so this enumerates rather than
        reducing to a lossy "pick one". A tenancy flagged as domain-owning
        that names no domain offers nothing to gate on and does not
        qualify, so a truthiness check here agrees with
        :meth:`owns_domain`.

        Use :meth:`owns_domain` to gate on a specific domain; use this to
        enumerate or display the set. :attr:`tenancies` stays available
        for the unfiltered view.

        Returns:
            The qualifying tenancies, in provider order. That order is
            not generally guaranteed, so callers must not read
            significance into the first entry.
        """
        return tuple(tenancy for tenancy in self.tenancies if tenancy._verified_domain() is not None)

    def owns_domain(self, domain: str) -> bool:
        """Report whether any tenancy asserts the user belongs to ``domain``.

        This is the sanctioned gate for "does this identity verifiably
        belong to domain D?". Every tenancy is considered, so the answer
        holds for providers that assert several domains for one tenant.

        Matching is exact once surrounding whitespace is trimmed and case
        is folded. A parent domain does not confer ownership of its
        subdomains, nor a subdomain of its parent — each must be asserted
        in its own right.

        Args:
            domain: Domain to test ownership of. A blank value names no
                domain and so never matches, including against a tenancy
                whose own domain is blank.

        Returns:
            ``True`` when some tenancy asserts ownership of ``domain``.
        """
        target = domain.strip().lower()
        if not target:
            return False
        return any(tenancy._verified_domain() == target for tenancy in self.tenancies)

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class AuthorizationCallback(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """The authorization response a provider returned to the redirect URI.

    Construction and validation refuse a field this model does not define, and a refusal repeats no
    value it was given, because a response carries the authorization code.
    NOTE: That covers a refusal alone. Dumping this model states the code as a mask, so a caller
    recording one reads it with ``get_secret_value``.

    Every member is optional, because a response states a different subset depending on how it turned
    out. RFC 6749 section 4.1.2 states ``code`` where the request succeeded, section 4.1.2.1 states
    ``error`` instead, and either states ``state`` only where the request sent one. The exchange decides
    what a given subset means.

    Attributes:
        code: The authorization code to redeem, wrapped so no frame local states it.
        state: The ``state`` the authorization request sent, returned unchanged.
        iss: The issuer that answered (RFC 9207).
        error: The error code a refused request is answered with (RFC 6749 section 4.1.2.1).
        error_description: The text the server sent beside ``error``.
            NOTE: This library never reads this value and never puts it in a message, because the
            server chose its text. It is here for a caller to show or record.
    """

    code: OptionalCredential = None
    state: str | None = None
    iss: str | None = None
    error: str | None = None
    error_description: str | None = None

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE

    @classmethod
    def from_query(cls, query: Mapping[str, Any]) -> AuthorizationCallback:
        """Read an authorization response out of the query a callback arrived with.

        A parameter this model does not name is ignored, because an authorization server may return
        parameters of its own.
        A parameter stated more than once is refused, because its values disagree about one response
        and nothing here may choose between them. Every value a parameter states is read, through the
        mapping's own reader for repeated values where it offers one, as a web framework's query
        mapping does through ``getlist`` or ``getall``, and out of a sequence otherwise.

        NOTE: A mapping that offers no such reader and has already kept one value per name cannot
        report a repeat, and this reads the one value it kept.

        Args:
            query: The callback's query parameters. A value is the parameter's own value, or a sequence
                holding it, as a parser that preserves repeats returns.

        Returns:
            The response the query states.

        Raises:
            AuthorizationResponseError: If a parameter this model names is stated more than once. That
                can only come from the response, so it is a response this library refuses rather than
                an argument that cannot work.
            ConfigurationError: If ``query`` is no mapping, or a parameter states a value that is no
                string, or states none at all.
                A query states one string per name it holds, so such a value came from the caller
                rather than from the response.
                Neither refusal names the value, only the parameter.
        """
        if not isinstance(query, Mapping):
            msg = "the callback query must be a mapping of each parameter name to its value"
            raise ConfigurationError(msg)
        stated: dict[str, str | SecretStr] = {}
        for name in cls.model_fields:
            if name not in query:
                continue
            values = _stated_callback_values(query, name)
            if not values:
                msg = f"the callback query states {name} with no value at all"
                raise ConfigurationError(msg)
            if len(values) > 1:
                msg = f"the callback query must state {name} exactly once"
                raise AuthorizationResponseError(msg, kind=FailureKind.REFUSED)
            value = values[0]
            if not isinstance(value, str | SecretStr):
                msg = f"the callback query must state {name} as a string"
                raise ConfigurationError(msg)
            stated[name] = value
        # Validated as a mapping, because the values it holds are of more than one type.
        return cls.model_validate(stated)


class OAuthPendingState(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """State stored during the OAuth authorization flow.

    Construction and validation refuse a field this model does not define, so a renamed or mistyped
    one cannot be dropped silently and lose the context a caller attached.

    Attributes:
        state: Unique token identifying this authorization request.
        redirect_uri: Redirect URI for this flow.
        code_verifier: PKCE code verifier, if PKCE is enabled, wrapped so no frame local states it.
        nonce: OpenID Connect nonce sent with the request, if the request asks for the ``openid`` scope.
        openid_requested: Whether the request asked for the ``openid`` scope, which decides whether the
            exchange holds the response to the nonce rule. It is stated beside the nonce rather than read
            off it, because a nonce this state reached the exchange without states a request that asked
            for none, and the two are then indistinguishable.
        created_at: Unix timestamp when this state was created.
        context: Opaque caller-supplied context that apron-auth carries but never interprets.
            Attach application-specific data such as ``user_id`` or ``tenant_id`` here.
    """

    state: str
    redirect_uri: str
    code_verifier: OptionalCredential = None
    nonce: str | None = None
    openid_requested: bool
    created_at: float
    context: dict[str, Any] = {}

    @model_validator(mode="after")
    def _nonce_presence_matches_the_openid_request(self) -> OAuthPendingState:
        """Reject a pending state whose nonce presence contradicts the scope its request asked for.

        An authorization request that asks for the ``openid`` scope sends a nonce, and no other request
        sends one, so the two always agree when this state is the one the request recorded. A state that
        disagrees lost a field on its way to storage and back, and the exchange it is given to would hold
        the response to the wrong rule.

        Returns:
            The validated state, unchanged.

        A nonce that states nothing checks nothing, so an empty one is no nonce either way.

        Raises:
            ValueError: If an OpenID request states no nonce, or a request that asked for no OpenID
                scope states one.
        """
        if self.openid_requested and not self.nonce:
            msg = "nonce must state a value when openid_requested is true"
            raise ValueError(msg)
        if not self.openid_requested and self.nonce:
            msg = "nonce must state nothing when openid_requested is false"
            raise ValueError(msg)
        return self

    # No transport rule: the redirect URI is the one a config already stated, and a config that
    # accepts plain HTTP for it records no waiver here to read.
    _urls_carry_no_fragment = _URLS_CARRY_NO_FRAGMENT
    _urls_carry_no_userinfo = _URLS_CARRY_NO_USERINFO
    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class BrowserBoundAuthorization(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """An authorization request built for one browser, with the token that binds its callback to it.

    Construction and validation refuse a field this model does not define, and a refusal repeats no
    value it was given, because this model holds a secret.
    NOTE: That covers a refusal alone. Dumping this model states the browser token as a mask, so a
    caller recording it reads it with ``get_secret_value`` and keeps it out of anything the browser
    can read.

    Attributes:
        url: The authorization URL to send the browser to.
        state: The ``state`` the request sends, which the callback returns unchanged. It is derived from
            the browser token and reveals nothing the token can be recovered from, so it names this flow
            wherever the application records or looks one up.
        browser_token: The secret that binds the request to the browser it was built for, which the code
            exchange needs back. It is wrapped so no frame local states it.
            NOTE: Callers must keep this where only that browser can present it, such as a ``Secure``,
            ``HttpOnly`` cookie, and must keep it out of the authorization URL and out of any page the
            browser renders. A token another browser can read binds the request to nothing.
            NOTE: One record shared by every flow serves one flow at a time, because a later authorization
            overwrites it and the earlier callback is then refused.
            A caller that needs two flows at once must record each token under its own ``state``.
    """

    url: str
    state: str
    browser_token: Credential

    # No URL rule: UrlField names no field of this model, and the config the authorization URL is built
    # from states its transport under rules of its own.

    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE


class WorkloadIssuer(_RefusesWithoutRepeating, frozen=True, extra="forbid"):
    """One issuer whose signed tokens are accepted, and where its signing keys are published.

    Attributes:
        issuer: The issuer identifier, exactly as its tokens carry it in ``iss``.
        jwks_url: The issuer's signing key set, or ``None`` for one to be discovered from the issuer.
        allow_insecure_http_for: The URL fields this issuer accepts plain HTTP for. Empty by default,
            and stated only through :meth:`unsafe.allow_plain_http`, so a waiver read back out of
            storage is refused. A loopback host needs no waiver, because a request to one reaches no
            network. The waiver for ``jwks_url`` covers a key set URL discovered from this issuer as
            well, because a discovered URL has no field of its own to be waived for.
    """

    issuer: str
    jwks_url: str | None = None
    allow_insecure_http_for: frozenset[UrlField] = Field(default=frozenset(), json_schema_extra={"readOnly": True})

    # The name is lowercase because it reads as a namespace at the call site, not as a type.
    class unsafe:  # noqa: N801
        """Builders that give up a protection this issuer otherwise requires."""

        @staticmethod
        def allow_plain_http(*fields: UrlField | str, **values: Any) -> WorkloadIssuer:
            """Build an issuer that accepts plain HTTP for the named URL fields.

            Every other URL field still has to state TLS, so a waiver reaches no field it does not name.
            A loopback host needs no waiver, because a request to it reaches no network.

            Args:
                *fields: The URL fields plain HTTP is accepted for.
                **values: The field values to build from.

            Returns:
                The built issuer, recording the fields it accepts plain HTTP for.

            Raises:
                ConfigurationError: If the values are refused, or a name is no URL field.
            """
            return _build_allowing_plain_http(WorkloadIssuer, fields, values)

    _urls_carry_no_fragment = _URLS_CARRY_NO_FRAGMENT
    _urls_carry_no_userinfo = _URLS_CARRY_NO_USERINFO
    _waiver_comes_from_code = _WAIVER_COMES_FROM_CODE
    _urls_state_their_transport = _URLS_STATE_THEIR_TRANSPORT
    # Attached last, so it wraps every validator above it.
    _repeats_no_value = _REPEATS_NO_VALUE
