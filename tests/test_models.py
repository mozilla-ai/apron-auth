from __future__ import annotations

import copy
import json
import logging
import math
import pickle
import time
import traceback
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import BaseModel, SecretStr

from apron_auth import models, providers
from apron_auth.errors import AuthorizationResponseError, ConfigurationError, FailureKind, IssuerValidationError
from apron_auth.models import (
    RESERVED_AUTHORIZATION_PARAMS,
    ApplicationType,
    AuthorizationCallback,
    BrowserBoundAuthorization,
    ClientRegistration,
    FreshTokenSet,
    IdentityMaterial,
    IdentityProfile,
    OAuthPendingState,
    Provider,
    ProviderConfig,
    RequestLimits,
    ScopeMetadata,
    SecretToken,
    ServerMetadata,
    TenancyContext,
    TokenEndpointAuthMethod,
    TokenSet,
    UrlField,
    UrlTransport,
    WorkloadIssuer,
)

# Every model the library offers, so a new one cannot be added without the refusal rules below.
MODELS = sorted(
    (
        value
        for value in vars(models).values()
        if isinstance(value, type)
        and issubclass(value, BaseModel)
        and value.__module__ == models.__name__
        and not value.__name__.startswith("_")
    ),
    key=lambda model: model.__name__,
)


class TestApplicationType:
    def test_members_are_in_alphabetical_order(self) -> None:
        names = [member.name for member in ApplicationType]
        assert names == sorted(names)

    def test_values_are_the_registered_names(self) -> None:
        assert {member.value for member in ApplicationType} == {"native", "web"}


class TestTokenEndpointAuthMethod:
    def test_members_are_in_alphabetical_order(self) -> None:
        names = [member.name for member in TokenEndpointAuthMethod]
        assert names == sorted(names)

    def test_values_are_the_registered_names(self) -> None:
        assert {member.value for member in TokenEndpointAuthMethod} == {
            "client_secret_basic",
            "client_secret_post",
            "none",
        }

    def test_a_method_this_library_cannot_perform_is_not_a_member(self) -> None:
        with pytest.raises(ValueError, match="private_key_jwt"):
            TokenEndpointAuthMethod("private_key_jwt")

    @pytest.mark.parametrize(
        ("method", "requires_secret"),
        [
            (TokenEndpointAuthMethod.CLIENT_SECRET_BASIC, True),
            (TokenEndpointAuthMethod.CLIENT_SECRET_POST, True),
            (TokenEndpointAuthMethod.NONE, False),
        ],
    )
    def test_each_member_says_whether_its_client_sends_a_secret(
        self, method: TokenEndpointAuthMethod, requires_secret: bool
    ) -> None:
        assert method.requires_secret is requires_secret


class _MultiValueQuery(Mapping[str, str]):
    """A query mapping shaped like a web framework's: one value per name, every value through a reader."""

    def __init__(self, pairs: list[tuple[str, str]], reader: str = "getlist") -> None:
        self._pairs = pairs
        setattr(self, reader, self._every)

    def __getitem__(self, name: str) -> str:
        for stated, value in self._pairs:
            if stated == name:
                return value
        raise KeyError(name)

    def __iter__(self) -> Iterator[str]:
        seen: list[str] = []
        for name, _ in self._pairs:
            if name not in seen:
                seen.append(name)
                yield name

    def __len__(self) -> int:
        return len(list(iter(self)))

    def _every(self, name: str) -> list[str]:
        return [value for stated, value in self._pairs if stated == name]


def _frame_locals_stating(exc: BaseException, value: str) -> list[str]:
    """Return one name per frame local on the traceback, outside this module, whose repr states ``value``.

    Args:
        exc: The error whose traceback to walk.
        value: The credential that must appear in no local.

    Returns:
        A description of each local that states it, empty when none does.
    """
    stated: list[str] = []
    frames = exc.__traceback__
    while frames is not None:
        frame = frames.tb_frame
        if frame.f_code.co_filename != __file__:
            stated.extend(
                f"{frame.f_code.co_name}.{name}" for name, held in frame.f_locals.items() if value in repr(held)
            )
        frames = frames.tb_next
    return stated


class TestAuthorizationCallback:
    def test_an_authorization_code_supplied_as_plain_text_is_refused(self) -> None:
        """The code is redeemable for tokens, so it is a credential under the rule."""
        with pytest.raises(ConfigurationError) as caught:
            AuthorizationCallback(code="plain-text-code", state="st")  # ty: ignore[invalid-argument-type]

        assert "plain-text-code" not in str(caught.value)
        assert "wrapped" in str(caught.value)

    def test_a_query_states_its_code_as_plain_text_and_is_read_wrapped(self) -> None:
        """A web framework hands over a plain mapping, so the reader wraps the code rather than refusing it."""
        callback = AuthorizationCallback.from_query({"code": "code-from-the-query", "state": "st"})

        assert callback.code is not None
        assert callback.code.get_secret_value() == "code-from-the-query"
        assert "code-from-the-query" not in repr(callback)
        assert callback.state == "st"

    def test_a_query_that_refuses_binds_its_code_to_no_local_of_its_own(self) -> None:
        """The reader refuses from its own frames, so it wraps the code before any of them can raise.

        The query mapping the caller passed is the caller's own object, and a parameter holding it is
        what any function taking an argument holds. The rule here is that the reader binds nothing out
        of it as a plain string.
        """
        code = "s3cr3t-authorization-code"  # pragma: allowlist secret

        with pytest.raises(AuthorizationResponseError) as caught:
            AuthorizationCallback.from_query({"code": [code, code], "state": "st"})

        rendered = "".join(traceback.format_exception(caught.value))
        assert code not in rendered
        assert _frame_locals_stating(caught.value, code) == ["from_query.query"]

    """The authorization response, read once by this library instead of in pieces by the caller."""

    def test_reads_the_parameters_a_response_states(self) -> None:
        callback = AuthorizationCallback.from_query(parse_qs("code=abc&state=xyz&iss=https%3A%2F%2Fissuer.example.com"))

        assert callback.code.get_secret_value() == "abc"
        assert callback.state == "xyz"
        assert callback.iss == "https://issuer.example.com"
        assert callback.error is None
        assert callback.error_description is None

    def test_reads_an_error_response(self) -> None:
        """A refused request states no code, so the exchange has to tell the two apart."""
        callback = AuthorizationCallback.from_query(
            parse_qs("error=access_denied&error_description=The+user+said+no&state=xyz")
        )

        assert callback.code is None
        assert callback.error == "access_denied"
        assert callback.error_description == "The user said no"

    def test_a_parameter_it_does_not_name_is_ignored(self) -> None:
        """An authorization server may return parameters of its own, which are no business of this model."""
        callback = AuthorizationCallback.from_query(parse_qs("code=abc&state=xyz&session_state=s&scope=openid"))

        assert callback.code.get_secret_value() == "abc"
        assert callback.state == "xyz"

    @pytest.mark.parametrize("name", ["code", "state", "iss", "error", "error_description"])
    def test_a_parameter_stated_more_than_once_is_refused(self, name: str) -> None:
        """Two values disagree about one response, and nothing here may choose between them."""
        with pytest.raises(AuthorizationResponseError, match=f"must state {name} exactly once") as refusal:
            AuthorizationCallback.from_query({name: ["first", "second"]})

        assert refusal.value.kind is FailureKind.REFUSED

    def test_a_repeat_is_read_through_the_mapping_s_own_reader(self) -> None:
        """A web framework's query mapping keeps one value per name, and states the rest only through its reader."""
        polluted = _MultiValueQuery([("code", "attacker-code"), ("code", "victim-code"), ("state", "s")])

        assert polluted["code"] == "attacker-code", "the mapping alone shows one value, which is the trap"
        with pytest.raises(AuthorizationResponseError, match="must state code exactly once"):
            AuthorizationCallback.from_query(polluted)

    @pytest.mark.parametrize("reader", ["get_list", "getall", "getlist"], ids=["get_list", "getall", "getlist"])
    def test_every_spelling_of_the_reader_is_read(self, reader: str) -> None:
        """The reader is named by convention, so a mapping is only safe if each spelling in use is known."""
        polluted = _MultiValueQuery([("code", "attacker-code"), ("code", "victim-code")], reader=reader)

        with pytest.raises(AuthorizationResponseError, match="must state code exactly once"):
            AuthorizationCallback.from_query(polluted)

    def test_a_repeat_in_this_library_s_own_query_type_is_read(self) -> None:
        """The likeliest caller holds the client's own parsed query, which spells the reader its own way."""
        polluted = httpx.QueryParams("code=attacker-code&code=victim-code&state=s")

        assert polluted["code"] == "attacker-code", "the mapping alone shows one value, which is the trap"
        with pytest.raises(AuthorizationResponseError, match="must state code exactly once"):
            AuthorizationCallback.from_query(polluted)

    def test_a_parameter_stated_with_no_value_at_all_is_the_caller_s(self) -> None:
        """A query states one string per name it holds, so an empty sequence came from the caller's mapping."""
        with pytest.raises(ConfigurationError, match="states code with no value at all"):
            AuthorizationCallback.from_query({"code": []})

    def test_a_mapping_with_a_reader_and_no_repeat_is_read(self) -> None:
        callback = AuthorizationCallback.from_query(_MultiValueQuery([("code", "abc"), ("state", "s")]))

        assert callback.code.get_secret_value() == "abc"
        assert callback.state == "s"

    def test_a_refusal_does_not_repeat_the_code_it_was_given(self) -> None:
        """The query carries the authorization code, so a caller recording a refusal must not record it."""
        with pytest.raises(AuthorizationResponseError) as refusal:
            AuthorizationCallback.from_query({"code": ["live-code-one", "live-code-two"]})

        assert "live-code-one" not in str(refusal.value)
        assert "live-code-two" not in str(refusal.value)

    def test_a_sequence_holding_one_value_states_that_value(self) -> None:
        """A parser that preserves repeats returns every value in a sequence, including a single one."""
        assert AuthorizationCallback.from_query({"code": ["abc"]}).code.get_secret_value() == "abc"

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(7, id="a number"),
            pytest.param({"code": "abc"}, id="a mapping"),
            pytest.param(b"abc", id="bytes"),
            pytest.param(bytearray(b"abc"), id="a bytearray"),
            pytest.param(memoryview(b"abc"), id="a memoryview"),
        ],
    )
    def test_a_value_that_is_no_string_is_refused(self, value: object) -> None:
        with pytest.raises(ConfigurationError, match="must state code as a string"):
            AuthorizationCallback.from_query({"code": value})

    @pytest.mark.parametrize(
        "query",
        [pytest.param("?code=xyz&state=s", id="a raw query string"), pytest.param(["code", "xyz"], id="a sequence")],
    )
    def test_a_query_that_is_no_mapping_is_refused_in_domain_terms(self, query: object) -> None:
        """A raw string answers a containment check, so without this the caller gets the standard library's error."""
        with pytest.raises(ConfigurationError, match="must be a mapping"):
            AuthorizationCallback.from_query(query)  # ty: ignore[invalid-argument-type]

    def test_an_absent_parameter_reads_as_none(self) -> None:
        assert AuthorizationCallback.from_query({}) == AuthorizationCallback()

    def test_it_is_frozen(self) -> None:
        callback = AuthorizationCallback(code=SecretToken("abc"), state="xyz")

        with pytest.raises(ConfigurationError):
            callback.code = "other"  # ty: ignore[invalid-assignment]


class TestClientRegistration:
    def test_a_method_this_library_cannot_perform_is_refused(self) -> None:
        """The registration's method is read off a server document, so it is validated into the type."""
        with pytest.raises(ConfigurationError):
            ClientRegistration(client_id="c", token_endpoint_auth_method="private_key_jwt")

    def test_a_registered_method_is_the_enum_member(self) -> None:
        registration = ClientRegistration(client_id="c", token_endpoint_auth_method="none")
        assert registration.token_endpoint_auth_method is TokenEndpointAuthMethod.NONE

    def test_an_unknown_field_is_refused(self) -> None:
        """A caller persists a registration, and a misspelled secret would load it as a public client."""
        stored = {"client_id": "c", "clientSecret": "s", "token_endpoint_auth_method": "client_secret_post"}
        with pytest.raises(ConfigurationError, match="clientSecret"):
            ClientRegistration.model_validate(stored)

    def test_a_refused_unknown_field_does_not_repeat_its_value(self) -> None:
        stored = {"client_id": "c", "clientSecret": "shared-secret"}
        with pytest.raises(ConfigurationError) as refusal:
            ClientRegistration.model_validate(stored)

        assert "shared-secret" not in str(refusal.value)


class TestProviderConfig:
    def test_minimal_config(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.client_id == "test-client"
        assert config.client_secret.get_secret_value() == "test-secret"
        assert config.scopes == []
        assert config.scope_separator == " "
        assert config.use_pkce is True
        assert config.token_endpoint_auth_method == "client_secret_post"
        assert config.extra_params == {}
        assert config.revocation_url is None
        assert config.redirect_uri is None
        assert config.resource is None

    def test_max_pending_age_defaults_to_ten_minutes(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.max_pending_age_seconds == 600

    @pytest.mark.parametrize(
        "max_age", [0, -1, math.inf, math.nan], ids=["zero", "negative", "infinite", "not-a-number"]
    )
    def test_max_pending_age_rejects_a_value_that_is_not_positive_and_finite(self, max_age: float) -> None:
        with pytest.raises(ConfigurationError, match="max_pending_age_seconds must be a positive finite number"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                max_pending_age_seconds=max_age,
            )

    @pytest.mark.parametrize(
        "resource",
        ["https://mcp.example.com/", "urn:example:resource"],
    )
    def test_resource_accepts_absolute_uri(self, resource: str) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            resource=resource,
        )
        assert config.resource == resource

    @pytest.mark.parametrize(
        "bad_resource",
        [
            "",
            "mcp.example.com/mcp",
            "/relative/path",
            "https://mcp.example.com/#section",
            "https://mcp.example.com/#",
        ],
    )
    def test_resource_rejects_non_absolute_or_fragmented_uri(self, bad_resource: str) -> None:
        with pytest.raises(ConfigurationError):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                resource=bad_resource,
            )

    @pytest.mark.parametrize("field", [f.value for f in UrlField if f.value in ProviderConfig.model_fields])
    @pytest.mark.parametrize(
        "suffix",
        [
            pytest.param("#section", id="a-named-fragment"),
            pytest.param("#", id="an-empty-fragment"),
        ],
    )
    def test_rejects_a_fragment_in_any_url_it_holds(self, field: str, suffix: str) -> None:
        """Each of these is sent to the provider or handed to a browser, and no specification allows one."""
        urls = {
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
        }
        urls[field] = f"https://provider.example.com/{field}{suffix}"

        with pytest.raises(ConfigurationError, match=f"{field} must not contain a fragment"):
            ProviderConfig(client_id="test-client", client_secret=SecretStr("test-secret"), **urls)

    @pytest.mark.parametrize(
        "redirect_uri",
        [
            pytest.param("https://app.example.com/cb#section", id="a-named-fragment"),
            pytest.param("https://app.example.com/cb#", id="an-empty-fragment"),
            pytest.param("http://127.0.0.1:8080/cb#section", id="on-a-loopback-host"),
        ],
    )
    def test_redirect_uri_rejects_a_fragment(self, redirect_uri: str) -> None:
        """This value is sent to the authorization server, which RFC 6749 section 3.1.2 forbids a fragment on."""
        with pytest.raises(ConfigurationError, match="redirect_uri must not contain a fragment"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                redirect_uri=redirect_uri,
            )

    def test_a_client_secret_supplied_as_plain_text_is_refused(self) -> None:
        """A plain string is a frame local for the whole call, so it is refused rather than wrapped."""
        with pytest.raises(ConfigurationError) as caught:
            ProviderConfig(
                client_id="test-client",
                client_secret="plain-text-secret",  # ty: ignore[invalid-argument-type]
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
            )

        assert "plain-text-secret" not in str(caught.value)
        assert "wrapped" in str(caught.value)

    def test_a_client_secret_supplied_as_plain_text_is_refused_through_validation(self) -> None:
        with pytest.raises(ConfigurationError) as caught:
            ProviderConfig.model_validate(
                {
                    "client_id": "test-client",
                    "client_secret": "plain-text-secret",  # pragma: allowlist secret
                    "authorize_url": "https://provider.example.com/authorize",
                    "token_url": "https://provider.example.com/token",
                }
            )

        assert "plain-text-secret" not in str(caught.value)

    @pytest.mark.parametrize("stated", [b"bytes-secret", 7])
    def test_a_client_secret_that_is_no_wrapper_is_refused(self, stated: object) -> None:
        """The field reads bytes as text, so handing them on would wrap a credential rather than refuse it."""
        with pytest.raises(ConfigurationError, match="wrapped") as caught:
            ProviderConfig.model_validate(
                {
                    "client_id": "test-client",
                    "client_secret": stated,
                    "authorize_url": "https://provider.example.com/authorize",
                    "token_url": "https://provider.example.com/token",
                }
            )

        assert "bytes-secret" not in str(caught.value)

    def test_a_dumped_client_secret_cannot_be_reloaded(self) -> None:
        """A dump states a secret as a mask, so reloading one is refused rather than loading the mask.

        A configuration carrying the mask as its secret authenticates nothing and fails at the token
        endpoint, which is the failure a refusal here replaces.
        """
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("real-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )

        with pytest.raises(ConfigurationError, match="wrapped"):
            ProviderConfig.model_validate_json(config.model_dump_json())

    @pytest.mark.parametrize("stated", ["", "   "])
    def test_a_client_secret_stating_nothing_is_no_credential_to_refuse(self, stated: str) -> None:
        """A string holding no non-blank character states no secret, so it yields a public client."""
        config = ProviderConfig.model_validate(
            {
                "client_id": "public-client",
                "client_secret": stated,
                "authorize_url": "https://provider.example.com/authorize",
                "token_url": "https://provider.example.com/token",
                "token_endpoint_auth_method": "none",
            }
        )

        assert config.client_secret is None

    def test_public_client_omits_client_secret(self) -> None:
        config = ProviderConfig(
            client_id="public-client",
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            token_endpoint_auth_method="none",
        )
        assert config.client_secret is None

    def test_basic_auth_returns_credential_for_confidential_client(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        credential = config.basic_auth()

        assert credential is not None
        assert credential.client_id == "test-client"
        assert credential.client_secret.get_secret_value() == "test-secret"
        assert "test-secret" not in repr(credential)

    def test_basic_auth_returns_none_for_public_client(self) -> None:
        config = ProviderConfig(
            client_id="public-client",
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            token_endpoint_auth_method="none",
        )
        assert config.basic_auth() is None

    def test_basic_auth_keys_off_auth_method_not_secret_presence(self) -> None:
        """A public client presents no credential even with a lingering secret.

        The validator makes ``none`` + secret unconstructable, so
        ``model_construct`` bypasses it to prove the send-credentials decision
        follows the declared method, not the mere presence of a secret.
        """
        config = ProviderConfig.model_construct(
            client_id="public-client",
            client_secret=SecretStr("leaked-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            token_endpoint_auth_method="none",
        )
        assert config.basic_auth() is None

    @pytest.mark.parametrize(
        ("secret", "auth_method", "raises"),
        [
            (None, "none", False),
            (SecretStr("s"), "none", True),
            (None, "client_secret_post", True),
            (None, "client_secret_basic", True),
            (SecretStr("s"), "client_secret_post", False),
            (SecretStr("s"), "client_secret_basic", False),
        ],
    )
    def test_client_secret_presence_must_match_auth_method(
        self, secret: SecretStr | None, auth_method: str, raises: bool
    ) -> None:
        def build() -> ProviderConfig:
            return ProviderConfig(
                client_id="c",
                client_secret=secret,
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                token_endpoint_auth_method=auth_method,
            )

        if raises:
            with pytest.raises(ConfigurationError):
                build()
        else:
            build()

    def test_a_dump_carries_the_auth_method_as_the_member_and_as_its_name_in_json_mode(self) -> None:
        config = ProviderConfig(
            client_id="c",
            client_secret=SecretStr("s"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            token_endpoint_auth_method="client_secret_basic",
        )
        assert config.model_dump()["token_endpoint_auth_method"] is TokenEndpointAuthMethod.CLIENT_SECRET_BASIC
        assert config.model_dump(mode="json")["token_endpoint_auth_method"] == "client_secret_basic"

    def test_an_auth_method_this_library_cannot_perform_is_refused(self) -> None:
        """A method outside the closed set would be sent to the token endpoint and rejected there."""
        with pytest.raises(ConfigurationError):
            ProviderConfig(
                client_id="c",
                client_secret=SecretStr("s"),
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                token_endpoint_auth_method="private_key_jwt",
            )

    def test_full_config(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            revocation_url="https://provider.example.com/revoke",
            redirect_uri="https://app.example.com/callback",
            scopes=["read", "write"],
            scope_separator=",",
            use_pkce=False,
            token_endpoint_auth_method="client_secret_basic",
            extra_params={"access_type": "offline"},
        )
        assert config.scope_separator == ","
        assert config.use_pkce is False
        assert config.token_endpoint_auth_method == "client_secret_basic"
        assert config.extra_params == {"access_type": "offline"}

    @pytest.mark.parametrize("name", sorted(RESERVED_AUTHORIZATION_PARAMS))
    def test_extra_params_cannot_set_a_reserved_parameter(self, name: str) -> None:
        """A parameter that binds the request to the client, or replaces it, is refused when the config is built."""
        with pytest.raises(ConfigurationError, match=f"reserved authorization request parameters: {name}"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                extra_params={name: "value"},
            )

    def test_extra_params_error_names_every_refused_parameter(self) -> None:
        with pytest.raises(ConfigurationError, match="response_type, state"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                extra_params={"state": "fixed", "prompt": "consent", "response_type": "token"},
            )

    @pytest.mark.parametrize(
        "params",
        [{"scope": "openid email"}, {"access_type": "offline", "prompt": "consent"}],
        ids=["scope", "provider parameters"],
    )
    def test_extra_params_may_set_scope_and_provider_parameters(self, params: dict[str, str]) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            extra_params=params,
        )
        assert config.extra_params == params

    @pytest.mark.parametrize("name", sorted(RESERVED_AUTHORIZATION_PARAMS))
    def test_the_authorize_url_query_cannot_set_a_reserved_parameter(self, name: str) -> None:
        """The request drops such a parameter, so a config that sets one never sends what it states."""
        with pytest.raises(ConfigurationError, match=f"reserved authorization request parameters: {name}"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url=f"https://provider.example.com/authorize?{name}=value",
                token_url="https://provider.example.com/token",
            )

    @pytest.mark.parametrize("query", ["state=", "state"], ids=["an empty value", "no value at all"])
    def test_the_authorize_url_query_cannot_set_a_reserved_parameter_without_a_value(self, query: str) -> None:
        """A parameter stated with no value is still stated, and the request drops it just the same."""
        with pytest.raises(ConfigurationError, match="reserved authorization request parameters: state"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url=f"https://provider.example.com/authorize?{query}",
                token_url="https://provider.example.com/token",
            )

    def test_the_authorize_url_query_error_names_every_refused_parameter(self) -> None:
        with pytest.raises(ConfigurationError, match="response_type, state"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize?state=fixed&prompt=consent&response_type=token",
                token_url="https://provider.example.com/token",
            )

    def test_the_authorize_url_query_names_its_own_field_in_the_refusal(self) -> None:
        """Two sources set these parameters, so the message says which one was refused."""
        with pytest.raises(ConfigurationError, match="authorize_url"):
            ProviderConfig(
                client_id="test-client",
                client_secret=SecretStr("test-secret"),
                authorize_url="https://provider.example.com/authorize?state=fixed",
                token_url="https://provider.example.com/token",
            )

    @pytest.mark.parametrize(
        "query",
        ["scope=openid+email", "access_type=offline&prompt=consent", "ui_locales=en&ui_locales=fr"],
        ids=["scope", "provider parameters", "a repeated parameter"],
    )
    def test_the_authorize_url_query_may_set_scope_and_provider_parameters(self, query: str) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url=f"https://provider.example.com/authorize?{query}",
            token_url="https://provider.example.com/token",
        )
        assert config.authorize_url.endswith(query)

    def test_reserved_parameters_are_the_ones_that_bind_or_replace_the_request(self) -> None:
        """Removing a name from the reserved set must be a deliberate change, not a silent one."""
        assert {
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
        } == RESERVED_AUTHORIZATION_PARAMS

    def test_frozen(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        with pytest.raises(ConfigurationError):
            config.client_id = "other"

    def test_secret_not_leaked_in_repr(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert "test-secret" not in repr(config)
        assert "test-secret" not in str(config)

    def test_missing_required_fields(self) -> None:
        with pytest.raises(ConfigurationError):
            ProviderConfig(client_id="test")

    def test_scope_metadata_defaults_to_empty_list(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.scope_metadata == []

    def test_scope_metadata_round_trips(self) -> None:
        meta = ScopeMetadata(
            scope="openid",
            label="OpenID",
            description="Authenticate the user",
            access_type="read",
            required=True,
        )
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            scope_metadata=[meta],
        )
        assert config.scope_metadata == [meta]

    def test_required_scope_families_defaults_to_empty_list(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.required_scope_families == []

    def test_required_scope_families_round_trips(self) -> None:
        families = [["bot:read", "bot:write"], ["user:read"]]
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            required_scope_families=families,
        )
        assert config.required_scope_families == families

    def test_implicit_scopes_defaults_to_empty_dict(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.implicit_scopes == {}

    def test_resolve_implicit_scopes_expands_transitively(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            implicit_scopes={"a": frozenset({"b"}), "b": frozenset({"c"})},
        )
        assert config.resolve_implicit_scopes({"a"}) == {"a", "b", "c"}

    def test_resolve_implicit_scopes_without_map_returns_input(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.resolve_implicit_scopes({"x"}) == {"x"}

    def test_issuer_and_require_iss_default_to_absent(self) -> None:
        config = ProviderConfig(
            client_id="test-client",
            client_secret=SecretStr("test-secret"),
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.issuer is None
        assert config.require_iss is False


class TestProviderConfigUnknownFields:
    @pytest.mark.parametrize("field", ["allow_identity_inference", "redirect_url"])
    def test_rejects_a_field_it_does_not_define(self, field: str) -> None:
        """A field this model does not define is refused, so a renamed or mistyped one cannot be dropped."""
        with pytest.raises(ConfigurationError, match=field):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                **{field: False},
            )


class TestUnknownFieldRefusals:
    def test_the_models_a_caller_states_are_the_ones_that_refuse_an_unknown_field(self) -> None:
        """A model a caller writes or reloads refuses an unknown field, so a mistyped one cannot be dropped.

        So does one this library states from values of its own, which no response reaches.
        The rest are built from a provider's response by this library, and every field they drop
        fails closed, so a refusal there would reject data rather than protect anything.
        """
        refusing = {model.__name__ for model in MODELS if model.model_config.get("extra") == "forbid"}

        assert refusing == {
            "AuthorizationCallback",
            "BrowserBoundAuthorization",
            "ClientRegistration",
            "FreshTokenSet",
            "OAuthPendingState",
            "ProviderConfig",
            "ServerMetadata",
            "RequestLimits",
            "TokenSet",
            "UserToken",
            "WorkloadIssuer",
        }


class TestUrlFields:
    def test_members_are_in_alphabetical_order(self) -> None:
        names = [field.value for field in UrlField]
        assert names == sorted(names)

    @pytest.mark.parametrize(
        "model",
        [model for model in MODELS if {field.value for field in UrlField} & set(model.model_fields)],
        ids=lambda model: model.__name__,
    )
    def test_every_model_holding_a_named_field_refuses_a_credential_in_it(self, model: type[BaseModel]) -> None:
        """Naming a field here gives it no rule. The model holding it has to attach the rule as well."""
        attached = {holder.func for holder in model.__pydantic_decorators__.model_validators.values()}

        assert models._refuse_a_url_carrying_a_credential in attached

    @pytest.mark.parametrize(
        "model",
        [model for model in MODELS if {field.value for field in UrlField} & set(model.model_fields)],
        ids=lambda model: model.__name__,
    )
    def test_every_model_holding_a_named_field_refuses_a_fragment_in_it(self, model: type[BaseModel]) -> None:
        """Naming a field here gives it no rule. The model holding it has to attach the rule as well."""
        attached = {holder.func for holder in model.__pydantic_decorators__.model_validators.values()}

        assert models._refuse_a_url_carrying_a_fragment in attached

    def test_the_models_declaring_endpoints_are_the_ones_stating_the_rule(self) -> None:
        """A pending state records a request that was made, so it declares no endpoint and states no rule."""
        declaring = {model.__name__ for model in MODELS if models._PLAIN_HTTP_WAIVER in model.model_fields}

        assert declaring == {"ProviderConfig", "ServerMetadata", "WorkloadIssuer"}

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_a_model_recording_a_waiver_states_the_rule_the_waiver_waives(self, model: type[BaseModel]) -> None:
        """A waiver with no rule to waive would record an exception that nothing ever applied."""
        attached = {holder.func for holder in model.__pydantic_decorators__.model_validators.values()}

        assert (models._PLAIN_HTTP_WAIVER in model.model_fields) == (models._refuse_a_url_without_tls in attached)

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_the_scrubbing_rule_is_the_last_one_each_model_declares(self, model: type[BaseModel]) -> None:
        """It has to wrap the others, or a refusal from one of them escapes carrying the raw value."""
        declared = list(model.__pydantic_decorators__.model_validators.values())
        last = declared[-1].func

        assert getattr(last, "__func__", last) is models._refuse_without_repeating_the_value

    def test_a_scrubbed_refusal_is_not_the_class_the_framework_re_wraps(self) -> None:
        """A ValueError raised inside a validator is caught and re-wrapped with the value it was given."""
        assert not issubclass(ConfigurationError, ValueError)

    def test_every_url_field_of_every_model_is_named(self) -> None:
        """A field whose name reads as a URL and is named nowhere here has no rule to refuse a credential."""
        # A provider's profile image is the one URL this library neither requests nor sends.
        uncovered = {"avatar_url"}
        held = {
            field
            for model in MODELS
            for field in model.model_fields
            if field.endswith(("_uri", "_url")) or field in {"issuer", "resource"}
        }

        assert held - uncovered == {field.value for field in UrlField}


class TestUrlFieldTransport:
    def test_each_field_states_what_its_scheme_must_say(self) -> None:
        """A field added without stating this would be refused or waived by accident."""
        assert {field.value: field.transport for field in UrlField} == {
            "authorize_url": UrlTransport.TLS_REQUIRED,
            "issuer": UrlTransport.TLS_REQUIRED,
            "jwks_url": UrlTransport.TLS_REQUIRED,
            "redirect_uri": UrlTransport.TLS_REQUIRED,
            "registration_url": UrlTransport.TLS_REQUIRED,
            "resource": UrlTransport.UNCHECKED,
            "revocation_url": UrlTransport.TLS_REQUIRED,
            "token_url": UrlTransport.TLS_REQUIRED,
            "userinfo_url": UrlTransport.TLS_REQUIRED,
        }

    def test_members_are_in_alphabetical_order(self) -> None:
        names = [member.name for member in UrlTransport]
        assert names == sorted(names)


class TestUnsafeAllowPlainHttp:
    """The one way to accept plain http where it would cross a network."""

    def _values(self, **overrides: Any) -> dict[str, Any]:
        values: dict[str, Any] = {
            "client_id": "cid",
            "client_secret": SecretStr("csec"),  # pragma: allowlist secret
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
        }
        values.update(overrides)
        return values

    def _public_values(self, **overrides: Any) -> dict[str, Any]:
        """The same values for a public client, whose dump masks no secret a reload would then refuse."""
        return self._values(client_secret=None, token_endpoint_auth_method="none", **overrides)

    def test_it_accepts_plain_http_for_the_field_it_names(self) -> None:
        config = ProviderConfig.unsafe.allow_plain_http(
            "token_url", **self._values(token_url="http://keycloak:8080/token")
        )

        assert config.token_url == "http://keycloak:8080/token"
        assert config.allow_insecure_http_for == frozenset({UrlField.TOKEN_URL})

    def test_it_waives_no_field_it_does_not_name(self) -> None:
        """A waiver that spread would turn one accepted endpoint into a blanket exception."""
        with pytest.raises(ConfigurationError, match="authorize_url must use https"):
            ProviderConfig.unsafe.allow_plain_http(
                "token_url",
                **self._values(authorize_url="http://keycloak:8080/authorize", token_url="http://keycloak:8080/token"),
            )

    def test_it_refuses_a_name_that_is_no_url_field(self) -> None:
        with pytest.raises(ConfigurationError, match="allow_insecure_http_for"):
            ProviderConfig.unsafe.allow_plain_http("toekn_url", **self._values(token_url="http://keycloak:8080/token"))

    def test_it_says_so_in_the_log(self, caplog: pytest.LogCaptureFixture) -> None:
        """An exception nobody can see is an exception nobody reviews."""
        with caplog.at_level(logging.WARNING, logger="apron_auth.models"):
            ProviderConfig.unsafe.allow_plain_http("token_url", **self._values(token_url="http://keycloak:8080/token"))

        assert "plain http accepted for ['token_url']" in caplog.text

    def test_a_refused_build_logs_no_waiver(self, caplog: pytest.LogCaptureFixture) -> None:
        """A line in the log names a waiver in force, so a build that was refused writes none."""
        with (
            caplog.at_level(logging.WARNING, logger="apron_auth.models"),
            pytest.raises(ConfigurationError, match="authorize_url must use https"),
        ):
            ProviderConfig.unsafe.allow_plain_http(
                "token_url",
                **self._values(
                    authorize_url="http://keycloak:8080/authorize",
                    token_url="http://keycloak:8080/token",
                ),
            )

        assert "plain http accepted" not in caplog.text

    def test_the_metadata_model_states_a_waiver_the_same_way(self) -> None:
        metadata = ServerMetadata.unsafe.allow_plain_http(
            "token_url",
            authorize_url="https://auth.example.com/authorize",
            token_url="http://keycloak:8080/token",
        )

        assert metadata.allow_insecure_http_for == frozenset({UrlField.TOKEN_URL})

    def test_a_waiver_stated_as_a_keyword_is_refused(self) -> None:
        """A waiver that any caller could set would be no statement in code at all."""
        with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
            ProviderConfig(
                **self._values(token_url="http://keycloak:8080/token"),
                allow_insecure_http_for={"token_url"},
            )

    def test_a_waiver_read_back_out_of_storage_is_refused(self) -> None:
        """A waiver is a statement about one machine, and storage carries it to another."""
        config = ProviderConfig.unsafe.allow_plain_http(
            "token_url", **self._public_values(token_url="http://keycloak:8080/token")
        )

        with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
            ProviderConfig.model_validate_json(config.model_dump_json())

    @pytest.mark.parametrize(
        ("model", "data"),
        [
            pytest.param(
                ProviderConfig,
                {
                    "client_id": "cid",
                    "token_endpoint_auth_method": "none",
                    "authorize_url": "https://provider.example.com/authorize",
                    "token_url": "http://keycloak:8080/token",
                    "allow_insecure_http_for": ["token_url"],
                },
                id="a config",
            ),
            pytest.param(
                ServerMetadata,
                {
                    "authorize_url": "https://auth.example.com/authorize",
                    "token_url": "http://keycloak:8080/token",
                    "allow_insecure_http_for": ["token_url"],
                },
                id="metadata",
            ),
        ],
    )
    @pytest.mark.parametrize(
        "build",
        [
            pytest.param(lambda model, data, context: model.model_validate(data, context=context), id="a mapping"),
            pytest.param(
                lambda model, data, context: model.model_validate_json(json.dumps(data), context=context), id="json"
            ),
            pytest.param(
                lambda model, data, context: model.model_validate(
                    SimpleNamespace(**data), context=context, from_attributes=True
                ),
                id="from attributes",
            ),
        ],
    )
    def test_a_waiver_cannot_be_stated_through_a_validation_context(
        self, model: type[BaseModel], data: dict[str, object], build: Callable[..., object]
    ) -> None:
        """Validation context is a public argument, so a waiver that trusted it could arrive as data."""
        forged = (
            {"allow_insecure_http_for": True},
            {"allow_insecure_http_for": 1},
            {"allow_insecure_http_for": copy.deepcopy(models._WAIVER_SENTINEL)},
            "anything",
            None,
        )

        for context in forged:
            with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
                build(model, data, context)

    @pytest.mark.parametrize(
        "field",
        ["resource", "jwks_url"],
        ids=["a field that states no transport", "a field the config does not hold"],
    )
    def test_it_refuses_a_waiver_that_waives_nothing(self, field: str) -> None:
        """A recorded waiver names what it covers, so one that covers nothing would misstate the config."""
        with pytest.raises(ConfigurationError, match=f"{field} needs no waiver"):
            ProviderConfig.unsafe.allow_plain_http(field, **self._values())

    def test_the_config_namespace_builds_a_config(self) -> None:
        """A nested namespace cannot see which model it was reached through, so each states its own."""
        built = ProviderConfig.unsafe.allow_plain_http(
            "token_url", **self._values(token_url="http://keycloak:8080/token")
        )

        assert type(built) is ProviderConfig

    def test_the_metadata_namespace_builds_metadata(self) -> None:
        built = ServerMetadata.unsafe.allow_plain_http(
            "token_url",
            authorize_url="https://auth.example.com/authorize",
            token_url="http://keycloak:8080/token",
        )

        assert type(built) is ServerMetadata

    @pytest.mark.parametrize(
        "token_url",
        ["ws://keycloak:8080/token", "javascript:alert(1)", "//keycloak:8080/token", "http:///token"],
        ids=["websocket", "javascript", "scheme relative", "no host"],
    )
    def test_it_accepts_plain_http_and_nothing_else(self, token_url: str) -> None:
        """A waiver names plain http to a host, so a field it covers refuses everything else."""
        with pytest.raises(ConfigurationError, match="token_url must use https"):
            ProviderConfig.unsafe.allow_plain_http("token_url", **self._values(token_url=token_url))

    def test_a_waived_field_still_refuses_an_empty_value(self) -> None:
        """An empty value names no host to reach, whatever a waiver says."""
        with pytest.raises(ConfigurationError, match="token_url must not be empty"):
            ProviderConfig.unsafe.allow_plain_http("token_url", **self._values(token_url=""))

    def test_a_context_that_only_compares_equal_is_refused(self) -> None:
        """The token is compared by identity, so a value that claims equality states nothing."""

        class _EqualToAnything:
            def __eq__(self, other: object) -> bool:
                return True

            def __hash__(self) -> int:
                return 0

        with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
            ProviderConfig.model_validate(
                {**self._values(token_url="http://keycloak:8080/token"), "allow_insecure_http_for": ["token_url"]},
                context={"allow_insecure_http_for": _EqualToAnything()},
            )

    def test_a_waiver_that_came_from_data_is_named_as_such_before_what_it_waives(self) -> None:
        """Where a waiver came from is settled before what it covers, so forging it is what gets named."""
        with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
            ProviderConfig.model_validate({**self._values(), "allow_insecure_http_for": ["resource"]})

    def test_a_waived_config_cannot_be_validated_as_a_field_of_another_model(self) -> None:
        """Validating a model as a field states no context, so a waiver cannot be told from data there."""

        class Settings(BaseModel):
            oauth: ProviderConfig

        config = ProviderConfig.unsafe.allow_plain_http(
            "token_url", **self._values(token_url="http://keycloak:8080/token")
        )

        with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
            Settings(oauth=config)

    @pytest.mark.parametrize("model", [ProviderConfig, ServerMetadata], ids=["a config", "metadata"])
    def test_the_schema_states_that_a_waiver_is_not_settable(self, model: type[BaseModel]) -> None:
        """A consumer generating a validator from the schema would otherwise send a document we refuse."""
        field = model.model_json_schema()["properties"]["allow_insecure_http_for"]

        assert field["readOnly"] is True

    def test_a_waived_model_cannot_be_pickled(self) -> None:
        """Pickling is storage, and a waiver states an exception for the machine that stated it."""
        config = ProviderConfig.unsafe.allow_plain_http(
            "token_url", **self._values(token_url="http://keycloak:8080/token")
        )

        with pytest.raises(ConfigurationError, match="cannot be stored"):
            pickle.dumps(config)

    def test_a_config_with_no_waiver_round_trips(self) -> None:
        """Only a waiver blocks a reload, so an ordinary stored config still loads."""
        config = ProviderConfig(**self._public_values())

        reloaded = ProviderConfig.model_validate_json(config.model_dump_json())

        assert reloaded.token_url == config.token_url
        assert reloaded.allow_insecure_http_for == frozenset()


class TestUrlSchemes:
    @pytest.mark.parametrize("field", ["authorize_url", "issuer", "revocation_url", "token_url"])
    def test_a_config_endpoint_must_use_https(self, field: str) -> None:
        """This library sends the client's secret and the user's tokens to these, so TLS is not optional."""
        endpoints = {
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
        }
        endpoints[field] = f"http://provider.example.com/{field}"

        with pytest.raises(ConfigurationError, match=f"{field} must use https"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                **endpoints,
            )

    @pytest.mark.parametrize(
        "field", ["authorize_url", "issuer", "jwks_url", "registration_url", "revocation_url", "userinfo_url"]
    )
    def test_a_discovered_endpoint_must_use_https(self, field: str) -> None:
        """A document states these, and a document is not a reason to send a token in the clear."""
        urls = {
            "authorize_url": "https://auth.example.com/authorize",
            "token_url": "https://auth.example.com/token",
        }
        urls[field] = f"http://auth.example.com/{field}"

        with pytest.raises(ConfigurationError, match=f"{field} must use https"):
            ServerMetadata(**urls)

    def test_a_redirect_uri_off_loopback_must_use_https(self) -> None:
        """A code arrives at the redirect URI, so a public network must not carry it in the clear."""
        with pytest.raises(ConfigurationError, match="redirect_uri must use https"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                redirect_uri="http://app.example.com/callback",
            )

    @pytest.mark.parametrize(
        "host",
        ["localhost", "127.0.0.1", "127.9.9.9", "[::1]", "localhost."],
        ids=["by name", "dotted quad", "elsewhere in the range", "ipv6", "trailing dot"],
    )
    def test_a_loopback_redirect_uri_may_use_plain_http(self, host: str) -> None:
        """A native client listens on the loopback interface, where no network carries the code."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri=f"http://{host}:8080/callback",
        )

        assert config.redirect_uri == f"http://{host}:8080/callback"

    @pytest.mark.parametrize(
        "token_url",
        [
            "ws://provider.example.com/token",
            "ftp://provider.example.com/token",
            "file:///etc/passwd",
            "provider.example.com/token",
            "//provider.example.com/token",
            "https:///token",
        ],
        ids=["websocket", "ftp", "file", "no scheme", "scheme relative", "no host"],
    )
    def test_only_https_states_the_protection_an_endpoint_needs(self, token_url: str) -> None:
        """A rule that only refused http would accept a scheme that carries the secret in the clear."""
        with pytest.raises(ConfigurationError, match="token_url must use https"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url=token_url,
            )

    @pytest.mark.parametrize(
        "field",
        ["authorize_url", "issuer", "redirect_uri", "revocation_url", "token_url"],
    )
    def test_an_empty_endpoint_is_refused(self, field: str) -> None:
        """An empty value names no endpoint, so a config holding one is a misconfiguration, not a default."""
        values = {
            "client_id": "cid",
            "client_secret": SecretStr("csec"),  # pragma: allowlist secret
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
            field: "",
        }

        with pytest.raises(ConfigurationError, match=f"{field} must not be empty"):
            ProviderConfig(**values)

    @pytest.mark.parametrize(
        "token_url",
        [
            pytest.param("https://provider.example.com:not-a-port/token", id="a port that is not a number"),
            pytest.param("https://provider.example.com:99999/token", id="a port out of range"),
        ],
    )
    def test_an_endpoint_whose_port_cannot_be_read_is_refused(self, token_url: str) -> None:
        """An HTTP client refuses such a URL, so accepting it would move the refusal to the request."""
        with pytest.raises(ConfigurationError, match="token_url is malformed"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url=token_url,
            )

    def test_metadata_accepts_a_loopback_endpoint_over_plain_http(self) -> None:
        """A request to a loopback host reaches no network, so it needs no waiver on either model."""
        built = ServerMetadata(
            authorize_url="http://localhost:8080/authorize",
            token_url="http://127.0.0.1:8080/token",
        )

        assert built.allow_insecure_http_for == frozenset()

    @pytest.mark.parametrize(
        "host",
        ["2130706433", "0x7f000001", "127.1", "sub.localhost"],
        ids=["decimal", "hexadecimal", "short form", "a name under localhost"],
    )
    def test_a_host_resolvers_disagree_about_is_not_read_as_loopback(self, host: str) -> None:
        """Only the reserved name and a canonical address are read as loopback, because the rest differ."""
        with pytest.raises(ConfigurationError, match="token_url must use https"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url=f"http://{host}:8080/token",
            )

    def test_an_octal_loopback_form_is_refused_as_unreadable(self) -> None:
        """An HTTP client refuses this form outright, so it never reaches the loopback question."""
        with pytest.raises(ConfigurationError, match="token_url is malformed"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="http://0177.0.0.1:8080/token",
            )

    def test_a_private_use_scheme_redirect_uri_is_refused(self) -> None:
        """A native client's own scheme states no transport this library can check, so it is refused."""
        with pytest.raises(ConfigurationError, match="redirect_uri must use https"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                redirect_uri="com.example.app:/callback",
            )

    def test_a_pending_state_states_no_transport_of_its_own(self) -> None:
        """A pending state records a request that was made, rather than declaring an endpoint."""
        pending = OAuthPendingState(
            state="random-state-token",
            redirect_uri="http://app.example.com/callback",
            openid_requested=False,
            created_at=1.0,
        )

        assert pending.redirect_uri == "http://app.example.com/callback"

    def test_a_resource_states_no_transport(self) -> None:
        """The resource identifies an API rather than naming an endpoint this library requests."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            resource="http://api.example.com/",
        )

        assert config.resource == "http://api.example.com/"


class TestProviderConfigUrlCredentials:
    @pytest.mark.parametrize("field", [f.value for f in UrlField if f.value in ProviderConfig.model_fields])
    @pytest.mark.parametrize(
        "authority",
        [
            pytest.param("operator:sesame@", id="a user and a password"),  # pragma: allowlist secret
            pytest.param("operator@", id="a user alone"),
            pytest.param("@", id="an empty user"),
        ],
    )
    def test_rejects_a_credential_in_an_endpoint_authority(self, field: str, authority: str) -> None:
        """A delimiter in the authority is refused whether or not it carries a value, so the rule stays one rule."""
        endpoints = {
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
        }
        endpoints[field] = f"https://{authority}provider.example.com/endpoint"

        with pytest.raises(ConfigurationError, match="must not carry userinfo"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                **endpoints,
            )

    def test_a_url_the_parser_cannot_read_is_refused(self) -> None:
        """A URL the parser cannot read states nothing about its authority, so no field may hold one."""
        with pytest.raises(ConfigurationError, match="authorize_url is malformed"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://[::1/authorize",
                token_url="https://provider.example.com/token",
            )

    def test_the_refusal_message_names_only_the_field(self) -> None:
        """The refusal names the field that failed and nothing else, so a log of it carries no value."""
        with pytest.raises(ConfigurationError) as exc_info:
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://operator:sesame@provider.example.com/token",  # pragma: allowlist secret
            )

        assert str(exc_info.value) == "token_url must not carry userinfo"


class _Settings(BaseModel):
    """A caller's model holding a config, so a nested refusal can be observed."""

    config: ProviderConfig


class TestARefusalRepeatsNoValue:
    """A framework refusal carries the raw input and a path of its own, and neither is this library's."""

    def test_a_config_refusal_repeats_no_secret_and_no_url(self) -> None:
        secret = "THE_" + "REAL_SECRET"  # pragma: allowlist secret
        payload = {
            "client_id": "cid",
            "client_secret": SecretStr(secret),
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://operator:" + "sesame@provider.example.com/token",
        }

        with pytest.raises(ConfigurationError, match="token_url must not carry userinfo") as exc_info:
            ProviderConfig(**payload)

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert secret not in rendered
        assert "operator" not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    def test_a_token_set_refusal_repeats_no_token(self) -> None:
        token = "THE_" + "REAL_TOKEN"  # pragma: allowlist secret

        with pytest.raises(ConfigurationError) as exc_info:
            TokenSet.model_validate({"access_token": token, "expires_in": "not-a-number"})

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert token not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize(
        "build",
        [
            pytest.param(lambda data: ProviderConfig(**data), id="keyword construction"),
            pytest.param(ProviderConfig.model_validate, id="model_validate"),
            pytest.param(lambda data: ProviderConfig.model_validate_json(json.dumps(data)), id="from json"),
            pytest.param(ProviderConfig.model_validate_strings, id="from strings"),
            pytest.param(lambda data: _Settings(config=data), id="nested as a field"),
        ],
    )
    def test_every_entry_point_scrubs_the_refusal(self, build: Callable[[dict[str, str]], object]) -> None:
        """An entry point that refuses without scrubbing would leak while the others look uniform."""
        secret = "THE_" + "REAL_SECRET"  # pragma: allowlist secret
        data = {
            "client_id": "cid",
            "client_secret": secret,
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://operator:" + "sesame@provider.example.com/token",
        }

        with pytest.raises(ConfigurationError) as exc_info:
            build(data)

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert secret not in rendered
        assert "operator" not in rendered

    def test_a_refusal_keeps_a_mapping_key_that_reads_like_the_marker(self) -> None:
        """A key a caller chose is the caller's, and dropping it names a path the model does not have."""
        with pytest.raises(ConfigurationError) as exc_info:
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                implicit_scopes={"[key]": {7}},  # ty: ignore[invalid-argument-type]
            )

        assert "implicit_scopes.[key].0" in str(exc_info.value)

    def test_a_refusal_names_no_marker_the_framework_uses_for_a_mapping_key(self) -> None:
        """A path the framework builds for a mapping key names no field of this model."""
        with pytest.raises(ConfigurationError) as exc_info:
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                extra_params={7: "x"},
            )

        assert "[key]" not in str(exc_info.value)

    def test_a_pending_state_refusal_repeats_no_secret(self) -> None:
        verifier = "THE_" + "REAL_VERIFIER"

        with pytest.raises(ConfigurationError) as exc_info:
            OAuthPendingState.model_validate({"state": "s", "code_verifier": verifier, "created_at": "not-a-number"})

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert verifier not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_scrubs_a_refusal(self, model: type[BaseModel]) -> None:
        """An unscrubbed model repeats every value it was given, and some of them hold a credential."""
        with pytest.raises(ConfigurationError):
            model.model_validate(object())

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_refuses_a_malformed_document(self, model: type[BaseModel]) -> None:
        """A document that is not valid JSON is refused before any field is read, and carries all of it."""
        with pytest.raises(ConfigurationError):
            model.model_validate_json("{")

    def test_a_malformed_document_repeats_no_value(self) -> None:
        token = "THE_" + "REAL_TOKEN"  # pragma: allowlist secret
        document = json.dumps({"access_token": token, "token_type": "Bearer"})

        with pytest.raises(ConfigurationError) as exc_info:
            TokenSet.model_validate_json(document[:-3])

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert token not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_scrubs_after_its_own_rules(self, model: type[BaseModel]) -> None:
        """An after or wrap rule of a model's own escapes unscrubbed unless the scrub is attached last."""
        last = list(model.__pydantic_decorators__.model_validators.values())[-1].func

        assert getattr(last, "__func__", last) is models._refuse_without_repeating_the_value

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_scrubs_the_entry_points_it_owns(self, model: type[BaseModel]) -> None:
        """A model stating the framework's base refuses a change, a document and strings with its error."""
        assert issubclass(model, models._RefusesWithoutRepeating)

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_keeps_the_shared_rule_for_a_change(self, model: type[BaseModel]) -> None:
        """Stating the base is not keeping its rule, and this module overrides these entry points."""
        assert model.__setattr__ is models._RefusesWithoutRepeating.__setattr__

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_refuses_a_malformed_mapping_of_strings(self, model: type[BaseModel]) -> None:
        """A value that is not a mapping is refused before any field of it is read, and carries all of it."""
        with pytest.raises(ConfigurationError):
            model.model_validate_strings(b"{")

    def test_identity_material_repeats_no_token_it_was_given(self) -> None:
        token = "THE_" + "REAL_ID_TOKEN"  # pragma: allowlist secret

        with pytest.raises(ConfigurationError) as exc_info:
            IdentityMaterial.model_validate({"id_token": token})

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert token not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize(
        ("model", "payload", "field"),
        [
            pytest.param(ClientRegistration, {"client_id": "cid"}, "client_id", id="a registration"),
            pytest.param(IdentityMaterial, {"access_token": SecretToken("at")}, "id_token", id="identity material"),
            pytest.param(
                OAuthPendingState,
                {
                    "state": "s",
                    "redirect_uri": "https://app.example.com/callback",
                    "openid_requested": False,
                    "created_at": 1.0,
                },
                "code_verifier",
                id="a pending state",
            ),
            pytest.param(TokenSet, {"access_token": SecretToken("at")}, "refresh_token", id="a token set"),
        ],
    )
    def test_a_refused_change_repeats_no_value(
        self, model: type[BaseModel], payload: dict[str, object], field: str
    ) -> None:
        """Every model refuses a change, and the refusal must repeat no more than a construction does."""
        instance = model.model_validate(payload)
        value = "THE_" + "REAL_VALUE"  # pragma: allowlist secret

        with pytest.raises(ConfigurationError) as exc_info:
            setattr(instance, field, value)

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert value not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None


class TestAValidatedChange:
    """A frozen model is changed through ``with_changes``, which runs every rule the model carries."""

    @staticmethod
    def _config() -> ProviderConfig:
        return ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )

    def test_a_change_keeps_every_value_it_was_not_asked_to_change(self) -> None:
        config = self._config()

        changed = config.with_changes(scopes=["read"])

        assert changed.scopes == ["read"]
        assert changed.client_id == config.client_id
        assert changed.client_secret is not None
        assert changed.client_secret.get_secret_value() == "csec"  # pragma: allowlist secret
        assert changed.token_url == config.token_url
        assert changed.authorize_url == config.authorize_url

    def test_a_change_the_rules_refuse_is_refused(self) -> None:
        """A model built without validation carries any value, and this path is the one that states a rule."""
        with pytest.raises(ConfigurationError, match="absolute URI"):
            self._config().with_changes(resource="relative/path")

    def test_a_refused_change_repeats_no_secret(self) -> None:
        """Every field is passed back through validation, so a refusal is given the secret as well."""
        secret = "THE_" + "REAL_SECRET"  # pragma: allowlist secret
        config = self._config().with_changes(client_secret=SecretStr(secret))

        with pytest.raises(ConfigurationError) as exc_info:
            config.with_changes(resource="relative/path")

        rendered = "".join(traceback.format_exception(exc_info.value))
        assert secret not in rendered
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    def test_a_waiver_the_model_already_holds_survives_a_change(self) -> None:
        """The waiver came from code, and a change is code, so it is not read back as data."""
        waived = ProviderConfig.unsafe.allow_plain_http(
            "token_url",
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="http://provider.example.com/token",
        )

        changed = waived.with_changes(scopes=["read"])

        assert changed.allow_insecure_http_for == frozenset({UrlField.TOKEN_URL})
        assert changed.token_url == "http://provider.example.com/token"

    def test_a_change_cannot_state_a_waiver(self) -> None:
        """A waiver is stated in code alone, so a change states one no more than data does."""
        with pytest.raises(ConfigurationError, match="unsafe.allow_plain_http"):
            self._config().with_changes(allow_insecure_http_for=frozenset({UrlField.TOKEN_URL}))

    @staticmethod
    def _waived() -> ProviderConfig:
        return ProviderConfig.unsafe.allow_plain_http(
            "token_url",
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="http://127.0.0.1:9000/token",
        )

    @pytest.mark.parametrize(
        "waiver",
        [frozenset({UrlField.TOKEN_URL}), frozenset()],
        ids=["the waiver it already holds", "no waiver at all"],
    )
    def test_a_change_cannot_restate_the_waiver_a_model_holds(self, waiver: frozenset[UrlField]) -> None:
        """Accepting a waiver that matches would pin no rule, because every such change is a waiver."""
        with pytest.raises(ConfigurationError, match="unsafe.allow_plain_http"):
            self._waived().with_changes(allow_insecure_http_for=waiver)

    def test_a_change_cannot_point_a_waived_url_somewhere_else(self) -> None:
        """A waiver is logged for the URL it was stated with, so re-pointing one records no waiver."""
        with pytest.raises(ConfigurationError, match="token_url"):
            self._waived().with_changes(token_url="http://attacker.example/token")

    def test_a_change_to_a_url_no_waiver_covers_is_accepted(self) -> None:
        """Only the fields a waiver covers are held back, so the rest of a waived config still changes."""
        changed = self._waived().with_changes(authorize_url="https://other.example.com/authorize")

        assert changed.authorize_url == "https://other.example.com/authorize"
        assert changed.token_url == "http://127.0.0.1:9000/token"
        assert changed.allow_insecure_http_for == frozenset({UrlField.TOKEN_URL})

    def test_a_change_naming_no_field_is_refused(self) -> None:
        """A model that ignores an unknown name answers a misspelled change with the values it already had."""
        with pytest.raises(ConfigurationError, match="emial"):
            IdentityProfile(provider=None, subject="u-1", email="user@example.com").with_changes(
                emial="typo@example.com"
            )

    def test_a_change_to_a_model_missing_a_field_states_the_field(self) -> None:
        """The framework's own build leaves a field unset, and every entry point here states its refusal."""
        partial = ProviderConfig.model_construct(client_id="cid", authorize_url="https://provider.example.com/a")

        with pytest.raises(ConfigurationError, match="token_url"):
            partial.with_changes(scopes=["read"])

    @pytest.mark.parametrize(
        "provider",
        [Provider.SLACK, Provider.TYPEFORM, None],
        ids=["another provider", "a provider whose facts coincide", "no provider"],
    )
    def test_a_change_cannot_relabel_a_config(self, provider: Provider | None) -> None:
        """The label decides which rules a config is held to, so changing it states another config."""
        with pytest.raises(ConfigurationError, match="preset"):
            self._config().with_changes(provider=provider)

    def test_dropping_the_label_cannot_widen_the_hosts_a_token_is_revoked_at(self) -> None:
        """A config naming no provider permits every host, so a label dropped here would drop that rule."""
        from apron_auth.providers import google

        config = google.preset(
            client_id="cid", client_secret=SecretStr("csec"), scopes=["openid"]
        )  # pragma: allowlist secret

        with pytest.raises(ConfigurationError, match="preset"):
            config.with_changes(provider=None, revocation_url="https://attacker.example/revoke")

    def test_a_fresh_token_set_refuses_a_change(self) -> None:
        """Freshness states the response the tokens came from, which a changed copy does not answer for."""
        fresh = FreshTokenSet(access_token=SecretToken("access-abc"), token_type="Bearer")  # pragma: allowlist secret

        with pytest.raises(ConfigurationError, match="freshness"):
            fresh.with_changes(scope="read")

    def test_a_fresh_token_set_refuses_a_copy_stating_other_values(self) -> None:
        """Freshness is the one rule no guard anywhere else can state, so the unvalidated copy forges it."""
        fresh = FreshTokenSet(access_token=SecretToken("access-abc"), token_type="Bearer")  # pragma: allowlist secret

        with pytest.raises(ConfigurationError, match="freshness"):
            fresh.model_copy(update={"access_token": "other-token"})  # pragma: allowlist secret

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_offers_the_validated_change_path(self, model: type[BaseModel]) -> None:
        """A model that offers no validated change leaves its caller the entry points that run no rule."""
        assert callable(getattr(model, "with_changes", None))

    @pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
    def test_every_model_builds_without_validation_through_the_frameworks_own_path(
        self, model: type[BaseModel]
    ) -> None:
        """The documented scope says these models run no rule here, and closing that is a decision to take."""
        assert isinstance(model.model_construct(), model)


class TestProviderConfigResource:
    def test_a_resource_the_parser_cannot_read_names_the_field(self) -> None:
        """The resource rule reads the resource first, and the parser names an internal rather than the
        condition it refused."""
        with pytest.raises(ConfigurationError, match="resource is malformed"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://provider.example.com/authorize",
                token_url="https://provider.example.com/token",
                resource="https://[::1/resource",
            )


class TestProviderConfigKeepsTheCallersMapping:
    def test_validation_adds_no_key_to_the_mapping_it_was_given(self) -> None:
        """A caller that reuses or re-persists its mapping must not find a provider's facts in it."""
        raw = {
            "provider": "google",
            "client_id": "cid",
            "client_secret": SecretStr("csec"),  # pragma: allowlist secret
            "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_url": "https://oauth2.googleapis.com/token",
        }
        given = set(raw)

        config = ProviderConfig.model_validate(raw)

        assert config.can_assert_domain_ownership is True
        assert set(raw) == given


class TestProviderConfigTakesFactsFromAnyMapping:
    def test_a_mapping_that_is_not_a_dict_takes_the_members_facts(self) -> None:
        """A caller's stored mapping validates the same whatever mapping type holds it."""
        raw = MappingProxyType(
            {
                "provider": "google",
                "client_id": "cid",
                "client_secret": SecretStr("csec"),  # pragma: allowlist secret
                "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_url": "https://oauth2.googleapis.com/token",
            }
        )

        config = ProviderConfig.model_validate(raw)

        assert config.can_assert_domain_ownership is True
        assert config.disconnect_fully_revokes is True


class TestProviderConfigValidateIssuer:
    def _config(self, **overrides: object) -> ProviderConfig:
        defaults: dict[str, object] = {
            "client_id": "test-client",
            "client_secret": SecretStr("test-secret"),
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
        }
        defaults.update(overrides)
        return ProviderConfig(**defaults)

    def test_no_expected_issuer_ignores_received_iss(self) -> None:
        # A preset carries no expected issuer, so a received iss cannot be
        # validated and is not grounds for rejection.
        self._config().validate_issuer("https://anything.example.com")

    def test_matching_iss_passes(self) -> None:
        config = self._config(issuer="https://auth.example.com")
        config.validate_issuer("https://auth.example.com")

    def test_mismatched_iss_raises(self) -> None:
        config = self._config(issuer="https://auth.example.com")
        with pytest.raises(IssuerValidationError):
            config.validate_issuer("https://attacker.example.com")

    def test_missing_iss_raises_when_required(self) -> None:
        config = self._config(issuer="https://auth.example.com", require_iss=True)
        with pytest.raises(IssuerValidationError):
            config.validate_issuer(None)

    def test_missing_iss_allowed_when_not_required(self) -> None:
        config = self._config(issuer="https://auth.example.com", require_iss=False)
        config.validate_issuer(None)


class TestServerMetadata:
    def test_an_unknown_field_is_refused(self) -> None:
        """A caller caches discovered metadata, and a dropped field silently weakens an issuer check."""
        cached = {
            "issuer": "https://as.example.com",
            "authorize_url": "https://as.example.com/auth",
            "token_url": "https://as.example.com/token",
            "iss_param_supported": True,
        }
        with pytest.raises(ConfigurationError, match="iss_param_supported"):
            ServerMetadata.model_validate(cached)

    def test_a_url_carrying_a_credential_is_refused(self) -> None:
        """Metadata can be built by hand, so the model decides what its URLs may carry."""
        with pytest.raises(ConfigurationError, match="authorize_url must not carry userinfo"):
            ServerMetadata(
                authorize_url="https://operator:" + "sesame@auth.example.com/authorize",
                token_url="https://auth.example.com/token",
            )

    @pytest.mark.parametrize("field", [f.value for f in UrlField if f.value in ServerMetadata.model_fields])
    def test_rejects_a_credential_in_any_url_it_holds(self, field: str) -> None:
        """This model holds every URL field but the redirect URI, so one rule covers the whole list."""
        urls = {
            "authorize_url": "https://auth.example.com/authorize",
            "token_url": "https://auth.example.com/token",
        }
        urls[field] = "https://operator:" + f"sesame@auth.example.com/{field}"

        with pytest.raises(ConfigurationError, match=f"{field} must not carry userinfo"):
            ServerMetadata(**urls)

    @pytest.mark.parametrize("field", [f.value for f in UrlField if f.value in ServerMetadata.model_fields])
    def test_rejects_a_fragment_in_any_url_it_holds(self, field: str) -> None:
        """Metadata built by hand reaches no preset, so the rule on the shape of its URLs runs here."""
        urls = {
            "authorize_url": "https://auth.example.com/authorize",
            "token_url": "https://auth.example.com/token",
        }
        urls[field] = f"https://auth.example.com/{field}#fragment"

        with pytest.raises(ConfigurationError, match=f"{field} must not contain a fragment"):
            ServerMetadata(**urls)


class TestScopeMetadata:
    def test_minimal_fields(self) -> None:
        meta = ScopeMetadata(
            scope="openid",
            label="OpenID",
            description="Sign you in",
            access_type="read",
        )
        assert meta.scope == "openid"
        assert meta.access_type == "read"
        assert meta.required is False

    def test_required_round_trips(self) -> None:
        meta = ScopeMetadata(
            scope="offline_access",
            label="Offline Access",
            description="Issue refresh tokens",
            access_type="read",
            required=True,
        )
        assert meta.required is True

    def test_invalid_access_type_rejected(self) -> None:
        with pytest.raises(ConfigurationError):
            ScopeMetadata(
                scope="openid",
                label="OpenID",
                description="Sign you in",
                access_type="bogus",  # type: ignore[arg-type]
            )

    def test_frozen(self) -> None:
        meta = ScopeMetadata(
            scope="openid",
            label="OpenID",
            description="Sign you in",
            access_type="read",
        )
        with pytest.raises(ConfigurationError):
            meta.scope = "other"


class TestTokenSet:
    @pytest.mark.parametrize("field", ["access_token", "refresh_token"])
    def test_a_token_supplied_as_plain_text_is_refused(self, field: str) -> None:
        """A plain string is a frame local for the whole call, so it is refused rather than wrapped."""
        values: dict[str, Any] = {"access_token": SecretToken("access-abc")}
        values[field] = "plain-text-token"  # pragma: allowlist secret

        with pytest.raises(ConfigurationError) as caught:
            TokenSet.model_validate(values)

        assert "plain-text-token" not in str(caught.value)
        assert "wrapped" in str(caught.value)

    @pytest.mark.parametrize("stated", [b"bytes-token", bytearray(b"bytes-token"), 7])
    def test_a_token_that_is_no_wrapper_is_refused(self, stated: object) -> None:
        """The field reads bytes as text, so handing them on would wrap a credential rather than refuse it.

        A token field states a different wrapper from a client secret and reaches it by a rule of its
        own, so the refusal is held here as well as there.
        """
        with pytest.raises(ConfigurationError, match="wrapped") as caught:
            TokenSet.model_validate({"access_token": stated})

        assert "bytes-token" not in str(caught.value)

    def test_a_wrapped_token_reaches_the_token_set(self) -> None:
        token = TokenSet(access_token=SecretToken("access-abc"), refresh_token=SecretToken("refresh-xyz"))

        assert token.access_token.get_secret_value() == "access-abc"
        assert token.refresh_token is not None
        assert token.refresh_token.get_secret_value() == "refresh-xyz"
        assert "access-abc" not in repr(token)

    def test_minimal_token(self) -> None:
        token = TokenSet(access_token=SecretToken("access-abc"))
        assert token.access_token.get_secret_value() == "access-abc"
        assert token.token_type == "Bearer"
        assert token.refresh_token is None
        assert token.expires_in is None
        assert token.expires_at is None
        assert token.scope is None
        assert token.extras == {}

    def test_full_token(self) -> None:
        token = TokenSet(
            access_token=SecretToken("access-abc"),
            token_type="Bearer",
            refresh_token=SecretToken("refresh-xyz"),
            expires_in=3600,
            expires_at=1700000000.0,
            scope="read write",
            extras={"team_id": "T123"},
        )
        assert token.refresh_token.get_secret_value() == "refresh-xyz"
        assert token.expires_in == 3600
        assert token.extras == {"team_id": "T123"}

    def test_context_defaults_to_empty_dict(self) -> None:
        token = TokenSet(access_token=SecretToken("access-abc"))
        assert token.context == {}

    def test_context_round_trips(self) -> None:
        ctx = {"user_id": "U123", "tenant_id": "T456"}
        token = TokenSet(access_token=SecretToken("access-abc"), context=ctx)
        assert token.context == ctx
        assert token.context["user_id"] == "U123"

    def test_extras_isolated_from_caller_mutation(self) -> None:
        original = {"team_id": "T123"}
        token = TokenSet(access_token=SecretToken("access-abc"), extras=original)
        original["team_id"] = "mutated"
        assert token.extras["team_id"] == "T123"

    def test_context_isolated_from_caller_mutation(self) -> None:
        original = {"user_id": "U123"}
        token = TokenSet(access_token=SecretToken("access-abc"), context=original)
        original["user_id"] = "mutated"
        assert token.context["user_id"] == "U123"

    def test_an_unknown_field_is_refused(self) -> None:
        """A token set is persisted, so a field no attribute names is data this model cannot carry."""
        with pytest.raises(ConfigurationError, match="metadata"):
            TokenSet.model_validate({"access_token": "access-abc", "metadata": {"team_id": "T123"}})

    def test_a_refused_unknown_field_does_not_repeat_its_value(self) -> None:
        with pytest.raises(ConfigurationError) as refusal:
            TokenSet.model_validate({"access_token": "access-abc", "metadata": {"team_id": "T123"}})

        assert "T123" not in str(refusal.value)

    def test_an_unknown_field_of_a_nested_user_token_is_refused(self) -> None:
        stored = {"access_token": "access-abc", "user_token": {"access_token": "xoxp", "metadata": {"id": "U1"}}}
        with pytest.raises(ConfigurationError, match="metadata"):
            TokenSet.model_validate(stored)

    def test_frozen(self) -> None:
        token = TokenSet(access_token=SecretToken("access-abc"))
        with pytest.raises(ConfigurationError):
            token.access_token = "other"


class _Session(BaseModel):
    user: str
    tokens: FreshTokenSet


class _Sessions(BaseModel):
    tokens: list[FreshTokenSet]


class TestFreshTokenSet:
    def test_keyword_construction_builds_a_token_set(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"), extras={"id_token": "id-jwt"})
        assert isinstance(tokens, TokenSet)
        assert tokens.access_token.get_secret_value() == "access-abc"
        assert tokens.extras == {"id_token": "id-jwt"}

    def test_frozen(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"))
        with pytest.raises(ConfigurationError):
            tokens.access_token = "other"

    def test_model_validate_is_refused(self) -> None:
        with pytest.raises(ConfigurationError, match="stored data"):
            FreshTokenSet.model_validate({"access_token": "access-abc"})

    def test_model_validate_json_is_refused(self) -> None:
        with pytest.raises(ConfigurationError, match="stored data"):
            FreshTokenSet.model_validate_json('{"access_token": "access-abc"}')

    def test_model_validate_strings_is_refused(self) -> None:
        with pytest.raises(ConfigurationError, match="stored data"):
            FreshTokenSet.model_validate_strings({"access_token": "access-abc"})

    def test_the_fields_reload_as_a_plain_token_set(self) -> None:
        fresh = FreshTokenSet(
            access_token=SecretToken("access-abc"),
            refresh_token=SecretToken("refresh-xyz"),
            extras={"id_token": "id-jwt"},
        )
        stored = TokenSet.model_validate(fresh.model_dump())
        assert not isinstance(stored, FreshTokenSet)
        assert stored.model_dump() == fresh.model_dump()

    def test_a_model_holding_one_cannot_reload_it_from_a_dict(self) -> None:
        with pytest.raises(ConfigurationError, match="stored data"):
            _Session.model_validate({"user": "U123", "tokens": {"access_token": "access-abc"}})

    def test_a_model_holding_one_cannot_reload_it_from_json(self) -> None:
        session = _Session(user="U123", tokens=FreshTokenSet(access_token=SecretToken("access-abc")))
        with pytest.raises(ConfigurationError, match="stored data"):
            _Session.model_validate_json(session.model_dump_json())

    def test_a_model_holding_a_list_of_them_cannot_reload_it(self) -> None:
        with pytest.raises(ConfigurationError, match="stored data"):
            _Sessions.model_validate({"tokens": [{"access_token": "access-abc"}]})

    def test_a_model_can_hold_an_existing_one(self) -> None:
        fresh = FreshTokenSet(access_token=SecretToken("access-abc"))
        assert _Session(user="U123", tokens=fresh).tokens is fresh
        assert _Session.model_validate({"user": "U123", "tokens": fresh}).tokens is fresh

    def test_pickling_is_refused(self) -> None:
        fresh = FreshTokenSet(access_token=SecretToken("access-abc"))
        with pytest.raises(ConfigurationError, match="cannot be stored"):
            pickle.dumps(fresh)

    def test_a_plain_token_set_still_pickles(self) -> None:
        stored = pickle.loads(pickle.dumps(TokenSet(access_token=SecretToken("access-abc"))))
        assert stored == TokenSet(access_token=SecretToken("access-abc"))

    def test_copying_keeps_the_type(self) -> None:
        fresh = FreshTokenSet(access_token=SecretToken("access-abc"))
        assert isinstance(copy.deepcopy(fresh), FreshTokenSet)
        assert isinstance(fresh.model_copy(), FreshTokenSet)


class TestSecretToken:
    """Test that a token states nothing as text, so a mistake fails rather than masking the value."""

    def test_the_value_is_read_only_by_asking_for_it(self) -> None:
        token = SecretToken("s3cr3t-live-access-token")

        assert token.get_secret_value() == "s3cr3t-live-access-token"
        assert "s3cr3t-live-access-token" not in repr(token)

    @pytest.mark.parametrize(
        "state_as_text",
        [
            pytest.param(str, id="a string conversion"),
            pytest.param(lambda token: f"{token}", id="a format string"),
        ],
    )
    def test_stating_it_as_text_is_refused(self, state_as_text: Callable[[SecretToken], str]) -> None:
        """A masked value sent to a provider reads as a token it does not recognize, which it accepts."""
        with pytest.raises(TypeError, match="get_secret_value"):
            state_as_text(SecretToken("s3cr3t-live-access-token"))

    def test_an_empty_token_is_falsy_and_a_stated_one_is_not(self) -> None:
        """A present-or-absent check reads the token itself, so the empty case answers without a conversion."""
        assert bool(SecretToken("s3cr3t-live-access-token")) is True
        assert bool(SecretToken("")) is False


class TestIdentityMaterial:
    def test_minimal_defaults_id_token_to_none(self) -> None:
        material = IdentityMaterial(access_token=SecretToken("access-abc"))
        assert material.access_token.get_secret_value() == "access-abc"
        assert material.id_token is None

    def test_frozen(self) -> None:
        material = IdentityMaterial(access_token=SecretToken("access-abc"))
        with pytest.raises(ConfigurationError):
            material.access_token = "other"

    def test_from_token_set_extracts_id_token_from_extras(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"), extras={"id_token": "id-jwt"})
        material = IdentityMaterial.from_token_set(tokens)
        assert material.access_token.get_secret_value() == "access-abc"
        assert material.id_token is not None
        assert material.id_token.get_secret_value() == "id-jwt"

    def test_an_id_token_the_response_states_as_nothing_is_absent(self) -> None:
        """A token stating nothing carries nothing to verify, so the narrowing reports it as absent."""
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"), extras={"id_token": ""})

        assert IdentityMaterial.from_token_set(tokens).id_token is None

    @pytest.mark.parametrize(
        "payload",
        [
            pytest.param({"access_token": SecretToken("")}, id="an access token stating nothing"),
            pytest.param(
                {"access_token": SecretToken("access-abc"), "id_token": SecretToken("")},
                id="an ID token stating nothing",
            ),
        ],
    )
    def test_a_token_stating_nothing_is_refused(self, payload: dict[str, SecretToken]) -> None:
        """No request can carry a token stating nothing, so the material states the rule itself."""
        with pytest.raises(ConfigurationError, match="must state a value"):
            IdentityMaterial(**payload)

    @pytest.mark.parametrize("stated", ["", "   "])
    def test_a_blank_token_supplied_as_plain_text_is_refused_as_plain_text(self, stated: str) -> None:
        """One rule decides how a credential arrives, so a blank string is refused for arriving unwrapped.

        The rule that a token must state a value answers a wrapper holding nothing, which is a
        different mistake and names itself differently.
        """
        with pytest.raises(ConfigurationError, match="wrapped"):
            IdentityMaterial(access_token=stated)  # ty: ignore[invalid-argument-type]

    def test_a_refused_narrowing_states_the_id_token_in_no_local_of_its_own(self) -> None:
        """The narrowing can refuse what it builds, so it wraps the ID token before it can.

        The token set the caller passed is the caller's own object, and a parameter holding it holds
        what any function holds. The rule here is that the narrowing binds nothing out of it plain.
        """
        stated = "s3cr3t-id-token"  # pragma: allowlist secret
        tokens = FreshTokenSet(access_token=SecretToken(""), extras={"id_token": stated})

        with pytest.raises(ConfigurationError) as caught:
            IdentityMaterial.from_token_set(tokens)

        assert _frame_locals_stating(caught.value, stated) == ["from_token_set.tokens"]

    def test_neither_token_is_stated_in_a_repr(self) -> None:
        """An error reporter records the repr of each frame local, so this material must state neither."""
        tokens = FreshTokenSet(access_token=SecretToken("s3cr3t-access"), extras={"id_token": "s3cr3t-jwt"})

        material = IdentityMaterial.from_token_set(tokens)

        assert "s3cr3t-access" not in repr(material)
        assert "s3cr3t-jwt" not in repr(material)
        assert material.access_token.get_secret_value() == "s3cr3t-access"

    def test_from_token_set_id_token_absent_is_none(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"), extras={"team_id": "T123"})
        material = IdentityMaterial.from_token_set(tokens)
        assert material.id_token is None

    def test_from_token_set_non_string_id_token_is_none(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"), extras={"id_token": 12345})
        material = IdentityMaterial.from_token_set(tokens)
        assert material.id_token is None

    def test_from_token_set_omits_refresh_token_and_context(self) -> None:
        """The narrowing must not surface the refresh token or caller
        context — those fields are structurally absent from the type."""
        tokens = FreshTokenSet(
            access_token=SecretToken("access-abc"),
            refresh_token=SecretToken("refresh-xyz"),
            extras={"id_token": "id-jwt"},
            context={"user_id": "U123"},
        )
        material = IdentityMaterial.from_token_set(tokens)
        assert not hasattr(material, "refresh_token")
        assert not hasattr(material, "context")
        assert set(material.model_dump()) == {"access_token", "id_token", "scope"}

    def test_minimal_defaults_scope_to_none(self) -> None:
        material = IdentityMaterial(access_token=SecretToken("access-abc"))
        assert material.scope is None

    def test_from_token_set_carries_granted_scope(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"), scope="accounts:read forms:read")
        material = IdentityMaterial.from_token_set(tokens)
        assert material.scope == "accounts:read forms:read"

    def test_from_token_set_absent_scope_is_none(self) -> None:
        tokens = FreshTokenSet(access_token=SecretToken("access-abc"))
        material = IdentityMaterial.from_token_set(tokens)
        assert material.scope is None


class TestTenancyContext:
    def test_defaults_to_all_none_and_empty_raw(self) -> None:
        ctx = TenancyContext()
        assert ctx.id is None
        assert ctx.name is None
        assert ctx.domain is None
        assert ctx.raw == {}

    def test_round_trips_normalized_fields(self) -> None:
        ctx = TenancyContext(id="T1", name="Acme", domain="acme.example.com", raw={"team_icon": "x"})
        assert ctx.id == "T1"
        assert ctx.name == "Acme"
        assert ctx.domain == "acme.example.com"
        assert ctx.raw == {"team_icon": "x"}

    def test_frozen(self) -> None:
        ctx = TenancyContext(id="T1")
        with pytest.raises(ConfigurationError):
            ctx.id = "other"

    def test_raw_isolated_from_caller_mutation(self) -> None:
        original = {"team_icon": "x"}
        ctx = TenancyContext(raw=original)
        original["team_icon"] = "mutated"
        assert ctx.raw["team_icon"] == "x"


class TestProviderConfigCanAssertDomainOwnership:
    def test_defaults_to_false(self) -> None:
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.can_assert_domain_ownership is False

    def test_can_be_set_true(self) -> None:
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            can_assert_domain_ownership=True,
        )
        assert config.can_assert_domain_ownership is True


class TestProviderConfigTimeouts:
    @staticmethod
    def _config(**overrides: object) -> ProviderConfig:
        defaults: dict[str, object] = {
            "client_id": "cid",
            "client_secret": SecretStr("csec"),  # pragma: allowlist secret
            "authorize_url": "https://provider.example.com/authorize",
            "token_url": "https://provider.example.com/token",
        }
        defaults.update(overrides)
        return ProviderConfig(**defaults)

    def test_a_config_carries_the_default_limits(self) -> None:
        assert self._config().limits == RequestLimits()

    def test_a_config_bounds_the_cleanup_after_a_refusal_itself(self) -> None:
        """The cleanup limit bounds this library's own orchestration, not one request, so it sits here."""
        assert self._config().revocation_cleanup_seconds == 10.0
        assert self._config(revocation_cleanup_seconds=0.5).revocation_cleanup_seconds == 0.5

    @pytest.mark.parametrize("value", [0, -1.0, float("inf")], ids=["zero", "negative", "infinite"])
    def test_a_cleanup_limit_that_cancels_everything_or_waits_forever_is_refused(self, value: float) -> None:
        with pytest.raises(ConfigurationError, match="revocation_cleanup_seconds must be a positive finite number"):
            self._config(revocation_cleanup_seconds=value)

    def test_a_caller_states_a_policy_of_its_own(self) -> None:
        limits = RequestLimits(connect_seconds=1.0, request_seconds=30.0)

        assert self._config(limits=limits).limits == limits

    def test_limits_that_are_not_limits_are_refused(self) -> None:
        """Every request reads these limits, so a config cannot carry something that states none."""
        with pytest.raises(ConfigurationError):
            self._config(limits=None)


class TestProviderConfigProvider:
    def test_defaults_to_none(self) -> None:
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        assert config.provider is None

    def test_accepts_a_member_whose_facts_match(self) -> None:
        config = ProviderConfig(
            provider=Provider.LINEAR,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://linear.app/oauth/authorize",
            token_url="https://api.linear.app/oauth/token",
            scope_separator=",",
        )
        assert config.provider is Provider.LINEAR

    def test_rejects_a_scope_separator_that_contradicts_the_member(self) -> None:
        """A value the member does not state is refused; leaving it out takes the member's."""
        with pytest.raises(ConfigurationError, match="scope_separator must be ',' for provider Linear, got ' '"):
            ProviderConfig(
                provider=Provider.LINEAR,
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://linear.app/oauth/authorize",
                token_url="https://api.linear.app/oauth/token",
                scope_separator=" ",
            )

    def test_rejects_a_domain_ownership_claim_that_contradicts_the_member(self) -> None:
        """A value the member does not state is refused; leaving it out takes the member's."""
        with pytest.raises(
            ConfigurationError, match="can_assert_domain_ownership must be False for provider Linear, got True"
        ):
            ProviderConfig(
                provider=Provider.LINEAR,
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://linear.app/oauth/authorize",
                token_url="https://api.linear.app/oauth/token",
                can_assert_domain_ownership=True,
            )

    def test_rejects_a_disconnect_fully_revokes_that_contradicts_the_member(self) -> None:
        """A value the member does not state is refused; leaving it out takes the member's."""
        with pytest.raises(
            ConfigurationError, match="disconnect_fully_revokes must be True for provider GitHub, got False"
        ):
            ProviderConfig(
                provider=Provider.GITHUB,
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://github.com/login/oauth/authorize",
                token_url="https://github.com/login/oauth/access_token",
                disconnect_fully_revokes=False,
            )


class TestProviderConfigPermitsRevocationAt:
    """The one statement of where a token may be revoked, asked of a host rather than of a config.

    Construction refuses a config that breaks the rule, and the send path asks the same rule about
    the host it is about to reach, which is a host no validator saw.
    """

    def _config(self, **overrides: object) -> ProviderConfig:
        fields: dict[str, object] = {
            "provider": Provider.SLACK,
            "client_id": "cid",
            "client_secret": SecretStr("csec"),  # pragma: allowlist secret
            "authorize_url": "https://slack.com/oauth/v2/authorize",
            "token_url": "https://slack.com/api/oauth.v2.access",
        }
        fields.update(overrides)
        return ProviderConfig(**fields)  # type: ignore[arg-type]

    def test_the_issuing_host_is_permitted(self) -> None:
        assert self._config().permits_revocation_at("slack.com") is True

    def test_a_sibling_host_of_the_named_provider_is_permitted(self) -> None:
        """Google issues at googleapis.com and documents a revocation endpoint on google.com."""
        config = ProviderConfig(
            provider=Provider.GOOGLE,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            can_assert_domain_ownership=True,
            disconnect_fully_revokes=True,
        )

        assert config.permits_revocation_at("accounts.google.com") is True

    def test_a_host_the_config_never_named_is_refused(self) -> None:
        """A handler builds the URL it sends to, so the rule answers about that host, not the config's."""
        assert self._config().permits_revocation_at("attacker.example.com") is False

    def test_a_lookalike_of_the_issuing_host_is_refused(self) -> None:
        assert self._config().permits_revocation_at("evilslack.com") is False

    def test_a_subdomain_of_an_issuing_host_off_the_providers_own_is_refused(self) -> None:
        """A Salesforce org on a custom login domain has only that one host to answer for its token."""
        config = ProviderConfig(
            provider=Provider.SALESFORCE,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://login.mycompany.com/services/oauth2/authorize",
            token_url="https://login.mycompany.com/services/oauth2/token",
        )

        assert config.permits_revocation_at("attacker.login.mycompany.com") is False
        assert config.permits_revocation_at("login.mycompany.com") is True

    @pytest.mark.parametrize(
        ("host", "token_url"),
        [
            pytest.param("slack.com.", "https://slack.com/api/oauth.v2.access", id="on the revocation host"),
            pytest.param("slack.com", "https://slack.com./api/oauth.v2.access", id="on the issuing host"),
            pytest.param("slack.com.", "https://slack.com./api/oauth.v2.access", id="on both"),
        ],
    )
    def test_a_trailing_dot_does_not_make_one_host_two(self, host: str, token_url: str) -> None:
        """The dot names the same host, and refusing it would reject a legitimate endpoint."""
        assert self._config(token_url=token_url).permits_revocation_at(host) is True

    def test_a_differently_cased_host_is_the_same_host(self) -> None:
        """The predicate is public, and a caller reading a host from elsewhere may not have folded it."""
        config = ProviderConfig(
            provider=Provider.SALESFORCE,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://login.mycompany.com/services/oauth2/authorize",
            token_url="https://login.mycompany.com/services/oauth2/token",
        )

        assert config.permits_revocation_at("LOGIN.MyCompany.com") is True

    def test_a_trailing_dot_does_not_make_a_lookalike_the_issuing_host(self) -> None:
        assert self._config().permits_revocation_at("evilslack.com.") is False

    def test_a_host_no_request_can_be_sent_to_is_refused(self) -> None:
        """A URL that cannot be read names no host, and no host answers for the token."""
        assert self._config().permits_revocation_at("") is False

    def test_a_config_naming_no_provider_permits_every_host(self) -> None:
        """It states no provider whose hosts the rule could name, so its caller owns the endpoint."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://auth.example.com/authorize",
            token_url="https://auth.example.com/token",
        )

        assert config.permits_revocation_at("elsewhere.example.com") is True

    def test_an_unreadable_token_endpoint_permits_no_host(self) -> None:
        """``model_copy`` runs no validator, so the rule reads whatever token endpoint it is given."""
        bypassed = self._config().model_copy(update={"token_url": "https://[::1/token"})

        assert bypassed.permits_revocation_at("") is False
        assert bypassed.permits_revocation_at("slack.com") is False


class TestProviderConfigRevocationHost:
    """A token is revoked where it was issued, or at another of the named provider's own hosts.

    A revocation handler sends a bearer token to ``revocation_url``, so any other host would be sent
    a token it never issued.
    """

    SLACK_OAUTH = {
        "authorize_url": "https://slack.com/oauth/v2/authorize",
        "token_url": "https://slack.com/api/oauth.v2.access",
    }

    def _config(self, **overrides: object) -> ProviderConfig:
        fields: dict[str, object] = {
            "provider": Provider.SLACK,
            "client_id": "cid",
            "client_secret": SecretStr("csec"),  # pragma: allowlist secret
            **self.SLACK_OAUTH,
        }
        fields.update(overrides)
        return ProviderConfig(**fields)  # type: ignore[arg-type]

    def test_accepts_the_token_endpoints_own_host(self) -> None:
        config = self._config(revocation_url="https://slack.com/api/auth.revoke")

        assert config.revocation_url == "https://slack.com/api/auth.revoke"

    def test_accepts_a_subdomain_of_the_token_endpoints_host(self) -> None:
        """GitHub issues at github.com and revokes at api.github.com."""
        config = ProviderConfig(
            provider=Provider.GITHUB,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",
            revocation_url="https://api.github.com/applications/cid/token",
            disconnect_fully_revokes=True,
        )

        assert config.revocation_url == "https://api.github.com/applications/cid/token"

    def test_accepts_a_sibling_host_of_the_named_provider(self) -> None:
        """Google issues at googleapis.com and documents a revocation endpoint on google.com."""
        config = ProviderConfig(
            provider=Provider.GOOGLE,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            revocation_url="https://accounts.google.com/o/oauth2/revoke",
            can_assert_domain_ownership=True,
            disconnect_fully_revokes=True,
        )

        assert config.revocation_url == "https://accounts.google.com/o/oauth2/revoke"

    def test_refuses_a_host_that_is_neither_the_token_endpoints_nor_the_providers(self) -> None:
        with pytest.raises(ConfigurationError, match="revocation_url names attacker.example.com and token_url names"):
            self._config(revocation_url="https://attacker.example.com/collect")

    def test_refuses_the_providers_revocation_host_when_the_token_endpoint_is_not_the_providers(self) -> None:
        """Both hosts must be the provider's, or a config issuing tokens elsewhere would still pass."""
        with pytest.raises(ConfigurationError, match="revocation_url names slack.com and token_url names"):
            self._config(
                token_url="https://attacker.example.com/token",
                revocation_url="https://slack.com/api/auth.revoke",
            )

    def test_refuses_a_subdomain_on_a_deployment_of_its_own(self) -> None:
        """Without the provider's hosts to fall back on, only the one host that issued the token applies."""
        with pytest.raises(ConfigurationError, match="names attacker.login.mycompany.com"):
            ProviderConfig(
                provider=Provider.SALESFORCE,
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://login.mycompany.com/services/oauth2/authorize",
                token_url="https://login.mycompany.com/services/oauth2/token",
                revocation_url="https://attacker.login.mycompany.com/services/oauth2/revoke",
            )

    def test_refuses_a_lookalike_of_the_token_endpoints_host(self) -> None:
        """The match is anchored on a label boundary, so a lookalike is not the same host."""
        with pytest.raises(ConfigurationError, match="revocation_url names evilslack.com"):
            self._config(revocation_url="https://evilslack.com/api/auth.revoke")

    def test_refuses_one_on_a_config_that_states_none_of_the_providers_hosts(self) -> None:
        """The rule cannot hang off the endpoints a caller chose, or the caller can choose past it."""
        with pytest.raises(ConfigurationError, match="revocation_url names attacker-b.example.com"):
            self._config(
                authorize_url="https://attacker-a.example.com/authorize",
                token_url="https://attacker-a.example.com/token",
                revocation_url="https://attacker-b.example.com/collect",
            )

    def test_refuses_one_where_only_the_authorization_endpoint_is_the_providers(self) -> None:
        with pytest.raises(ConfigurationError, match="revocation_url names attacker.example.com"):
            self._config(
                authorize_url="https://slack.com/oauth/v2/authorize",
                token_url="https://elsewhere.example.com/token",
                revocation_url="https://attacker.example.com/collect",
            )

    def test_the_refusal_does_not_repeat_a_credential_the_url_carried(self) -> None:
        """Whichever rule refuses it, a rejected authority can carry a credential, so none is repeated."""
        carrying = "https://operator:sesame@attacker.example.com/collect"  # pragma: allowlist secret

        with pytest.raises(ConfigurationError) as refusal:
            self._config(revocation_url=carrying)

        assert "sesame" not in str(refusal.value)

    def test_accepts_a_deployment_wholly_off_the_providers_hosts(self) -> None:
        """A Salesforce org on a custom login domain issues and revokes on that one host."""
        config = ProviderConfig(
            provider=Provider.SALESFORCE,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://login.mycompany.com/services/oauth2/authorize",
            token_url="https://login.mycompany.com/services/oauth2/token",
            revocation_url="https://login.mycompany.com/services/oauth2/revoke",
        )

        assert config.revocation_url == "https://login.mycompany.com/services/oauth2/revoke"

    def test_accepts_any_revocation_host_when_the_config_names_no_provider(self) -> None:
        """A config naming no provider states no hosts of its own, so the caller owns the endpoint."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            **self.SLACK_OAUTH,
            revocation_url="https://elsewhere.example.com/revoke",
        )

        assert config.revocation_url == "https://elsewhere.example.com/revoke"


class TestTenancyContextOwnsEmailDomain:
    def test_defaults_to_false(self) -> None:
        ctx = TenancyContext()
        assert ctx.owns_email_domain is False

    def test_can_be_set_true(self) -> None:
        ctx = TenancyContext(domain="example.com", owns_email_domain=True)
        assert ctx.owns_email_domain is True

    def test_existing_fields_unchanged(self) -> None:
        ctx = TenancyContext(
            id="t-1",
            name="Example",
            domain="example.com",
            raw={"k": "v"},
        )
        assert ctx.id == "t-1"
        assert ctx.name == "Example"
        assert ctx.domain == "example.com"
        assert ctx.raw == {"k": "v"}
        assert ctx.owns_email_domain is False


class TestIdentityProfileProvider:
    def test_defaults_to_none(self) -> None:
        identity = IdentityProfile()
        assert identity.provider is None

    def test_can_be_set(self) -> None:
        identity = IdentityProfile(provider="google", subject="g-1")
        assert identity.provider == "google"
        assert identity.subject == "g-1"

    def test_a_built_in_provider_name_becomes_its_member(self) -> None:
        identity = IdentityProfile(provider="google")
        assert identity.provider is Provider.GOOGLE

    def test_a_member_survives_a_round_trip_through_its_dump(self) -> None:
        identity = IdentityProfile(provider=Provider.GOOGLE, subject="g-1")
        rebuilt = IdentityProfile.model_validate(identity.model_dump(mode="json"))
        assert rebuilt.provider is Provider.GOOGLE

    def test_a_dump_carries_the_member_in_python_mode_and_the_name_in_json_mode(self) -> None:
        identity = IdentityProfile(provider=Provider.GOOGLE)
        assert identity.model_dump()["provider"] is Provider.GOOGLE
        assert identity.model_dump()["provider"] == "google"
        assert identity.model_dump(mode="json")["provider"] == "google"

    def test_a_generic_provider_name_stays_a_string(self) -> None:
        identity = IdentityProfile(provider="oidc:https://issuer.example")
        assert identity.provider == "oidc:https://issuer.example"
        assert type(identity.provider) is str


class TestIdentityProfileVerifiedEmail:
    def test_returns_email_when_verified(self) -> None:
        identity = IdentityProfile(email="user@example.com", email_verified=True)
        assert identity.verified_email() == "user@example.com"

    def test_returns_none_when_unverified(self) -> None:
        identity = IdentityProfile(email="user@example.com", email_verified=False)
        assert identity.verified_email() is None

    def test_returns_none_when_verification_unknown(self) -> None:
        identity = IdentityProfile(email="user@example.com", email_verified=None)
        assert identity.verified_email() is None

    def test_returns_none_when_email_absent(self) -> None:
        identity = IdentityProfile(email=None, email_verified=True)
        assert identity.verified_email() is None


class TestIdentityProfileIdentityKey:
    def test_returns_tuple_when_both_present(self) -> None:
        identity = IdentityProfile(provider="github", subject="12345")
        assert identity.identity_key() == ("github", "12345")

    def test_returns_a_plain_string_for_a_member(self) -> None:
        identity = IdentityProfile(provider=Provider.GITHUB, subject="12345")
        key = identity.identity_key()
        assert key == ("github", "12345")
        assert type(key[0]) is str

    def test_returns_none_when_provider_missing(self) -> None:
        identity = IdentityProfile(provider=None, subject="12345")
        assert identity.identity_key() is None

    def test_returns_none_when_subject_missing(self) -> None:
        identity = IdentityProfile(provider="github", subject=None)
        assert identity.identity_key() is None

    def test_returns_none_when_both_missing(self) -> None:
        identity = IdentityProfile()
        assert identity.identity_key() is None

    def test_empty_provider_treated_as_missing(self) -> None:
        identity = IdentityProfile(provider="", subject="12345")
        assert identity.identity_key() is None

    def test_empty_subject_treated_as_missing(self) -> None:
        identity = IdentityProfile(provider="github", subject="")
        assert identity.identity_key() is None


class TestIdentityProfileDomainOwningTenancies:
    def test_returns_empty_when_no_owning_tenancy(self) -> None:
        not_owning = TenancyContext(domain="example.com", owns_email_domain=False)
        identity = IdentityProfile(tenancies=(not_owning,))
        assert identity.domain_owning_tenancies() == ()

    def test_returns_empty_when_no_tenancies(self) -> None:
        identity = IdentityProfile(tenancies=())
        assert identity.domain_owning_tenancies() == ()

    def test_returns_every_owning_tenancy_in_order(self) -> None:
        first = TenancyContext(domain="a.example.com", owns_email_domain=True)
        second = TenancyContext(domain="b.example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(first, second))
        assert identity.domain_owning_tenancies() == (first, second)

    def test_returns_sole_owning_tenancy(self) -> None:
        owning = TenancyContext(domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.domain_owning_tenancies() == (owning,)

    def test_skips_non_owning_tenancies(self) -> None:
        not_owning = TenancyContext(domain="other.com", owns_email_domain=False)
        owning = TenancyContext(domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(not_owning, owning))
        assert identity.domain_owning_tenancies() == (owning,)

    def test_skips_owning_tenancy_with_no_domain(self) -> None:
        """An assertion that names no domain is unusable and must not qualify.

        Returning it would make this method truthy while ``owns_domain``
        answers ``False`` for every input, so a presence check would report
        domain ownership that nothing can actually gate on.
        """
        domainless = TenancyContext(id="t-1", domain=None, owns_email_domain=True)
        identity = IdentityProfile(tenancies=(domainless,))
        assert identity.domain_owning_tenancies() == ()

    def test_skips_owning_tenancy_with_blank_domain(self) -> None:
        blank = TenancyContext(id="t-1", domain="   ", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(blank,))
        assert identity.domain_owning_tenancies() == ()

    def test_agrees_with_owns_domain_on_what_qualifies(self) -> None:
        """Every returned tenancy must name a domain ``owns_domain`` accepts."""
        domainless = TenancyContext(id="t-1", domain=None, owns_email_domain=True)
        usable = TenancyContext(id="t-1", domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(domainless, usable))

        qualifying = identity.domain_owning_tenancies()

        assert bool(qualifying) is any(identity.owns_domain(t.domain or "") for t in identity.tenancies)
        assert all(t.domain is not None and identity.owns_domain(t.domain) for t in qualifying)


class TestIdentityProfileOwnsDomain:
    def test_blank_domain_never_matches(self) -> None:
        owning = TenancyContext(domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("") is False
        assert identity.owns_domain("   ") is False

    def test_blank_domain_does_not_match_blank_tenancy_domain(self) -> None:
        owning = TenancyContext(domain="", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("") is False

    def test_ignores_surrounding_whitespace_on_argument(self) -> None:
        owning = TenancyContext(domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("  example.com  ") is True

    def test_ignores_surrounding_whitespace_on_tenancy_domain(self) -> None:
        owning = TenancyContext(domain=" example.com ", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("example.com") is True

    def test_matches_case_insensitively(self) -> None:
        owning = TenancyContext(domain="Example.COM", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("eXaMpLe.com") is True

    def test_matches_non_first_domain_of_multi_domain_tenant(self) -> None:
        """A tenant asserting several domains must match on any of them, not just the first.

        Entra emits one tenancy per admin-verified domain with no ordering
        guarantee, so gating on a custom domain must not depend on where the
        directory happened to list it.
        """
        onmicrosoft = TenancyContext(id="t-1", domain="contoso.onmicrosoft.com", owns_email_domain=True)
        custom = TenancyContext(id="t-1", domain="contoso.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(onmicrosoft, custom))
        assert identity.owns_domain("contoso.com") is True
        assert identity.owns_domain("contoso.onmicrosoft.com") is True

    def test_returns_false_when_no_tenancies(self) -> None:
        identity = IdentityProfile(tenancies=())
        assert identity.owns_domain("example.com") is False

    def test_returns_false_when_tenancy_does_not_own_domain(self) -> None:
        not_owning = TenancyContext(domain="example.com", owns_email_domain=False)
        identity = IdentityProfile(tenancies=(not_owning,))
        assert identity.owns_domain("example.com") is False

    def test_returns_false_when_tenancy_domain_is_none(self) -> None:
        owning = TenancyContext(id="t-1", domain=None, owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("example.com") is False

    def test_returns_true_on_exact_match(self) -> None:
        owning = TenancyContext(domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("example.com") is True

    def test_unowned_domain_does_not_match(self) -> None:
        owning = TenancyContext(domain="example.com", owns_email_domain=True)
        identity = IdentityProfile(tenancies=(owning,))
        assert identity.owns_domain("other.com") is False

    def test_does_not_match_across_subdomain_boundary(self) -> None:
        """Ownership of a parent domain must not confer ownership of a subdomain, or vice versa."""
        parent = TenancyContext(domain="example.com", owns_email_domain=True)
        assert IdentityProfile(tenancies=(parent,)).owns_domain("corp.example.com") is False

        child = TenancyContext(domain="corp.example.com", owns_email_domain=True)
        assert IdentityProfile(tenancies=(child,)).owns_domain("example.com") is False


class TestIdentityProfile:
    def test_tenancies_defaults_to_empty_tuple(self) -> None:
        identity = IdentityProfile()
        assert identity.tenancies == ()

    def test_tenancies_accepts_multi_tenant_tuple(self) -> None:
        identity = IdentityProfile(
            tenancies=(
                TenancyContext(id="cloud-1", name="One"),
                TenancyContext(id="cloud-2", name="Two"),
            ),
        )
        assert len(identity.tenancies) == 2
        assert identity.tenancies[1].id == "cloud-2"

    def test_frozen(self) -> None:
        identity = IdentityProfile()
        with pytest.raises(ConfigurationError):
            identity.tenancies = (TenancyContext(id="T1"),)


class TestOAuthPendingState:
    def test_a_code_verifier_supplied_as_plain_text_is_refused(self) -> None:
        """The verifier proves possession at the token endpoint, so it is a credential under the rule."""
        with pytest.raises(ConfigurationError) as caught:
            OAuthPendingState(
                state="st",
                redirect_uri="https://app.example.com/cb",
                code_verifier="plain-text-verifier",  # ty: ignore[invalid-argument-type]
                openid_requested=False,
                created_at=0.0,
            )

        assert "plain-text-verifier" not in str(caught.value)
        assert "wrapped" in str(caught.value)

    def test_a_redirect_uri_carrying_a_credential_is_refused(self) -> None:
        """A pending state is persisted and replayed, so a credential in its URI outlives the request."""
        with pytest.raises(ConfigurationError, match="redirect_uri must not carry userinfo"):
            OAuthPendingState(
                state="random-state-token",
                redirect_uri="https://operator:" + "sesame@app.example.com/callback",
                openid_requested=False,
                created_at=1.0,
            )

    @pytest.mark.parametrize(
        "redirect_uri",
        [
            pytest.param("https://app.example.com/cb#section", id="a-named-fragment"),
            pytest.param("https://app.example.com/cb#", id="an-empty-fragment"),
        ],
    )
    def test_a_redirect_uri_carrying_a_fragment_is_refused(self, redirect_uri: str) -> None:
        """The code exchange sends this value again, so the rule on the authorization request is not enough."""
        with pytest.raises(ConfigurationError, match="redirect_uri must not contain a fragment"):
            OAuthPendingState(
                state="random-state-token",
                redirect_uri=redirect_uri,
                openid_requested=False,
                created_at=1.0,
            )

    @pytest.mark.parametrize(
        "redirect_uri",
        [
            pytest.param("https://app.example.com/cb#section", id="a-named-fragment"),
            pytest.param("https://app.example.com/cb#", id="an-empty-fragment"),
        ],
    )
    def test_a_restored_redirect_uri_carrying_a_fragment_is_refused(self, redirect_uri: str) -> None:
        """A store rebuilds this model from a record, so validation decides what a restore may carry."""
        record = {
            "state": "random-state-token",
            "redirect_uri": redirect_uri,
            "openid_requested": False,
            "created_at": 1.0,
        }

        with pytest.raises(ConfigurationError, match="redirect_uri must not contain a fragment"):
            OAuthPendingState.model_validate(record)

    def test_with_pkce(self) -> None:
        now = time.time()
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            code_verifier=SecretToken("verifier-abc"),
            openid_requested=False,
            created_at=now,
        )
        assert state.state == "random-state-token"
        assert state.code_verifier.get_secret_value() == "verifier-abc"
        assert state.created_at == now

    def test_without_pkce(self) -> None:
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            openid_requested=False,
            created_at=time.time(),
        )
        assert state.code_verifier is None

    def test_context_defaults_to_empty_dict(self) -> None:
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            openid_requested=False,
            created_at=time.time(),
        )
        assert state.context == {}

    def test_context_round_trips(self) -> None:
        meta = {"user_id": "U123", "tenant_id": "T456", "tool_name": "slack"}
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            openid_requested=False,
            created_at=time.time(),
            context=meta,
        )
        assert state.context == meta
        assert state.context["user_id"] == "U123"

    def test_context_isolated_from_caller_mutation(self) -> None:
        original = {"user_id": "U123"}
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            openid_requested=False,
            created_at=time.time(),
            context=original,
        )
        original["user_id"] = "mutated"
        assert state.context["user_id"] == "U123"

    def test_an_unknown_field_is_refused(self) -> None:
        """A pending state is persisted, so a field no attribute names is data this model cannot carry."""
        stored = {
            "state": "random-state-token",
            "redirect_uri": "https://app.example.com/callback",
            "created_at": 1.0,
            "metadata": {"tenant_id": "T456"},
        }
        with pytest.raises(ConfigurationError, match="metadata"):
            OAuthPendingState.model_validate(stored)

    def test_a_refused_unknown_field_does_not_repeat_its_value(self) -> None:
        stored = {
            "state": "random-state-token",
            "redirect_uri": "https://app.example.com/callback",
            "created_at": 1.0,
            "metadata": {"tenant_id": "T456"},
        }
        with pytest.raises(ConfigurationError) as refusal:
            OAuthPendingState.model_validate(stored)

        assert "T456" not in str(refusal.value)

    def test_frozen(self) -> None:
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            created_at=time.time(),
            openid_requested=False,
        )
        with pytest.raises(ConfigurationError):
            state.state = "other"

    @pytest.mark.parametrize(
        "nonce",
        [pytest.param(None, id="no nonce"), pytest.param("", id="a nonce stating nothing")],
    )
    def test_an_openid_request_that_states_no_nonce_is_refused(self, nonce: str | None) -> None:
        """A persisted state that lost its nonce would otherwise read as a request that asked for none."""
        with pytest.raises(ConfigurationError, match="nonce"):
            OAuthPendingState(
                state="random-state-token",
                redirect_uri="https://app.example.com/callback",
                created_at=1.0,
                nonce=nonce,
                openid_requested=True,
            )

    def test_a_nonce_without_an_openid_request_is_refused(self) -> None:
        with pytest.raises(ConfigurationError, match="nonce"):
            OAuthPendingState(
                state="random-state-token",
                redirect_uri="https://app.example.com/callback",
                created_at=1.0,
                nonce="sent-nonce",
                openid_requested=False,
            )

    def test_a_request_that_asked_for_no_openid_may_state_an_empty_nonce(self) -> None:
        """An empty nonce checks nothing, so it is no nonce, which is what this request recorded.

        NOTE: A store whose nonce column states no value as the empty string round-trips one, and
        refusing it would refuse a state that reads exactly as it was recorded.
        """
        state = OAuthPendingState(
            state="random-state-token",
            redirect_uri="https://app.example.com/callback",
            created_at=1.0,
            nonce="",
            openid_requested=False,
        )

        assert state.nonce == ""
        assert state.openid_requested is False

    def test_a_refused_nonce_is_not_repeated(self) -> None:
        with pytest.raises(ConfigurationError) as refusal:
            OAuthPendingState(
                state="random-state-token",
                redirect_uri="https://app.example.com/callback",
                created_at=1.0,
                nonce="sent-nonce",
                openid_requested=False,
            )

        assert "sent-nonce" not in str(refusal.value)

    def test_a_state_stating_no_openid_answer_is_refused(self) -> None:
        """A store returns every field, so a record missing this one states nothing about the nonce rule.

        NOTE: The record states no nonce either, which is the shape a default would read as a request that
        asked for no OpenID scope, leaving the rule off without saying so.
        """
        stored = {
            "state": "random-state-token",
            "redirect_uri": "https://app.example.com/callback",
            "created_at": 1.0,
        }
        with pytest.raises(ConfigurationError, match="openid_requested"):
            OAuthPendingState.model_validate(stored)


class TestBrowserBoundAuthorization:
    def test_a_browser_token_supplied_as_plain_text_is_refused(self) -> None:
        """Possession of the token is the whole binding check, so it is a credential under the rule."""
        with pytest.raises(ConfigurationError) as caught:
            BrowserBoundAuthorization(
                url="https://p.example.com/a",
                state="st",
                browser_token="plain-text-token",  # ty: ignore[invalid-argument-type]
            )

        assert "plain-text-token" not in str(caught.value)
        assert "wrapped" in str(caught.value)

    def test_a_wrapped_browser_token_reaches_the_model(self) -> None:
        authorization = BrowserBoundAuthorization(
            url="https://p.example.com/a", state="st", browser_token=SecretToken("bound-token")
        )

        assert authorization.browser_token.get_secret_value() == "bound-token"
        assert "bound-token" not in repr(authorization)

    def test_it_carries_the_url_the_state_and_the_browser_token(self) -> None:
        authorization = BrowserBoundAuthorization(
            url="https://provider.example.com/authorize?state=state-for-this-browser",
            state="state-for-this-browser",
            browser_token=SecretToken("browser-token-abc"),
        )
        assert authorization.url == "https://provider.example.com/authorize?state=state-for-this-browser"
        assert authorization.state == "state-for-this-browser"
        assert authorization.browser_token.get_secret_value() == "browser-token-abc"

    def test_it_states_no_pending_state(self) -> None:
        """The store holds the pending state, so the PKCE verifier never travels beside the browser token."""
        assert "pending_state" not in BrowserBoundAuthorization.model_fields

    def test_an_unknown_field_is_refused_without_repeating_the_browser_token(self) -> None:
        """This model carries the token an exchange authenticates a callback with, so a refusal states none of it."""
        with pytest.raises(ConfigurationError) as refusal:
            BrowserBoundAuthorization(
                url="https://provider.example.com/authorize",
                state="state-for-this-browser",
                browser_token="browser-token-abc",
                browser_id="browser-token-abc",
            )

        assert "browser-token-abc" not in str(refusal.value)

    def test_frozen(self) -> None:
        authorization = BrowserBoundAuthorization(
            url="https://provider.example.com/authorize",
            state="state-for-this-browser",
            browser_token=SecretToken("browser-token-abc"),
        )
        with pytest.raises(ConfigurationError):
            authorization.browser_token = SecretStr("another-browsers-token")


class TestWorkloadIssuer:
    def test_it_carries_the_issuer_and_discovers_the_key_set_by_default(self) -> None:
        issuer = WorkloadIssuer(issuer="https://token.actions.example.com")

        assert issuer.issuer == "https://token.actions.example.com"
        assert issuer.jwks_url is None
        assert issuer.allow_insecure_http_for == frozenset()

    def test_it_carries_a_stated_key_set(self) -> None:
        issuer = WorkloadIssuer(
            issuer="https://token.actions.example.com", jwks_url="https://token.actions.example.com/jwks"
        )

        assert issuer.jwks_url == "https://token.actions.example.com/jwks"

    def test_an_unknown_field_is_refused(self) -> None:
        with pytest.raises(ConfigurationError):
            WorkloadIssuer(issuer="https://token.actions.example.com", allow_insecure_http=True)

    def test_frozen(self) -> None:
        issuer = WorkloadIssuer(issuer="https://token.actions.example.com")

        with pytest.raises(ConfigurationError):
            issuer.issuer = "https://other.example.com"

    @pytest.mark.parametrize(
        ("field", "values"),
        [
            pytest.param("issuer", {"issuer": "http://token.actions.example.com"}, id="issuer"),
            pytest.param(
                "jwks_url",
                {"issuer": "https://token.actions.example.com", "jwks_url": "http://keys.example.com/jwks"},
                id="key set",
            ),
        ],
    )
    def test_a_url_on_the_network_must_state_its_transport(self, field: str, values: dict[str, str]) -> None:
        with pytest.raises(ConfigurationError, match=f"{field} must use https"):
            WorkloadIssuer(**values)

    def test_a_loopback_issuer_needs_no_waiver(self) -> None:
        """A request to the loopback interface reaches no network, so plain http states nothing about it."""
        issuer = WorkloadIssuer(issuer="http://localhost:8080")

        assert issuer.issuer == "http://localhost:8080"
        assert issuer.allow_insecure_http_for == frozenset()

    def test_a_waiver_accepts_plain_http_for_the_field_it_names(self) -> None:
        issuer = WorkloadIssuer.unsafe.allow_plain_http(UrlField.ISSUER, issuer="http://keycloak:8080")

        assert issuer.issuer == "http://keycloak:8080"
        assert issuer.allow_insecure_http_for == frozenset({UrlField.ISSUER})

    def test_a_waiver_reaches_no_field_it_does_not_name(self) -> None:
        with pytest.raises(ConfigurationError, match="jwks_url must use https"):
            WorkloadIssuer.unsafe.allow_plain_http(
                UrlField.ISSUER, issuer="http://keycloak:8080", jwks_url="http://keys.example.com/jwks"
            )

    def test_a_waiver_that_did_not_come_from_code_is_refused(self) -> None:
        """A waiver read back out of storage would carry one machine's exception to wherever the data went."""
        with pytest.raises(ConfigurationError, match="stated through unsafe.allow_plain_http"):
            WorkloadIssuer.model_validate(
                {"issuer": "http://keycloak:8080", "allow_insecure_http_for": frozenset({UrlField.ISSUER})}
            )

    def test_the_namespace_builds_a_workload_issuer(self) -> None:
        built = WorkloadIssuer.unsafe.allow_plain_http(UrlField.ISSUER, issuer="http://keycloak:8080")

        assert type(built) is WorkloadIssuer

    def test_an_issuer_carrying_a_credential_is_refused(self) -> None:
        with pytest.raises(ConfigurationError, match="issuer must not carry userinfo"):
            WorkloadIssuer(issuer="https://user:secret@token.actions.example.com")  # pragma: allowlist secret


class TestRequestLimits:
    def test_the_defaults_bound_a_connect_and_a_whole_request(self) -> None:
        limits = RequestLimits()

        assert limits.connect_seconds == 5.0
        assert limits.request_seconds == 10.0

    def test_a_connect_limit_the_request_limit_would_cancel_first_is_refused(self) -> None:
        """A connect limit longer than the whole-request limit can never elapse, so it states nothing."""
        with pytest.raises(ConfigurationError, match="connect_seconds must not exceed request_seconds"):
            RequestLimits(connect_seconds=10.0, request_seconds=5.0)

    def test_a_connect_limit_equal_to_the_request_limit_is_accepted(self) -> None:
        assert RequestLimits(connect_seconds=5.0, request_seconds=5.0).connect_seconds == 5.0

    @pytest.mark.parametrize("limit", ["connect_seconds", "request_seconds"])
    @pytest.mark.parametrize(
        "value",
        [0, -1.0, float("inf"), float("nan")],
        ids=["zero", "negative", "infinite", "not-a-number"],
    )
    def test_a_limit_that_waits_forever_or_refuses_every_request_is_refused(self, limit: str, value: float) -> None:
        """A limit a caller can turn off is a limit that is not there, which is what this rule exists to stop."""
        with pytest.raises(ConfigurationError, match=f"{limit} must be a positive finite number"):
            RequestLimits(**{limit: value, "connect_seconds": value if limit == "connect_seconds" else 0.01})

    def test_an_unknown_field_is_refused(self) -> None:
        """A caller writes this model, so a mistyped limit cannot be dropped and leave the default in force."""
        with pytest.raises(ConfigurationError):
            RequestLimits(read_seconds=1.0)

    def test_the_default_bounds_the_body_a_request_may_read(self) -> None:
        assert RequestLimits().max_body_bytes == 1_048_576

    @pytest.mark.parametrize(
        "value",
        [0, -1, float("inf"), float("nan"), 1.5],
        ids=["zero", "negative", "infinite", "not-a-number", "fractional"],
    )
    def test_a_body_cap_that_bounds_nothing_or_counts_no_whole_bytes_is_refused(self, value: float) -> None:
        """A cap a caller can turn off is a cap that is not there, and a part of a byte is not a count."""
        with pytest.raises(ConfigurationError):
            RequestLimits(max_body_bytes=value)

    def test_frozen(self) -> None:
        limits = RequestLimits()
        with pytest.raises(ConfigurationError):
            limits.request_seconds = 1.0


class TestProviderFactsAreDerived:
    """Test that a member states its facts once and a config does not restate them."""

    def test_a_named_provider_takes_its_facts_from_the_member(self) -> None:
        config = ProviderConfig(
            client_id="c",
            client_secret=SecretStr("s"),
            authorize_url="https://linear.app/oauth/authorize",
            token_url="https://api.linear.app/oauth/token",
            provider=Provider.LINEAR,
        )
        assert config.scope_separator == Provider.LINEAR.scope_separator
        assert config.disconnect_fully_revokes is Provider.LINEAR.disconnect_fully_revokes

    def test_a_config_with_no_provider_keeps_the_field_defaults(self) -> None:
        config = ProviderConfig(
            client_id="c",
            client_secret=SecretStr("s"),
            authorize_url="https://idp.example.com/authorize",
            token_url="https://idp.example.com/token",
        )
        assert config.scope_separator == " "
        assert config.disconnect_fully_revokes is False

    @pytest.mark.parametrize(
        ("field", "value"),
        [("scope_separator", " "), ("disconnect_fully_revokes", True)],
    )
    def test_a_value_that_contradicts_the_member_is_still_refused(self, field: str, value: object) -> None:
        with pytest.raises(ConfigurationError, match="Linear"):
            ProviderConfig(
                client_id="c",
                client_secret=SecretStr("s"),
                authorize_url="https://linear.app/oauth/authorize",
                token_url="https://api.linear.app/oauth/token",
                provider=Provider.LINEAR,
                **{field: value},
            )

    def test_a_value_that_agrees_with_the_member_is_accepted(self) -> None:
        config = ProviderConfig(
            client_id="c",
            client_secret=SecretStr("s"),
            authorize_url="https://linear.app/oauth/authorize",
            token_url="https://api.linear.app/oauth/token",
            provider=Provider.LINEAR,
            scope_separator=",",
        )
        assert config.scope_separator == ","

    def test_no_preset_restates_a_fact_the_member_states(self) -> None:
        """A preset names its member, so restating a fact would be a second statement of it."""
        restated = [
            f"{path.name}:{number}"
            for path in (Path(providers.__file__).parent).glob("*.py")
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
            if ("scope_separator=Provider." in line or "disconnect_fully_revokes=Provider." in line)
        ]
        assert restated == []


class TestScopeSeparator:
    """Test that a config refuses an empty separator and that no provider member states one."""

    def test_an_empty_separator_is_refused(self) -> None:
        with pytest.raises(ConfigurationError, match="scope_separator must not be empty"):
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr("csec"),  # pragma: allowlist secret
                authorize_url="https://idp.example.com/authorize",
                token_url="https://idp.example.com/token",
                scope_separator="",
            )

    def test_every_provider_member_states_a_usable_separator(self) -> None:
        assert [member.name for member in Provider if not member.scope_separator] == []


class TestAClientSecretStatesAString:
    """Test the rule that decides what counts as no client secret.

    A client secret is the string it holds, so a wrapper holding nothing states no secret, and the
    presence rule that follows reads an absence rather than a credential it cannot send.
    """

    @staticmethod
    def _config(**values: object) -> ProviderConfig:
        return ProviderConfig(
            client_id="c",
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            **values,  # ty: ignore[invalid-argument-type]
        )

    def test_a_wrapper_holding_nothing_states_no_secret_on_a_hand_built_config(self) -> None:
        with pytest.raises(ConfigurationError, match="client_secret is required"):
            self._config(client_secret=SecretStr(None))  # ty: ignore[invalid-argument-type]

    def test_a_wrapper_holding_nothing_states_no_secret_through_a_preset(self) -> None:
        """A preset wraps whatever it is passed, so the rule has to hold for the wrapper it builds."""
        from apron_auth.providers.github import preset

        with pytest.raises(ConfigurationError, match="client_secret is required"):
            preset(client_id="c", client_secret=None, scopes=["read:user"])  # ty: ignore[invalid-argument-type]

    def test_a_wrapper_holding_nothing_builds_a_public_client(self) -> None:
        config = self._config(
            client_secret=SecretStr(None),  # ty: ignore[invalid-argument-type]
            token_endpoint_auth_method="none",
        )
        assert config.client_secret is None

    def test_an_empty_secret_states_no_secret_on_a_hand_built_config(self) -> None:
        config = self._config(client_secret=SecretStr(""), token_endpoint_auth_method="none")
        assert config.client_secret is None

    def test_an_empty_secret_cannot_authenticate_a_confidential_client(self) -> None:
        with pytest.raises(ConfigurationError, match="client_secret is required"):
            self._config(client_secret=SecretStr(""))

    def test_a_blank_secret_states_no_secret(self) -> None:
        """A string with no non-blank character authenticates no client, as an empty one does."""
        config = self._config(client_secret=SecretStr("   "), token_endpoint_auth_method="none")
        assert config.client_secret is None

    def test_a_blank_secret_cannot_authenticate_a_confidential_client(self) -> None:
        with pytest.raises(ConfigurationError, match="client_secret is required"):
            self._config(client_secret=SecretStr("   "))

    @pytest.mark.parametrize("secret", [b"", b"   ", SecretStr(b"   ")])  # ty: ignore[invalid-argument-type]
    def test_a_secret_the_field_converts_to_a_blank_string_states_no_secret(self, secret: object) -> None:
        """The field converts bytes to text, so presence is decided on what it settled on."""
        with pytest.raises(ConfigurationError, match="client_secret is required"):
            self._config(client_secret=secret)

    def test_a_registration_reads_a_converted_blank_secret_as_a_public_client(self) -> None:
        registration = ClientRegistration(client_id="c", client_secret=b"   ")  # ty: ignore[invalid-argument-type]
        assert registration.client_secret is None

    def test_a_secret_stated_as_bytes_is_refused_for_arriving_unwrapped(self) -> None:
        """Bytes state a secret the field would read as text, so they arrive unwrapped like a string."""
        with pytest.raises(ConfigurationError, match="wrapped"):
            self._config(client_secret=b"kept-secret")  # ty: ignore[invalid-argument-type]

    def test_a_wrapper_holding_a_value_that_is_no_string_is_refused(self) -> None:
        with pytest.raises(ConfigurationError):
            self._config(client_secret=SecretStr(1234))  # ty: ignore[invalid-argument-type]

    def test_a_refusal_states_no_secret(self) -> None:
        """The refusal reaches a caller's error reporter, so it must not carry what it refused."""
        with pytest.raises(ConfigurationError) as refusal:
            self._config(client_secret=SecretStr(["s3cr3t-rejected-value"]))  # ty: ignore[invalid-argument-type]

        assert "s3cr3t-rejected-value" not in str(refusal.value)

    def test_a_registration_reads_an_empty_secret_as_a_public_client(self) -> None:
        registration = ClientRegistration.model_validate({"client_id": "c", "client_secret": ""})
        assert registration.client_secret is None

    def test_a_registration_reads_a_wrapper_holding_nothing_as_a_public_client(self) -> None:
        registration = ClientRegistration(client_id="c", client_secret=SecretStr(None))  # ty: ignore[invalid-argument-type]
        assert registration.client_secret is None

    def test_a_secret_that_states_a_string_is_kept(self) -> None:
        config = self._config(client_secret=SecretStr("kept-secret"))  # pragma: allowlist secret
        assert config.client_secret is not None
        assert config.client_secret.get_secret_value() == "kept-secret"
