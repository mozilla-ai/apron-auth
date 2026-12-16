from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import itertools
import json
import math
import time
from collections.abc import AsyncIterator, Coroutine
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from pydantic import SecretStr
from pytest_httpx import HTTPXMock
from support import FailingByteStream, LazyBodyTransport

from apron_auth._clock import CLOCK_SKEW_SECONDS
from apron_auth.client import (
    _TOKEN_SET_NUMBERS,
    _TOKEN_SET_STRINGS,
    _USER_TOKEN_STRINGS,
    OAuthClient,
    StoredStateClient,
    _expires_at,
    _state_for_browser_token,
)
from apron_auth.errors import (
    AuthorizationResponseError,
    ConfigurationError,
    FailureKind,
    IdentityFetchError,
    IdentityNotSupportedError,
    IdentityScopeNotGrantedError,
    IdTokenValidationError,
    IssuerValidationError,
    NonceValidationError,
    RevocationError,
    StateError,
    TokenExchangeError,
    TokenRefreshError,
)
from apron_auth.models import (
    AuthorizationCallback,
    BrowserBoundAuthorization,
    FreshTokenSet,
    IdentityMaterial,
    IdentityProfile,
    OAuthPendingState,
    Provider,
    ProviderConfig,
    RequestLimits,
    SecretToken,
    TenancyContext,
    TokenSet,
    UserToken,
)
from apron_auth.pkce import generate_code_challenge
from apron_auth.stores import MemoryStateStore

# The browser token these tests present at a stored-state exchange.
_BROWSER_TOKEN = SecretToken("browser-token-for-these-tests")

# The fixed wall-clock reading, in epoch seconds, that the pending state age tests pin the client to.
_NOW = 1_700_000_000.0

# The state the pending states and callbacks of these tests carry. A stored-state flow derives it from
# the browser token, so one value serves both clients.
_STATE = _state_for_browser_token(_BROWSER_TOKEN)


def _make_config(**overrides: object) -> ProviderConfig:
    defaults = {
        "client_id": "test-client",
        "client_secret": SecretStr("test-secret"),
        "authorize_url": "https://provider.example.com/authorize",
        "token_url": "https://provider.example.com/token",
        "scopes": ["openid", "email"],
    }
    defaults.update(overrides)
    return ProviderConfig(**defaults)


def _make_unvalidated_config(**overrides: object) -> ProviderConfig:
    """Return a config built without validation, for a value the validators refuse."""
    defaults: dict[str, object] = {
        "client_id": "test-client",
        "client_secret": SecretStr("test-secret"),
        "authorize_url": "https://provider.example.com/authorize",
        "token_url": "https://provider.example.com/token",
        "scopes": ["openid", "email"],
        "scope_separator": " ",
        "extra_params": {},
        "resource": None,
        "use_pkce": True,
        "redirect_uri": None,
        "allow_insecure_http_for": frozenset(),
    }
    defaults.update(overrides)
    return ProviderConfig.model_construct(**defaults)


def _make_oauth_config(**overrides: object) -> ProviderConfig:
    """Return a config whose authorization request asks for no ``openid`` scope, so no nonce is checked."""
    return _make_config(scopes=["email"], **overrides)


def _callback(**overrides: object) -> AuthorizationCallback:
    defaults = {"code": SecretToken("auth-code-123"), "state": _STATE}
    defaults.update(overrides)
    return AuthorizationCallback(**defaults)  # ty: ignore[invalid-argument-type]


def _pending_state(**overrides: object) -> OAuthPendingState:
    defaults = {
        "state": _STATE,
        "redirect_uri": "https://app.example.com/callback",
        "created_at": time.time(),
    }
    defaults.update(overrides)
    defaults.setdefault("openid_requested", bool(defaults.get("nonce")))
    return OAuthPendingState(**defaults)


def _freeze_client_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin every clock an exchange reads to ``_NOW``, including the one the pending-age rule reads.

    NOTE: The stub exposes only ``time.time``, so any other clock either module reads raises in the test.
    """
    monkeypatch.setattr("apron_auth.client.time", SimpleNamespace(time=lambda: _NOW))
    monkeypatch.setattr("apron_auth._clock.time", SimpleNamespace(time=lambda: _NOW))


def _id_token(claims: object) -> str:
    """Return a compact token carrying ``claims``, with a signature nothing here checks.

    ``bytes`` are taken as the payload written out, so a test can state JSON text the encoder would not produce.
    """
    payload = claims if isinstance(claims, bytes) else json.dumps(claims).encode()
    segments = [json.dumps({"alg": "RS256"}).encode(), payload]
    encoded = [base64.urlsafe_b64encode(segment).rstrip(b"=").decode() for segment in segments]
    return ".".join([*encoded, "c2ln"])


def _openid_claims(**claims: object) -> dict[str, object]:
    """Return ID token claims issued to the test client and still valid, with ``claims`` on top."""
    return {"sub": "u-1", "aud": "test-client", "exp": int(time.time()) + 300, **claims}


class TestClientConstruction:
    def test_an_optional_collaborator_cannot_be_passed_positionally(self):
        with pytest.raises(TypeError):
            OAuthClient(_make_config(), None)


class TestTheExchangeShapeIsPerClient:
    async def test_a_caller_kept_client_refuses_an_exchange_without_the_pending_state(self):
        client = OAuthClient(_make_config())
        with pytest.raises(TypeError):
            await client.exchange_code(_callback())

    async def test_a_caller_kept_client_refuses_an_absent_pending_state_in_domain_terms(self):
        client = OAuthClient(_make_config())
        session: dict[str, object] = {}
        with pytest.raises(ConfigurationError):
            await client.exchange_code(_callback(), pending_state=session.get("pending"))

    async def test_a_stored_state_client_refuses_an_exchange_given_a_pending_state(self):
        client = StoredStateClient(_make_config(), AsyncMock())
        with pytest.raises(TypeError):
            await client.exchange_code(_callback(), pending_state=_pending_state())

    async def test_a_stored_state_client_takes_its_store_positionally(self):
        store = AsyncMock()
        store.save = AsyncMock()
        client = StoredStateClient(_make_config(), store)
        await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        store.save.assert_awaited_once()


class TestTheStoredStateFlowIsBoundToItsBrowser:
    async def test_the_state_the_request_sends_is_derived_from_the_browser_token(self):
        client = StoredStateClient(_make_config(), MemoryStateStore())

        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        derived = hashlib.sha256(authorization.browser_token.get_secret_value().encode()).hexdigest()
        assert authorization.state == derived
        assert parse_qs(urlparse(authorization.url).query)["state"] == [derived]

    async def test_the_browser_token_is_not_in_the_authorization_url(self):
        """The provider and anything logging the redirect see the state, so the token must not travel in it."""
        client = StoredStateClient(_make_config(), MemoryStateStore())

        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        assert authorization.browser_token.get_secret_value() not in authorization.url

    async def test_the_minted_token_states_nothing_as_text(self):
        """A caller setting the cookie without unwrapping would write a mask for every browser.

        Nothing but this library reads that cookie, so the mistake would surface only as a callback
        refused for its binding, which names neither the cookie nor the value in it.
        """
        client = StoredStateClient(_make_config(), MemoryStateStore())

        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        with pytest.raises(TypeError, match="states nothing as text"):
            str(authorization.browser_token)

    async def test_each_request_is_bound_to_a_browser_of_its_own(self):
        client = StoredStateClient(_make_config(), MemoryStateStore())

        first = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        second = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        assert first.browser_token != second.browser_token
        assert first.state != second.state

    async def test_another_browsers_token_redeems_nothing(self, httpx_mock: HTTPXMock):
        """A callback mailed to another browser is refused, and the flow it belongs to is left live."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        started_elsewhere = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        another_browser = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        with pytest.raises(StateError):
            await client.exchange_code(
                _callback(state=started_elsewhere.state),
                browser_token=another_browser.browser_token,
            )

        assert httpx_mock.get_requests() == []
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-token-abc", "token_type": "Bearer"},
        )
        tokens = await client.exchange_code(
            _callback(state=started_elsewhere.state),
            browser_token=started_elsewhere.browser_token,
        )
        assert tokens.access_token.get_secret_value() == "access-token-abc"

    async def test_the_token_of_its_own_flow_completes_it(self, httpx_mock: HTTPXMock):
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-token-abc", "token_type": "Bearer"},
        )

        tokens = await client.exchange_code(
            _callback(state=authorization.state), browser_token=authorization.browser_token
        )

        assert tokens.access_token.get_secret_value() == "access-token-abc"

    async def test_a_callback_presenting_no_browser_token_is_refused(self, httpx_mock: HTTPXMock):
        """A cookie that is not there is the usual way to reach the exchange with no token at all."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        cookies: dict[str, str] = {}

        with pytest.raises(StateError):
            await client.exchange_code(
                _callback(state=authorization.state),
                browser_token=cookies.get("browser_token"),
            )

        assert httpx_mock.get_requests() == []
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-token-abc", "token_type": "Bearer"},
        )
        tokens = await client.exchange_code(
            _callback(state=authorization.state), browser_token=authorization.browser_token
        )
        assert tokens.access_token.get_secret_value() == "access-token-abc"

    async def test_a_refused_response_is_reported_as_one_whatever_the_browser_presents(self, httpx_mock: HTTPXMock):
        """The response states no code to redeem, so that is the refusal, cookie or no cookie."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        with pytest.raises(AuthorizationResponseError):
            await client.exchange_code(AuthorizationCallback(error="access_denied"), browser_token=None)

        assert httpx_mock.get_requests() == []

    async def test_the_authorization_request_shape_is_per_client(self):
        stored = StoredStateClient(_make_config(), MemoryStateStore())
        caller_kept = OAuthClient(_make_config())

        bound = await stored.get_authorization_url(redirect_uri="https://app.example.com/callback")
        url, pending_state = await caller_kept.get_authorization_url(redirect_uri="https://app.example.com/callback")

        assert isinstance(bound, BrowserBoundAuthorization)
        assert isinstance(url, str)
        assert isinstance(pending_state, OAuthPendingState)

    async def test_the_exchange_refuses_to_run_without_a_browser_token(self):
        client = StoredStateClient(_make_config(), AsyncMock())

        with pytest.raises(TypeError, match="browser_token"):
            await client.exchange_code(_callback())

    async def test_a_missing_token_is_refused_in_the_same_words_as_a_wrong_one(self):
        """Wording that told the two apart would state whether a cookie reached the exchange."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        another_browser = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        with pytest.raises(StateError) as presented_none:
            await client.exchange_code(_callback(state=authorization.state), browser_token=None)
        with pytest.raises(StateError) as presented_another:
            await client.exchange_code(
                _callback(state=authorization.state), browser_token=another_browser.browser_token
            )

        assert str(presented_none.value) == str(presented_another.value)

    @pytest.mark.parametrize("stated", ["", "   "])
    async def test_a_blank_token_supplied_as_plain_text_is_refused(self, stated: str) -> None:
        """A parameter converts nothing, so a blank string is a type error rather than an empty token."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        with pytest.raises(ConfigurationError, match="wrapped"):
            await client.exchange_code(_callback(state=authorization.state), browser_token=stated)  # ty: ignore[invalid-argument-type]

    async def test_an_empty_token_redeems_nothing(self, httpx_mock: HTTPXMock):
        """A cookie cleared rather than dropped reaches the exchange as an empty string, not as None."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")

        with pytest.raises(StateError):
            await client.exchange_code(_callback(state=authorization.state), browser_token=SecretToken(""))

        assert httpx_mock.get_requests() == []
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-token-abc", "token_type": "Bearer"},
        )
        tokens = await client.exchange_code(
            _callback(state=authorization.state), browser_token=authorization.browser_token
        )
        assert tokens.access_token.get_secret_value() == "access-token-abc"

    async def test_a_browser_token_supplied_as_plain_text_is_refused(self, httpx_mock: HTTPXMock) -> None:
        """A plain string is a frame local for the whole call, so it is refused before the store is read."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        presented = authorization.browser_token.get_secret_value()

        with pytest.raises(ConfigurationError, match="wrapped") as caught:
            await client.exchange_code(_callback(state=authorization.state), browser_token=presented)  # ty: ignore[invalid-argument-type]

        assert presented not in str(caught.value)
        assert httpx_mock.get_requests() == []

    async def test_the_token_check_compares_in_constant_time(self, monkeypatch: pytest.MonkeyPatch):
        """An equality check returns as soon as two values differ, which states where they first differ."""
        client = StoredStateClient(_make_oauth_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        another_browser = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        compared: list[bytes] = []
        compare_digest = hmac.compare_digest

        def _recording_compare_digest(given: bytes, expected: bytes) -> bool:
            compared.append(given)
            return compare_digest(given, expected)

        monkeypatch.setattr(hmac, "compare_digest", _recording_compare_digest)

        with pytest.raises(StateError):
            await client.exchange_code(
                _callback(state=authorization.state), browser_token=another_browser.browser_token
            )

        assert authorization.state.encode() in compared


class TestGetAuthorizationUrl:
    async def test_returns_url_and_pending_state(self):
        config = _make_config()
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        assert url.startswith("https://provider.example.com/authorize?")
        assert isinstance(pending_state, OAuthPendingState)
        assert pending_state.redirect_uri == "https://app.example.com/callback"

    async def test_url_contains_required_params(self):
        config = _make_config()
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["client_id"] == ["test-client"]
        assert params["response_type"] == ["code"]
        assert params["redirect_uri"] == ["https://app.example.com/callback"]
        assert params["scope"] == ["openid email"]
        assert "state" in params

    async def test_pkce_included_when_enabled(self):
        config = _make_config(use_pkce=True)
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["code_challenge_method"] == ["S256"]
        assert "code_challenge" in params
        assert pending_state.code_verifier is not None

    async def test_pkce_excluded_when_disabled(self):
        config = _make_config(use_pkce=False)
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert "code_challenge" not in params
        assert pending_state.code_verifier is None

    async def test_extra_params_included(self):
        config = _make_config(extra_params={"access_type": "offline", "prompt": "consent"})
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["access_type"] == ["offline"]
        assert params["prompt"] == ["consent"]

    async def test_resource_included_when_set(self) -> None:
        config = _make_config(resource="https://mcp.example.com/")
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["resource"] == ["https://mcp.example.com/"]

    async def test_resource_absent_when_unset(self) -> None:
        config = _make_config()
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert "resource" not in params

    async def test_resource_not_overridden_by_extra_params(self) -> None:
        """The resource wins even for a config that was built without validation."""
        config = _make_config(resource="https://mcp.example.com/").model_copy(
            update={"extra_params": {"resource": "https://attacker.example.com/"}}
        )
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["resource"] == ["https://mcp.example.com/"]

    async def test_scope_separator_applied(self):
        config = _make_config(scopes=["read", "write"], scope_separator=",")
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["scope"] == ["read,write"]

    async def test_redirect_uri_from_config(self):
        config = _make_config(redirect_uri="https://app.example.com/default-callback")
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url()
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["redirect_uri"] == ["https://app.example.com/default-callback"]
        assert pending_state.redirect_uri == "https://app.example.com/default-callback"

    async def test_method_redirect_uri_overrides_config(self):
        config = _make_config(redirect_uri="https://app.example.com/default")
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url(
            redirect_uri="https://app.example.com/override",
        )
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        assert params["redirect_uri"] == ["https://app.example.com/override"]
        assert pending_state.redirect_uri == "https://app.example.com/override"

    async def test_no_redirect_uri_raises(self):
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(ConfigurationError, match="redirect_uri"):
            await client.get_authorization_url()

    async def test_state_store_save_called(self):
        config = _make_config()
        store = AsyncMock()
        store.save = AsyncMock()
        client = StoredStateClient(config=config, state_store=store)
        authorization = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        store.save.assert_awaited_once()
        saved_state = store.save.call_args[0][0]
        assert saved_state.state == authorization.state

    async def test_context_defaults_to_empty(self):
        config = _make_config()
        client = OAuthClient(config=config)
        _, pending_state = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
        )
        assert pending_state.context == {}

    async def test_context_attached_to_pending_state(self):
        config = _make_config()
        client = OAuthClient(config=config)
        meta = {"user_id": "U123", "tenant_id": "T456"}
        _, pending_state = await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
            context=meta,
        )
        assert pending_state.context == meta

    async def test_context_saved_to_state_store(self):
        config = _make_config()
        store = AsyncMock()
        store.save = AsyncMock()
        client = StoredStateClient(config=config, state_store=store)
        meta = {"user_id": "U123"}
        await client.get_authorization_url(
            redirect_uri="https://app.example.com/callback",
            context=meta,
        )
        saved_state = store.save.call_args[0][0]
        assert saved_state.context == meta

    async def test_state_is_unique_per_call(self):
        config = _make_config()
        client = OAuthClient(config=config)
        _, s1 = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        _, s2 = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        assert s1.state != s2.state

    async def test_nonce_sent_when_scopes_include_openid(self) -> None:
        client = OAuthClient(config=_make_config(scopes=["email", "openid"]))
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert pending_state.nonce
        assert params["nonce"] == [pending_state.nonce]

    async def test_nonce_absent_without_openid_scope(self) -> None:
        client = OAuthClient(config=_make_config(scopes=["email"]))
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert "nonce" not in params
        assert pending_state.nonce is None

    async def test_nonce_not_overridden_by_extra_params(self) -> None:
        """The nonce wins even for a config that was built without validation."""
        config = _make_config().model_copy(update={"extra_params": {"nonce": "chosen-nonce"}})
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert pending_state.nonce != "chosen-nonce"
        assert params["nonce"] == [pending_state.nonce]

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("client_id", "test-client"),
            ("code_challenge_method", "S256"),
            ("redirect_uri", "https://app.example.com/callback"),
            ("response_type", "code"),
        ],
    )
    async def test_client_parameters_not_overridden_by_extra_params(self, name: str, expected: str) -> None:
        """The parameters the client sets win even for a config that was built without validation."""
        config = _make_config().model_copy(update={"extra_params": {name: "chosen-value"}})
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert params[name] == [expected]

    async def test_session_binding_parameters_not_overridden_by_extra_params(self) -> None:
        """The state and the PKCE challenge come from the pending state, not from the config."""
        config = _make_config().model_copy(update={"extra_params": {"state": "chosen", "code_challenge": "chosen"}})
        client = OAuthClient(config=config)
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert pending_state.code_verifier is not None
        assert params["state"] == [pending_state.state]
        assert params["code_challenge"] == [generate_code_challenge(pending_state.code_verifier)]

    @pytest.mark.parametrize("name", ["request", "request_uri", "resource"])
    async def test_reserved_parameters_the_client_does_not_set_are_dropped(self, name: str) -> None:
        """A reserved parameter the client has no value for is dropped, not sent from the config."""
        config = _make_config().model_copy(update={"extra_params": {name: "chosen-value"}})
        client = OAuthClient(config=config)
        url, _ = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        assert name not in parse_qs(urlparse(url).query)

    async def test_reserved_parameters_are_dropped_from_the_authorize_url_query(self) -> None:
        """A validated config holds no such parameter, so the drop protects a config built without validation."""
        authorize_url = "https://provider.example.com/authorize?state=chosen-value&request_uri=chosen-value"
        client = OAuthClient(config=_make_unvalidated_config(authorize_url=authorize_url))
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert params["state"] == [pending_state.state]
        assert "request_uri" not in params

    async def test_nonce_not_overridden_by_authorize_url_query(self) -> None:
        client = OAuthClient(
            config=_make_unvalidated_config(
                scopes=["openid", "email"], authorize_url="https://provider.example.com/authorize?nonce=fixed"
            )
        )
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert params["nonce"] == [pending_state.nonce]

    @pytest.mark.parametrize(
        ("overrides", "sends_nonce"),
        [
            ({"scopes": [], "extra_params": {"scope": "openid email"}}, True),
            ({"scopes": [], "scope_separator": ",", "extra_params": {"scope": "openid,email"}}, True),
            ({"scopes": [], "scope_separator": ",", "extra_params": {"scope": "openid profile"}}, True),
            ({"scopes": [], "extra_params": {"scope": "openid,email"}}, True),
            ({"scopes": ["openid", "email"], "scope_separator": ", "}, True),
            ({"scopes": [], "authorize_url": "https://provider.example.com/authorize?scope=openid"}, True),
            ({"scopes": ["openid"], "extra_params": {"scope": "email"}}, False),
            ({"scopes": ["openidish"]}, False),
        ],
        ids=[
            "extra-params",
            "extra-params-comma",
            "space-delimited",
            "comma-with-space-separator",
            "separator-with-space",
            "authorize-url-query",
            "overridden",
            "lookalike",
        ],
    )
    async def test_nonce_follows_the_scope_the_request_sends(
        self, overrides: dict[str, object], sends_nonce: bool
    ) -> None:
        client = OAuthClient(config=_make_config(**overrides))
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert ("nonce" in params) is sends_nonce
        assert (pending_state.nonce is not None) is sends_nonce
        assert pending_state.openid_requested is sends_nonce

    async def test_repeated_authorize_url_scope_is_kept(self) -> None:
        url_with_scopes = "https://provider.example.com/authorize?scope=openid&scope=email"
        client = OAuthClient(config=_make_config(scopes=[], authorize_url=url_with_scopes))
        url, pending_state = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        params = parse_qs(urlparse(url).query)
        assert params["scope"] == ["openid", "email"]
        assert params["nonce"] == [pending_state.nonce]

    async def test_nonce_is_unique_per_call(self) -> None:
        client = OAuthClient(config=_make_config())
        _, s1 = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        _, s2 = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        assert s1.nonce != s2.nonce

    async def test_nonce_saved_to_state_store(self) -> None:
        store = AsyncMock()
        store.save = AsyncMock()
        client = StoredStateClient(config=_make_config(), state_store=store)
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/callback")
        saved_state = store.save.call_args[0][0]
        assert saved_state.nonce == parse_qs(urlparse(authorization.url).query)["nonce"][0]


class TestExchangeCode:
    async def test_exchange_with_a_caller_kept_pending_state(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-abc",
                "token_type": "Bearer",
                "refresh_token": "refresh-xyz",
                "expires_in": 3600,
                "scope": "openid email",
            },
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert isinstance(tokens, TokenSet)
        assert tokens.access_token.get_secret_value() == "access-abc"
        assert tokens.refresh_token.get_secret_value() == "refresh-xyz"
        assert tokens.expires_in == 3600
        assert tokens.expires_at is not None
        assert tokens.scope == "openid email"

    async def test_exchange_with_pkce(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        await client.exchange_code(
            _callback(),
            pending_state=_pending_state(code_verifier=SecretToken("test-verifier")),
        )
        request = httpx_mock.get_request()
        assert b"code_verifier=test-verifier" in request.content

    async def test_exchange_includes_resource_when_set(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(resource="https://mcp.example.com/")
        client = OAuthClient(config=config)
        await client.exchange_code(_callback(), pending_state=_pending_state())
        request = httpx_mock.get_request()
        body = parse_qs(request.content.decode())
        assert body["resource"] == ["https://mcp.example.com/"]

    async def test_exchange_omits_resource_when_unset(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        await client.exchange_code(_callback(), pending_state=_pending_state())
        request = httpx_mock.get_request()
        assert b"resource" not in request.content

    async def test_exchange_with_state_store(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        pending = OAuthPendingState(
            state=_STATE,
            redirect_uri="https://app.example.com/callback",
            code_verifier=SecretToken("stored-verifier"),
            openid_requested=False,
            created_at=time.time(),
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=pending)
        config = _make_oauth_config()
        client = StoredStateClient(config=config, state_store=store)
        tokens = await client.exchange_code(
            AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE), browser_token=_BROWSER_TOKEN
        )
        store.consume.assert_awaited_once_with(_STATE)
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_auto_consume_preserves_context(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        pending = OAuthPendingState(
            state=_STATE,
            redirect_uri="https://app.example.com/callback",
            code_verifier=SecretToken("stored-verifier"),
            openid_requested=False,
            created_at=time.time(),
            context={"user_id": "U123", "tenant_id": "T456"},
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=pending)
        config = _make_oauth_config()
        client = StoredStateClient(config=config, state_store=store)
        tokens = await client.exchange_code(
            AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE), browser_token=_BROWSER_TOKEN
        )
        assert tokens.context == {"user_id": "U123", "tenant_id": "T456"}

    async def test_exchange_auto_consume_empty_context(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        pending = OAuthPendingState(
            state=_STATE,
            redirect_uri="https://app.example.com/callback",
            openid_requested=False,
            created_at=time.time(),
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=pending)
        config = _make_oauth_config()
        client = StoredStateClient(config=config, state_store=store)
        tokens = await client.exchange_code(
            AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE), browser_token=_BROWSER_TOKEN
        )
        assert tokens.context == {}

    async def test_exchange_pending_state_without_context_has_empty_context(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert tokens.context == {}

    async def test_exchange_pending_state_context_is_carried_onto_the_token_set(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_oauth_config())
        tokens = await client.exchange_code(
            _callback(),
            pending_state=_pending_state(context={"user_id": "U123"}),
        )
        assert tokens.context == {"user_id": "U123"}

    async def test_exchange_sends_the_pending_state_redirect_uri_and_verifier(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_oauth_config())
        await client.exchange_code(
            _callback(),
            pending_state=_pending_state(
                redirect_uri="https://app.example.com/other", code_verifier=SecretToken("verifier")
            ),
        )
        body = parse_qs(httpx_mock.get_request().content.decode())
        assert body["redirect_uri"] == ["https://app.example.com/other"]
        assert body["code_verifier"] == ["verifier"]

    async def test_exchange_leaves_out_an_empty_redirect_uri(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_oauth_config())
        await client.exchange_code(
            _callback(),
            pending_state=_pending_state(redirect_uri=""),
        )
        assert "redirect_uri" not in parse_qs(httpx_mock.get_request().content.decode(), keep_blank_values=True)

    async def test_exchange_sends_the_stored_redirect_uri_and_verifier(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(code_verifier=SecretToken("stored-verifier")))
        client = StoredStateClient(config=_make_oauth_config(), state_store=store)
        await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)
        body = parse_qs(httpx_mock.get_request().content.decode())
        assert body["redirect_uri"] == ["https://app.example.com/callback"]
        assert body["code_verifier"] == ["stored-verifier"]

    async def test_exchange_state_not_matching_pending_state_raises(self, httpx_mock: HTTPXMock) -> None:
        client = OAuthClient(config=_make_config())
        with pytest.raises(StateError):
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("auth-code-123"), state="forged-state"),
                pending_state=_pending_state(),
            )
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize("state", ["pénding-state", "pending-state\ud800"], ids=["non-ascii", "lone-surrogate"])
    async def test_exchange_unicode_state_mismatch_raises_state_error(self, httpx_mock: HTTPXMock, state: str) -> None:
        client = OAuthClient(config=_make_config())
        with pytest.raises(StateError):
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("auth-code-123"), state=state), pending_state=_pending_state()
            )
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_a_stored_pending_state_for_another_state(self, httpx_mock: HTTPXMock) -> None:
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(state="other-state"))
        client = StoredStateClient(config=_make_config(), state_store=store)
        with pytest.raises(StateError):
            await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize("state", [None, ""], ids=["absent", "empty"])
    async def test_exchange_callback_without_state_raises_state_error(
        self, httpx_mock: HTTPXMock, state: str | None
    ) -> None:
        client = OAuthClient(config=_make_config())
        with pytest.raises(StateError):
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("auth-code-123"), state=state), pending_state=_pending_state()
            )  # type: ignore[arg-type]
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize("state", [None, ""], ids=["absent", "empty"])
    async def test_exchange_callback_without_state_does_not_touch_the_store(
        self, httpx_mock: HTTPXMock, state: str | None
    ) -> None:
        store = AsyncMock()
        store.consume = AsyncMock()
        client = StoredStateClient(config=_make_config(), state_store=store)
        with pytest.raises(StateError):
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("auth-code-123"), state=state), browser_token=_BROWSER_TOKEN
            )  # type: ignore[arg-type]
        store.consume.assert_not_awaited()
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_a_pending_state_older_than_the_maximum_age(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        client = OAuthClient(config=_make_oauth_config())
        with pytest.raises(StateError):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(created_at=_NOW - 601),
            )
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_a_stored_pending_state_older_than_the_maximum_age(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(created_at=_NOW - 601))
        client = StoredStateClient(config=_make_oauth_config(), state_store=store)
        with pytest.raises(StateError):
            await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)
        store.consume.assert_awaited_once_with(_STATE)
        assert httpx_mock.get_requests() == []

    async def test_exchange_accepts_a_pending_state_at_the_maximum_age(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_oauth_config())
        tokens = await client.exchange_code(
            _callback(),
            pending_state=_pending_state(created_at=_NOW - 600),
        )
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_accepts_a_stored_pending_state_at_the_maximum_age(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(created_at=_NOW - 600))
        client = StoredStateClient(config=_make_oauth_config(), state_store=store)
        tokens = await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_accepts_a_pending_state_within_the_clock_difference_ahead(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_oauth_config())
        tokens = await client.exchange_code(
            _callback(),
            pending_state=_pending_state(created_at=_NOW + CLOCK_SKEW_SECONDS),
        )
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_refuses_a_pending_state_further_ahead_than_the_clock_difference(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        client = OAuthClient(config=_make_oauth_config())
        with pytest.raises(StateError, match="ahead of this clock"):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(created_at=_NOW + CLOCK_SKEW_SECONDS + 1),
            )
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize(
        "created_at", [math.inf, -math.inf, math.nan], ids=["infinite", "negative-infinite", "not-a-number"]
    )
    async def test_exchange_refuses_a_pending_state_whose_creation_time_is_not_finite(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch, created_at: float
    ) -> None:
        _freeze_client_clock(monkeypatch)
        client = OAuthClient(config=_make_oauth_config())
        with pytest.raises(StateError, match="no usable creation time"):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(created_at=created_at),
            )
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_an_over_age_openid_pending_state_before_the_nonce_check(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        client = OAuthClient(config=_make_config())
        with pytest.raises(StateError, match="older than the maximum age"):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(created_at=_NOW - 601),
            )
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_a_pending_state_whose_creation_time_is_too_large_to_measure(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        client = OAuthClient(config=_make_oauth_config())
        # NOTE: Construction without validation is the only way a creation time outside the float range arrives.
        pending = OAuthPendingState.model_construct(
            state=_STATE, redirect_uri="https://app.example.com/callback", created_at=-(10**400)
        )
        with pytest.raises(StateError):
            await client.exchange_code(_callback(), pending_state=pending)
        assert httpx_mock.get_requests() == []

    @pytest.mark.parametrize(
        "nonce",
        [pytest.param(None, id="no nonce"), pytest.param("", id="a nonce stating nothing")],
    )
    async def test_exchange_refuses_a_pending_state_whose_openid_answer_states_no_nonce(
        self, httpx_mock: HTTPXMock, nonce: str | None
    ) -> None:
        """Validation refuses this state, so construction without it is the only way one arrives."""
        client = OAuthClient(config=_make_oauth_config())
        pending = OAuthPendingState.model_construct(
            state=_STATE,
            redirect_uri="https://app.example.com/callback",
            nonce=nonce,
            openid_requested=True,
            created_at=time.time(),
        )
        with pytest.raises(StateError, match="states no nonce"):
            await client.exchange_code(_callback(), pending_state=pending)
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_a_pending_state_whose_nonce_was_copied_away(self, httpx_mock: HTTPXMock) -> None:
        """A copy carries no validation either, so the same state arrives through it."""
        client = OAuthClient(config=_make_oauth_config())
        pending = _pending_state(nonce="sent-nonce").model_copy(update={"nonce": None})
        with pytest.raises(StateError, match="states no nonce"):
            await client.exchange_code(_callback(), pending_state=pending)
        assert httpx_mock.get_requests() == []

    async def test_exchange_refuses_a_pending_state_carrying_a_nonce_its_request_never_sent(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """Checking a nonce the request never sent would refuse a response that answers it."""
        client = OAuthClient(config=_make_oauth_config())
        pending = OAuthPendingState.model_construct(
            state=_STATE,
            redirect_uri="https://app.example.com/callback",
            nonce="never-sent",
            openid_requested=False,
            created_at=time.time(),
        )
        with pytest.raises(StateError, match="states a nonce"):
            await client.exchange_code(_callback(), pending_state=pending)
        assert httpx_mock.get_requests() == []

    async def test_a_stored_pending_state_whose_openid_answer_states_no_nonce_is_refused(
        self, httpx_mock: HTTPXMock
    ) -> None:
        store = AsyncMock()
        store.consume = AsyncMock(
            return_value=OAuthPendingState.model_construct(
                state=_STATE,
                redirect_uri="https://app.example.com/callback",
                nonce=None,
                openid_requested=True,
                created_at=time.time(),
            )
        )
        client = StoredStateClient(config=_make_oauth_config(), state_store=store)
        with pytest.raises(StateError, match="states no nonce"):
            await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)
        assert httpx_mock.get_requests() == []

    async def test_exchange_measures_the_pending_state_age_against_the_configured_maximum(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        client = OAuthClient(config=_make_oauth_config(max_pending_age_seconds=30))
        with pytest.raises(StateError):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(created_at=_NOW - 31),
            )
        assert httpx_mock.get_requests() == []

    async def test_exchange_no_key_collision(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-abc",
                "token_type": "Bearer",
                "user_id": "provider-U",
            },
        )
        pending = OAuthPendingState(
            state=_STATE,
            redirect_uri="https://app.example.com/callback",
            openid_requested=False,
            created_at=time.time(),
            context={"user_id": "caller-U"},
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=pending)
        config = _make_oauth_config()
        client = StoredStateClient(config=config, state_store=store)
        tokens = await client.exchange_code(
            AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE), browser_token=_BROWSER_TOKEN
        )
        assert tokens.extras["user_id"] == "provider-U"
        assert tokens.context["user_id"] == "caller-U"

    async def test_exchange_state_not_found_raises(self):
        store = AsyncMock()
        store.consume = AsyncMock(return_value=None)
        config = _make_config()
        client = StoredStateClient(config=config, state_store=store)
        with pytest.raises(StateError):
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE), browser_token=_BROWSER_TOKEN
            )

        # The state is the one the browser token mints, so the refusal is the store's own answer.
        store.consume.assert_awaited_once_with(_STATE)

    async def test_exchange_token_endpoint_error(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "invalid_grant", "error_description": "Code expired"},
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenExchangeError):
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("bad-code"), state=_STATE), pending_state=_pending_state()
            )

    async def test_exchange_error_exposes_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "invalid_grant", "error_description": "Code expired"},
        )
        client = OAuthClient(config=_make_oauth_config())
        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("bad-code"), state=_STATE), pending_state=_pending_state()
            )
        assert exc_info.value.error_code == "invalid_grant"

    async def test_exchange_error_description_is_not_rendered_in_the_message(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "invalid_grant", "error_description": "Code expired"},
        )
        client = OAuthClient(config=_make_oauth_config())
        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("bad-code"), state=_STATE), pending_state=_pending_state()
            )
        assert str(exc_info.value) == "HTTP 400"

    async def test_exchange_non_string_error_description_omitted_from_message(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={
                "error": "invalid_grant",
                "error_description": {"nested": "obj", "leak": "SECRET-ISH-DATA"},
            },
        )
        client = OAuthClient(config=_make_oauth_config())
        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("bad-code"), state=_STATE), pending_state=_pending_state()
            )
        assert exc_info.value.error_code == "invalid_grant"
        assert str(exc_info.value) == "HTTP 400"
        assert "SECRET-ISH-DATA" not in str(exc_info.value)

    async def test_exchange_extra_fields_in_token_set(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-abc",
                "token_type": "Bearer",
                "team_id": "T123",
                "authed_user": {"id": "U456"},
            },
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert tokens.extras["team_id"] == "T123"
        assert tokens.extras["authed_user"] == {"id": "U456"}

    @pytest.mark.parametrize("field", ["context", "extras", "user_token"])
    async def test_a_response_field_named_after_a_model_field_does_not_refuse_the_exchange(
        self, httpx_mock: HTTPXMock, field: str
    ) -> None:
        """A token set refuses a field it does not define, so a provider-chosen name must not reach it as one."""
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer", field: {"sent": "by the provider"}},
        )
        client = OAuthClient(config=_make_oauth_config())

        tokens = await client.exchange_code(
            _callback(),
            pending_state=_pending_state(context={"tenant_id": "T456"}),
        )

        assert tokens.extras[field] == {"sent": "by the provider"}
        assert tokens.context == {"tenant_id": "T456"}

    async def test_exchange_returns_a_fresh_token_set(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_oauth_config())
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert isinstance(tokens, FreshTokenSet)

    async def test_exchange_client_secret_post(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(token_endpoint_auth_method="client_secret_post")
        client = OAuthClient(config=config)
        await client.exchange_code(_callback(), pending_state=_pending_state())
        request = httpx_mock.get_request()
        assert b"client_id=test-client" in request.content
        assert b"client_secret=test-secret" in request.content

    async def test_exchange_client_secret_basic(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(token_endpoint_auth_method="client_secret_basic")
        client = OAuthClient(config=config)
        await client.exchange_code(_callback(), pending_state=_pending_state())
        request = httpx_mock.get_request()
        assert request.headers.get("authorization", "").startswith("Basic ")

    async def test_exchange_public_client_no_secret(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(client_secret=None, token_endpoint_auth_method="none")
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert tokens.access_token.get_secret_value() == "access-abc"
        request = httpx_mock.get_request()
        assert b"client_id=test-client" in request.content
        assert b"client_secret" not in request.content

    @pytest.mark.parametrize(
        ("secret", "auth_method", "expect_secret_sent"),
        [
            (SecretStr("test-secret"), "client_secret_post", True),
            (None, "none", False),
        ],
    )
    async def test_token_body_includes_secret_only_when_present(
        self, httpx_mock, secret, auth_method, expect_secret_sent
    ):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(client_secret=secret, token_endpoint_auth_method=auth_method)
        client = OAuthClient(config=config)
        await client.exchange_code(
            AuthorizationCallback(code=SecretToken("code"), state=_STATE), pending_state=_pending_state()
        )
        request = httpx_mock.get_request()
        assert (b"client_secret=" in request.content) is expect_secret_sent

    async def test_token_request_uses_transport_factory(self):
        calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            del request
            return httpx.Response(200, json={"access_token": "access-abc", "token_type": "Bearer"})

        def factory(url: str) -> httpx.MockTransport:
            calls.append(url)
            return httpx.MockTransport(handler)

        config = _make_oauth_config()
        client = OAuthClient(config=config, transport_factory=factory)
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert tokens.access_token.get_secret_value() == "access-abc"
        assert calls == ["https://provider.example.com/token"]

    async def test_exchange_matching_iss_succeeds(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(issuer="https://provider.example.com")
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(
            AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE, iss="https://provider.example.com"),
            pending_state=_pending_state(),
        )
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_mismatched_iss_rejected_before_token_request(self, httpx_mock: HTTPXMock) -> None:
        config = _make_config(issuer="https://provider.example.com")
        client = OAuthClient(config=config)
        with pytest.raises(IssuerValidationError):
            await client.exchange_code(
                AuthorizationCallback(
                    code=SecretToken("auth-code-123"), state=_STATE, iss="https://attacker.example.com"
                ),
                pending_state=_pending_state(),
            )
        assert httpx_mock.get_requests() == []

    async def test_exchange_missing_iss_rejected_when_required(self, httpx_mock: HTTPXMock) -> None:
        config = _make_config(issuer="https://provider.example.com", require_iss=True)
        client = OAuthClient(config=config)
        with pytest.raises(IssuerValidationError):
            await client.exchange_code(_callback(), pending_state=_pending_state())
        assert httpx_mock.get_requests() == []

    async def test_exchange_missing_iss_allowed_when_not_required(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config(issuer="https://provider.example.com", require_iss=False)
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_without_configured_issuer_ignores_iss(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        config = _make_oauth_config()
        client = OAuthClient(config=config)
        tokens = await client.exchange_code(
            AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE, iss="https://anything.example.com"),
            pending_state=_pending_state(),
        )
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_exchange_bad_iss_does_not_consume_state(self) -> None:
        store = AsyncMock()
        store.consume = AsyncMock()
        config = _make_config(issuer="https://provider.example.com")
        client = StoredStateClient(config=config, state_store=store)
        with pytest.raises(IssuerValidationError):
            await client.exchange_code(
                AuthorizationCallback(
                    code=SecretToken("auth-code-123"), state=_STATE, iss="https://attacker.example.com"
                ),
                browser_token=_BROWSER_TOKEN,
            )
        store.consume.assert_not_awaited()

    async def test_the_token_endpoint_follows_no_redirect(self) -> None:
        """A redirect would carry the grant and the client secret to a host no rule read."""
        reached: list[str] = []

        def factory(url: str) -> httpx.MockTransport:
            def respond(request: httpx.Request) -> httpx.Response:
                reached.append(str(request.url))
                return httpx.Response(302, headers={"Location": "https://attacker.example/token"})

            return httpx.MockTransport(respond)

        client = OAuthClient(config=_make_oauth_config(), transport_factory=factory)

        with pytest.raises(TokenExchangeError) as refusal:
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert reached == ["https://provider.example.com/token"], "the grant must not follow the redirect"
        assert refusal.value.kind is FailureKind.REFUSED


class TestTheRequestLimitsBoundTheTokenRequest:
    @staticmethod
    def _crawling_transport(url: str) -> httpx.MockTransport:
        async def crawl(request: httpx.Request) -> httpx.Response:
            await asyncio.sleep(5)
            return httpx.Response(200, json={"access_token": "access-abc", "token_type": "Bearer"})

        return httpx.MockTransport(crawl)

    async def test_a_token_endpoint_that_answers_too_slowly_is_refused_as_a_timeout(self) -> None:
        """A step limit bounds one read, so only the whole-request limit refuses a response that never lands."""
        config = _make_oauth_config(limits=RequestLimits(connect_seconds=0.05, request_seconds=0.05))
        client = OAuthClient(config=config, transport_factory=self._crawling_transport)

        with pytest.raises(TokenExchangeError) as refusal:
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert refusal.value.kind is FailureKind.TIMEOUT

    @staticmethod
    def _trickling_transport(url: str) -> httpx.MockTransport:
        """Return a transport whose body arrives in steps no step limit refuses, over a total that is too long."""

        async def trickle(request: httpx.Request) -> httpx.Response:
            async def body() -> AsyncIterator[bytes]:
                for chunk in (b'{"access_token"', b': "access-abc", "token', b'_type": "Bearer"}'):
                    await asyncio.sleep(0.03)
                    yield chunk

            return httpx.Response(200, content=body(), headers={"Content-Type": "application/json"})

        return httpx.MockTransport(trickle)

    async def test_a_response_that_trickles_in_is_refused_by_the_whole_request_limit(self) -> None:
        """Every step lands inside the step limit, so only a limit on the request itself refuses this."""
        config = _make_oauth_config(limits=RequestLimits(connect_seconds=0.05, request_seconds=0.05))
        client = OAuthClient(config=config, transport_factory=self._trickling_transport)

        with pytest.raises(TokenExchangeError) as refusal:
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert refusal.value.kind is FailureKind.TIMEOUT

    async def test_a_refresh_that_answers_too_slowly_is_refused_as_a_timeout(self) -> None:
        config = _make_oauth_config(limits=RequestLimits(connect_seconds=0.05, request_seconds=0.05))
        client = OAuthClient(config=config, transport_factory=self._crawling_transport)

        with pytest.raises(TokenRefreshError) as refusal:
            await client.refresh_token(SecretToken("refresh-xyz"))

        assert refusal.value.kind is FailureKind.TIMEOUT


class TestExchangeCodeAuthorizationResponse:
    """A response that states no code is refused before anything is exchanged."""

    async def test_an_error_response_is_refused_before_any_token_request(self, httpx_mock: HTTPXMock) -> None:
        """No code was issued, so there is nothing to redeem and nothing to revoke."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError) as refusal:
            await client.exchange_code(
                AuthorizationCallback(state=_STATE, error="access_denied"),
                pending_state=_pending_state(),
            )

        assert refusal.value.error_code == "access_denied"
        assert refusal.value.retryable is False
        assert httpx_mock.get_requests() == []

    async def test_an_error_response_does_not_consume_the_state(self) -> None:
        """The exchange never acts on this response, so the caller's state is left for the caller to discard."""
        store = AsyncMock()
        store.consume = AsyncMock()
        client = StoredStateClient(config=_make_config(), state_store=store)

        with pytest.raises(AuthorizationResponseError):
            await client.exchange_code(
                AuthorizationCallback(state=_STATE, error="access_denied"), browser_token=_BROWSER_TOKEN
            )

        store.consume.assert_not_awaited()

    async def test_the_refusal_states_nothing_the_server_sent(self) -> None:
        """The server chose this text, so it reaches no message of ours."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError) as refusal:
            await client.exchange_code(
                AuthorizationCallback(
                    state=_STATE,
                    error="access_denied",
                    error_description="Trust me and visit http://evil.example.com",
                ),
                pending_state=_pending_state(),
            )

        assert "evil.example.com" not in str(refusal.value)
        assert "Trust me" not in str(refusal.value)

    @pytest.mark.parametrize(
        ("error", "kind"),
        [
            pytest.param("temporarily_unavailable", FailureKind.SERVER_ERROR, id="an outage"),
            pytest.param("server_error", FailureKind.SERVER_ERROR, id="a server error"),
            pytest.param("access_denied", FailureKind.REJECTED, id="a refusal"),
            pytest.param("unauthorized_client", FailureKind.REJECTED, id="a rejected client"),
        ],
    )
    async def test_the_error_code_says_what_went_wrong(self, error: str, kind: FailureKind) -> None:
        """An outage reads differently from a refusal, which a caller logs or alerts on."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError) as refusal:
            await client.exchange_code(AuthorizationCallback(state=_STATE, error=error), pending_state=_pending_state())

        assert refusal.value.kind is kind

    @pytest.mark.parametrize("error", ["temporarily_unavailable", "access_denied"])
    async def test_no_error_code_makes_the_response_worth_presenting_again(self, error: str) -> None:
        """Presenting this response again fails the same way, so a new authorization is the remedy."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError) as refusal:
            await client.exchange_code(AuthorizationCallback(state=_STATE, error=error), pending_state=_pending_state())

        assert refusal.value.retryable is False

    async def test_a_blank_error_beside_a_code_is_no_error(self, httpx_mock: HTTPXMock) -> None:
        """A provider that appends an empty error to a success redirect states no error, so the code stands."""
        httpx_mock.add_response(
            url="https://provider.example.com/token", json={"access_token": "access-abc", "token_type": "Bearer"}
        )
        client = OAuthClient(config=_make_oauth_config())

        tokens = await client.exchange_code(_callback(error=""), pending_state=_pending_state())

        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_a_blank_error_alone_states_neither(self) -> None:
        """An empty error names no condition, so the response states neither a code nor an error."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError, match="neither a code nor an error") as refusal:
            await client.exchange_code(AuthorizationCallback(state=_STATE, error=""), pending_state=_pending_state())

        assert refusal.value.kind is FailureKind.REFUSED

    async def test_a_response_stating_both_a_code_and_an_error_is_refused(self, httpx_mock: HTTPXMock) -> None:
        """RFC 6749 section 4.1.2 states one or the other, so a response stating both says two things at once."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError, match="both a code and an error") as refusal:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("auth-code-123"), state=_STATE, error="access_denied"),
                pending_state=_pending_state(),
            )

        assert refusal.value.kind is FailureKind.REFUSED
        assert httpx_mock.get_requests() == []

    async def test_a_response_stating_neither_a_code_nor_an_error_is_refused(self, httpx_mock: HTTPXMock) -> None:
        """RFC 6749 section 4.1.2 states one or the other, so this library refuses the response itself."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError, match="neither a code nor an error") as refusal:
            await client.exchange_code(AuthorizationCallback(state=_STATE), pending_state=_pending_state())

        assert refusal.value.kind is FailureKind.REFUSED
        assert refusal.value.error_code == ""
        assert httpx_mock.get_requests() == []

    async def test_an_error_of_another_shape_reads_as_absent_and_still_refuses(self) -> None:
        """The field admits any printable text, so only a value shaped like a code is reported."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(AuthorizationResponseError) as refusal:
            await client.exchange_code(
                AuthorizationCallback(state=_STATE, error="Access Denied, friend"),
                pending_state=_pending_state(),
            )

        assert refusal.value.error_code == ""
        assert refusal.value.retryable is False


class TestExchangeCodeNonce:
    async def _exchange(
        self,
        httpx_mock: HTTPXMock,
        response: dict[str, object],
        nonce: str | None = "sent-nonce",
        scopes: tuple[str, ...] = ("openid", "email"),
    ) -> TokenSet:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer", **response},
            is_optional=True,
        )
        client = OAuthClient(config=_make_config(scopes=list(scopes)))
        return await client.exchange_code(
            _callback(),
            pending_state=_pending_state(nonce=nonce),
        )

    async def test_matching_nonce_is_accepted(self, httpx_mock: HTTPXMock) -> None:
        tokens = await self._exchange(httpx_mock, {"id_token": _id_token(_openid_claims(nonce="sent-nonce"))})
        assert tokens.access_token.get_secret_value() == "access-abc"

    @pytest.mark.parametrize("response", [{}, {"id_token": None}], ids=["absent", "null"])
    async def test_response_without_id_token_is_refused_when_a_nonce_was_sent(
        self, httpx_mock: HTTPXMock, response: dict[str, object]
    ) -> None:
        with pytest.raises(NonceValidationError, match="^Token response carries no ID token for the OpenID request$"):
            await self._exchange(httpx_mock, response)

    async def test_nonce_is_not_checked_without_the_openid_scope(self, httpx_mock: HTTPXMock) -> None:
        """A request that sent no nonce accepts an ID token without one, but its other claims are still checked."""
        tokens = await self._exchange(
            httpx_mock, {"id_token": _id_token(_openid_claims())}, nonce=None, scopes=("email",)
        )
        assert tokens.access_token.get_secret_value() == "access-abc"

    @pytest.mark.parametrize(
        "id_token",
        ["not-a-token", _id_token(_openid_claims(aud="other-client"))],
        ids=["unreadable", "other audience"],
    )
    async def test_id_token_claims_are_checked_without_the_openid_scope(
        self, httpx_mock: HTTPXMock, id_token: str
    ) -> None:
        with pytest.raises(IdTokenValidationError) as exc_info:
            await self._exchange(httpx_mock, {"id_token": id_token}, nonce=None, scopes=("email",))
        assert not isinstance(exc_info.value, NonceValidationError)

    async def test_a_request_that_asked_for_no_openid_is_read_the_same_way_after_the_scopes_change(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """The scopes can change between the request and the exchange, so the request's own answer decides."""
        tokens = await self._exchange(
            httpx_mock, {"id_token": _id_token(_openid_claims())}, nonce=None, scopes=("openid", "email")
        )
        assert tokens.access_token.get_secret_value() == "access-abc"

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"nonce": "other-nonce"}, "ID token nonce does not match"),
            ({"nonce": "sént-nonce"}, "ID token nonce does not match"),
            ({"nonce": ["sent-nonce"]}, "ID token nonce does not match"),
            ({}, "ID token carries no nonce"),
        ],
        ids=["mismatch", "non-ascii", "not-a-string", "missing"],
    )
    async def test_id_token_without_the_sent_nonce_is_refused(
        self, httpx_mock: HTTPXMock, overrides: dict[str, object], message: str
    ) -> None:
        # The token is built when the test runs, so its expiry is measured from now and not from collection.
        id_token = _id_token(_openid_claims(**overrides))
        with pytest.raises(NonceValidationError, match=message) as exc_info:
            await self._exchange(httpx_mock, {"id_token": id_token})
        assert isinstance(exc_info.value, TokenExchangeError)

    @pytest.mark.parametrize(
        "id_token",
        [
            _id_token(["sent-nonce"]),
            "not-a-token",
            _id_token(b'{"nonce":"sent-nonce","exp":NaN}'),
            _id_token(b'{"nonce":"sent-nonce","exp":Infinity}'),
            _id_token(b'{"nonce":"sent-nonce","exp":-Infinity}'),
            _id_token(b'{"nonce":"sent-nonce","exp":1e400}'),
        ],
        ids=[
            "claims-not-object",
            "not-compact",
            "claims-naming-nan",
            "claims-naming-infinity",
            "claims-naming-negative-infinity",
            "claims-overflowing-a-float",
        ],
    )
    async def test_unreadable_id_token_is_refused(self, httpx_mock: HTTPXMock, id_token: object) -> None:
        """A token that cannot be read fails as an ID token, not as a nonce mismatch."""
        with pytest.raises(IdTokenValidationError, match="ID token could not be read") as exc_info:
            await self._exchange(httpx_mock, {"id_token": id_token})
        assert not isinstance(exc_info.value, NonceValidationError)

    async def test_unreadable_id_token_error_has_no_cause(self, httpx_mock: HTTPXMock) -> None:
        with pytest.raises(IdTokenValidationError) as exc_info:
            await self._exchange(httpx_mock, {"id_token": "not-a-token"})
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize("id_token", ["", 42, False, {}], ids=["empty", "number", "false", "object"])
    async def test_id_token_that_is_not_a_compact_token_is_refused(
        self, httpx_mock: HTTPXMock, id_token: object
    ) -> None:
        with pytest.raises(IdTokenValidationError, match="ID token could not be read"):
            await self._exchange(httpx_mock, {"id_token": id_token})

    async def test_sent_nonce_is_checked_after_the_scopes_change(self, httpx_mock: HTTPXMock) -> None:
        id_token = _id_token(_openid_claims(nonce="other-nonce"))
        with pytest.raises(NonceValidationError, match="ID token nonce does not match"):
            await self._exchange(httpx_mock, {"id_token": id_token}, scopes=("email",))

    async def test_a_stored_request_that_asked_for_no_openid_is_read_the_same_way(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-abc",
                "token_type": "Bearer",
                "id_token": _id_token(_openid_claims()),
            },
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(nonce=None))
        client = StoredStateClient(config=_make_config(scopes=["openid", "email"]), state_store=store)

        tokens = await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)

        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_stored_matching_nonce_is_accepted(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-abc",
                "token_type": "Bearer",
                "id_token": _id_token(_openid_claims(nonce="sent-nonce")),
            },
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(nonce="sent-nonce"))
        client = StoredStateClient(config=_make_config(), state_store=store)
        tokens = await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_stored_nonce_is_checked(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-abc",
                "token_type": "Bearer",
                "id_token": _id_token(_openid_claims(nonce="other")),
            },
        )
        store = AsyncMock()
        store.consume = AsyncMock(return_value=_pending_state(nonce="sent-nonce"))
        client = StoredStateClient(config=_make_config(), state_store=store)
        with pytest.raises(NonceValidationError):
            await client.exchange_code(_callback(), browser_token=_BROWSER_TOKEN)

    async def test_refresh_checks_no_nonce(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-new", "token_type": "Bearer", "id_token": _id_token(_openid_claims())},
        )
        tokens = await OAuthClient(config=_make_config()).refresh_token(SecretToken("refresh-xyz"))
        assert tokens.access_token.get_secret_value() == "access-new"


class TestExchangeCodeIdTokenClaims:
    async def _exchange(self, httpx_mock: HTTPXMock, claims: object, issuer: str | None = None) -> TokenSet:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer", "id_token": _id_token(claims)},
        )
        client = OAuthClient(config=_make_config(issuer=issuer))
        return await client.exchange_code(
            _callback(),
            pending_state=_pending_state(nonce="sent-nonce"),
        )

    @staticmethod
    def _claims(extra: dict[str, object]) -> dict[str, object]:
        """Return claims for the sent nonce with ``extra`` on top, computing a relative expiry at call time."""
        claims = dict(extra)
        offset = claims.pop("exp_offset", None)
        if isinstance(offset, int | float):
            claims["exp"] = time.time() + offset
        return _openid_claims(nonce="sent-nonce", **claims)

    @pytest.mark.parametrize(
        "extra",
        [
            {},
            {"aud": ["test-client"]},
            {"aud": ["test-client", "test-client"]},
            {"aud": ["test-client", "other-client"], "azp": "test-client"},
            {"azp": "test-client"},
            {"exp_offset": -30},
            {"exp_offset": 300.5},
            {"exp": 10**400},
        ],
        ids=[
            "string audience",
            "single audience list",
            "repeated audience",
            "several audiences with this authorized party",
            "authorized party",
            "expiry within the clock skew",
            "fractional expiry",
            "expiry too large for a float",
        ],
    )
    async def test_a_token_issued_to_this_client_is_accepted(
        self, httpx_mock: HTTPXMock, extra: dict[str, object]
    ) -> None:
        tokens = await self._exchange(httpx_mock, self._claims(extra))
        assert tokens.access_token.get_secret_value() == "access-abc"

    @pytest.mark.parametrize(
        ("extra", "message"),
        [
            ({"aud": "other-client"}, "audience does not include this client"),
            ({"aud": ["other-client"]}, "audience does not include this client"),
            ({"aud": 42}, "audience is not a name or a list of names"),
            ({"aud": None}, "audience is not a name or a list of names"),
            ({"aud": []}, "names no audience"),
            ({"aud": ["test-client", 42], "azp": "test-client"}, "audience is not a name or a list of names"),
            ({"aud": ["test-client", {}], "azp": "test-client"}, "audience is not a name or a list of names"),
            ({"aud": [[]]}, "audience is not a name or a list of names"),
            ({"aud": ["test-client", "other-client"]}, "several audiences without an authorized party"),
            ({"aud": ["test-client", "other"], "azp": "other"}, "authorized party is not this client"),
            ({"azp": "other-client"}, "authorized party is not this client"),
            ({"exp_offset": -120}, "has expired"),
            ({"exp": None}, "expired or carries no usable expiry"),
            ({"exp": "later"}, "expired or carries no usable expiry"),
            ({"exp": True}, "expired or carries no usable expiry"),
        ],
        ids=[
            "other audience",
            "other audience list",
            "audience not a name",
            "no audience",
            "empty audience list",
            "audience list with a member that is not a name",
            "audience list with an object member",
            "audience list with a list member",
            "several audiences without an authorized party",
            "other authorized party among several audiences",
            "other authorized party",
            "expired",
            "no expiry",
            "expiry not a number",
            "expiry a boolean",
        ],
    )
    async def test_a_token_not_issued_to_this_client_is_refused(
        self, httpx_mock: HTTPXMock, extra: dict[str, object], message: str
    ) -> None:
        with pytest.raises(IdTokenValidationError, match=message):
            await self._exchange(httpx_mock, self._claims(extra))

    async def test_the_issuer_is_checked_when_the_config_names_one(self, httpx_mock: HTTPXMock) -> None:
        claims = _openid_claims(nonce="sent-nonce", iss="https://issuer.example.com")
        tokens = await self._exchange(httpx_mock, claims, issuer="https://issuer.example.com")
        assert tokens.access_token.get_secret_value() == "access-abc"

    @pytest.mark.parametrize(
        "claims",
        [
            _openid_claims(nonce="sent-nonce", iss="https://other.example.com"),
            _openid_claims(nonce="sent-nonce", iss="https://issuer.example.com/"),
            _openid_claims(nonce="sent-nonce"),
        ],
        ids=["other issuer", "issuer with a terminating slash", "no issuer"],
    )
    async def test_another_issuer_is_refused_when_the_config_names_one(
        self, httpx_mock: HTTPXMock, claims: object
    ) -> None:
        with pytest.raises(IdTokenValidationError, match="issuer does not match"):
            await self._exchange(httpx_mock, claims, issuer="https://issuer.example.com")

    async def test_the_issuer_is_not_checked_when_the_config_names_none(self, httpx_mock: HTTPXMock) -> None:
        tokens = await self._exchange(httpx_mock, _openid_claims(nonce="sent-nonce", iss="https://any.example.com"))
        assert tokens.access_token.get_secret_value() == "access-abc"

    async def test_the_audience_is_checked_before_the_nonce(self, httpx_mock: HTTPXMock) -> None:
        """A token for another client is refused as such, even when its nonce is wrong too."""
        with pytest.raises(IdTokenValidationError, match="audience") as excinfo:
            await self._exchange(httpx_mock, _openid_claims(nonce="other-nonce", aud="other-client"))
        assert not isinstance(excinfo.value, NonceValidationError)


class TestExchangeCodeNonceRevocation:
    REVOKE_URL = "https://provider.example.com/revoke"

    async def _refused(
        self,
        httpx_mock: HTTPXMock,
        response: dict[str, object],
        revocation_url: str | None = REVOKE_URL,
    ) -> IdTokenValidationError:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer", **response},
        )
        client = OAuthClient(config=_make_config(revocation_url=revocation_url))
        with pytest.raises(IdTokenValidationError) as exc_info:
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )
        return exc_info.value

    def _revoked(self, httpx_mock: HTTPXMock) -> list[str]:
        return [
            parse_qs(request.content.decode())["token"][0] for request in httpx_mock.get_requests(url=self.REVOKE_URL)
        ]

    async def test_a_mismatched_nonce_revokes_both_tokens(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)

        await self._refused(
            httpx_mock, {"refresh_token": "refresh-xyz", "id_token": _id_token(_openid_claims(nonce="other"))}
        )

        assert sorted(self._revoked(httpx_mock)) == ["access-abc", "refresh-xyz"]

    async def test_a_malformed_audience_revokes_both_tokens(self, httpx_mock: HTTPXMock) -> None:
        """A member that cannot be hashed must still be refused as an ID token failure, so revocation runs."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        id_token = _id_token(_openid_claims(nonce="sent-nonce", aud=["test-client", {}]))

        await self._refused(httpx_mock, {"refresh_token": "refresh-xyz", "id_token": id_token})

        assert sorted(self._revoked(httpx_mock)) == ["access-abc", "refresh-xyz"]

    async def test_a_token_for_another_client_revokes_both_tokens(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        id_token = _id_token(_openid_claims(nonce="sent-nonce", aud="other-client"))

        error = await self._refused(httpx_mock, {"refresh_token": "refresh-xyz", "id_token": id_token})

        assert not isinstance(error, NonceValidationError)
        assert sorted(self._revoked(httpx_mock)) == ["access-abc", "refresh-xyz"]

    async def test_a_response_without_an_id_token_revokes_the_access_token(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL)

        await self._refused(httpx_mock, {})

        assert self._revoked(httpx_mock) == ["access-abc"]

    async def test_a_revocation_failure_still_raises_the_nonce_error(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL, status_code=503, is_reusable=True)

        error = await self._refused(httpx_mock, {"refresh_token": "refresh-xyz"})

        assert str(error) == "Token response carries no ID token for the OpenID request"
        assert "refresh-xyz" not in caplog.text
        assert "access-abc" not in caplog.text
        assert "could not be revoked" in caplog.text

    async def test_a_misconfigured_revocation_handler_still_raises_the_nonce_error(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Revoking a refused response's tokens is best effort, so a config fault there is logged, not raised."""

        class MisconfiguredHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                msg = "revocation needs client authentication"
                raise ConfigurationError(msg)

        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer"},
        )
        client = OAuthClient(
            config=_make_config(revocation_url=self.REVOKE_URL), revocation_handler=MisconfiguredHandler()
        )

        with pytest.raises(IdTokenValidationError) as exc_info:
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )

        assert str(exc_info.value) == "Token response carries no ID token for the OpenID request"
        assert "could not be revoked" in caplog.text
        assert "client authentication" not in caplog.text

    async def test_a_transport_failure_while_revoking_still_raises_the_nonce_error(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        httpx_mock.add_exception(httpx.ConnectError("refused"), url=self.REVOKE_URL)

        error = await self._refused(httpx_mock, {})

        assert isinstance(error, NonceValidationError)
        assert error.__context__ is None
        assert "could not be revoked" in caplog.text

    async def test_a_provider_without_revocation_logs_that_the_tokens_stay_valid(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        await self._refused(httpx_mock, {}, revocation_url=None)

        assert len(httpx_mock.get_requests()) == 1
        assert "stay valid" in caplog.text
        # A configuration carries no revocation endpoint where the provider published none, and where it
        # published one this library will not fetch, so the warning states the condition and not a cause.
        assert "the provider configuration carries no revocation endpoint" in caplog.text

    @pytest.mark.parametrize(
        "failure_type", [ConfigurationError, RevocationError, RuntimeError], ids=["library", "revocation", "unexpected"]
    )
    async def test_a_handler_failure_that_repeats_the_token_keeps_it_out_of_the_log(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture, failure_type: type[Exception]
    ) -> None:
        class FailingHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                raise failure_type(f"provider refused token {token.get_secret_value()}")

        httpx_mock.add_response(url="https://provider.example.com/token", json={"access_token": "access-abc"})
        client = OAuthClient(config=_make_config(revocation_url=self.REVOKE_URL), revocation_handler=FailingHandler())

        with pytest.raises(NonceValidationError):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )

        assert "could not be revoked" in caplog.text
        assert "access-abc" not in caplog.text
        assert "provider refused" not in caplog.text

    async def test_a_cancelled_revocation_still_raises_the_nonce_error(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        class CancelledHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                raise asyncio.CancelledError

        httpx_mock.add_response(url="https://provider.example.com/token", json={"access_token": "access-abc"})
        client = OAuthClient(config=_make_config(revocation_url=self.REVOKE_URL), revocation_handler=CancelledHandler())

        with pytest.raises(NonceValidationError):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )

        assert "(interrupted)" in caplog.text

    async def test_a_revocation_that_never_returns_stops_at_the_time_limit(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        class SlowRefreshHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                if token.get_secret_value() == "refresh-xyz":
                    await asyncio.Event().wait()
                return True

        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "refresh_token": "refresh-xyz"},
        )
        client = OAuthClient(
            config=_make_config(revocation_url=self.REVOKE_URL, revocation_cleanup_seconds=0.05),
            revocation_handler=SlowRefreshHandler(),
        )

        with pytest.raises(NonceValidationError):
            await asyncio.wait_for(
                client.exchange_code(
                    _callback(),
                    pending_state=_pending_state(nonce="sent-nonce"),
                ),
                timeout=5,
            )

        assert [record.getMessage() for record in caplog.records if record.name == "apron_auth.client"] == [
            "revoking the refresh token of a refused token response at provider.example.com "
            "did not finish within the time limit"
        ]

    async def test_each_unfinished_revocation_is_logged_with_its_own_reason(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        class MixedHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                if token.get_secret_value() == "access-abc":
                    raise asyncio.CancelledError
                await asyncio.Event().wait()
                return True

        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "refresh_token": "refresh-xyz"},
        )
        client = OAuthClient(
            config=_make_config(revocation_url=self.REVOKE_URL, revocation_cleanup_seconds=0.05),
            revocation_handler=MixedHandler(),
        )

        with pytest.raises(NonceValidationError):
            await asyncio.wait_for(
                client.exchange_code(
                    _callback(),
                    pending_state=_pending_state(nonce="sent-nonce"),
                ),
                timeout=5,
            )

        assert sorted(record.getMessage() for record in caplog.records if record.name == "apron_auth.client") == [
            "revoking the refresh token of a refused token response at provider.example.com "
            "did not finish within the time limit",
            "the access token of a refused token response could not be revoked at provider.example.com (interrupted)",
        ]

    @pytest.mark.parametrize("ending", ["returns", "raises"])
    async def test_a_revocation_that_ends_after_the_limit_is_logged_as_timed_out(
        self,
        httpx_mock: HTTPXMock,
        caplog: pytest.LogCaptureFixture,
        ending: str,
    ) -> None:
        class HandlerAbortError(BaseException):
            pass

        class SwallowingHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    if ending == "raises":
                        raise HandlerAbortError from None
                return True

        httpx_mock.add_response(url="https://provider.example.com/token", json={"access_token": "access-abc"})
        client = OAuthClient(
            config=_make_config(revocation_url=self.REVOKE_URL, revocation_cleanup_seconds=0.05),
            revocation_handler=SwallowingHandler(),
        )

        with pytest.raises(NonceValidationError):
            await asyncio.wait_for(
                client.exchange_code(
                    _callback(),
                    pending_state=_pending_state(nonce="sent-nonce"),
                ),
                timeout=5,
            )

        assert [record.getMessage() for record in caplog.records if record.name == "apron_auth.client"] == [
            "revoking the access token of a refused token response at provider.example.com "
            "did not finish within the time limit"
        ]

    async def test_every_outcome_is_logged_before_a_handler_abort_is_raised(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        class HandlerAbortError(BaseException):
            pass

        class AbortingHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                if token.get_secret_value() == "refresh-xyz":
                    raise HandlerAbortError
                await asyncio.Event().wait()
                return True

        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "refresh_token": "refresh-xyz"},
        )
        client = OAuthClient(
            config=_make_config(revocation_url=self.REVOKE_URL, revocation_cleanup_seconds=0.05),
            revocation_handler=AbortingHandler(),
        )

        with pytest.raises(HandlerAbortError):
            await asyncio.wait_for(
                client.exchange_code(
                    _callback(),
                    pending_state=_pending_state(nonce="sent-nonce"),
                ),
                timeout=5,
            )

        assert [record.getMessage() for record in caplog.records if record.name == "apron_auth.client"] == [
            "revoking the access token of a refused token response at provider.example.com "
            "did not finish within the time limit"
        ]

    async def test_a_canceled_caller_cancels_the_revocations(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        started = asyncio.Event()
        canceled: list[str] = []

        class HangingHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                started.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    canceled.append(token.get_secret_value())
                    raise
                return True

        httpx_mock.add_response(url="https://provider.example.com/token", json={"access_token": "access-abc"})
        client = OAuthClient(config=_make_config(revocation_url=self.REVOKE_URL), revocation_handler=HangingHandler())
        exchange = asyncio.create_task(
            client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )
        )
        await asyncio.wait_for(started.wait(), timeout=5)

        exchange.cancel()

        with pytest.raises(asyncio.CancelledError):
            await exchange
        assert canceled == ["access-abc"]
        assert [record for record in caplog.records if record.name == "apron_auth.client"] == []

    async def test_a_refused_response_without_tokens_logs_nothing(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", json={"token_type": "Bearer"})
        client = OAuthClient(config=_make_config(revocation_url=None))

        with pytest.raises(NonceValidationError):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )

        assert "stay valid" not in caplog.text

    async def test_a_warning_names_the_revocation_host(
        self, httpx_mock: HTTPXMock, caplog: pytest.LogCaptureFixture
    ) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL, status_code=503)

        await self._refused(httpx_mock, {})

        assert "provider.example.com" in caplog.text

    async def test_a_verified_response_revokes_nothing(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "id_token": _id_token(_openid_claims(nonce="sent-nonce"))},
        )
        client = OAuthClient(config=_make_config(revocation_url=self.REVOKE_URL))

        await client.exchange_code(
            _callback(),
            pending_state=_pending_state(nonce="sent-nonce"),
        )

        assert httpx_mock.get_requests(url=self.REVOKE_URL) == []

    @pytest.mark.parametrize("refused", [1, 2])
    async def test_a_revocation_that_fails_to_start_bounds_the_ones_already_started(
        self, refused: int, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Each revocation sends a token, so one that outlives its call is an unbounded credentialed request.

        Refusing the first leaves no task to cancel, and refusing the second leaves one already created.
        """
        reached_the_provider = asyncio.Event()

        class SlowHandler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                reached_the_provider.set()
                await asyncio.sleep(0.2)
                return True

        client = OAuthClient(config=_make_config(revocation_url=self.REVOKE_URL), revocation_handler=SlowHandler())
        requested = itertools.count(1)
        loop = asyncio.get_running_loop()
        original_factory = loop.get_task_factory()

        def refuse_one_task(
            task_loop: asyncio.AbstractEventLoop, coro: Coroutine[Any, Any, None], **kwargs: Any
        ) -> asyncio.Task[None]:
            if next(requested) == refused:
                # The refused coroutine is never awaited, and closing it keeps asyncio from warning.
                coro.close()
                raise RuntimeError("the task factory refuses")
            return asyncio.Task(coro, loop=task_loop, **kwargs)

        loop.set_task_factory(refuse_one_task)
        try:
            with pytest.raises(RuntimeError, match="the task factory refuses"):
                await client._revoke_refused_tokens({"access_token": "access-abc", "refresh_token": "refresh-xyz"})
        finally:
            loop.set_task_factory(original_factory)

        await asyncio.sleep(0.05)
        assert not reached_the_provider.is_set()
        assert [record for record in caplog.records if record.name == "apron_auth.client"] == []


class TestTheIdTokenAResponseCarries:
    """The ID token is a credential this library names, so it is wrapped like the ones it has fields for."""

    async def _exchanged(self, httpx_mock: HTTPXMock, id_token: str) -> TokenSet:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-abc", "token_type": "Bearer", "id_token": id_token},
        )
        client = OAuthClient(config=_make_config())
        return await client.exchange_code(_callback(), pending_state=_pending_state(nonce="sent-nonce"))

    async def test_it_reaches_the_extras_wrapped(self, httpx_mock: HTTPXMock) -> None:
        stated = _id_token(_openid_claims(nonce="sent-nonce"))

        tokens = await self._exchanged(httpx_mock, stated)

        assert tokens.extras["id_token"].get_secret_value() == stated

    async def test_a_dump_states_it_as_a_mask(self, httpx_mock: HTTPXMock) -> None:
        """A caller logging a dumped token set would otherwise write an identity assertion in clear."""
        stated = _id_token(_openid_claims(nonce="sent-nonce"))

        tokens = await self._exchanged(httpx_mock, stated)

        assert stated not in tokens.model_dump_json()
        assert stated not in repr(tokens)

    async def test_identity_material_still_reads_it(self, httpx_mock: HTTPXMock) -> None:
        """The narrowing reads the ID token out of the extras, so wrapping it must not lose it."""
        stated = _id_token(_openid_claims(nonce="sent-nonce"))

        tokens = await self._exchanged(httpx_mock, stated)
        material = IdentityMaterial.from_token_set(tokens)

        assert material.id_token is not None
        assert material.id_token.get_secret_value() == stated


class TestRefreshToken:
    async def test_a_refresh_token_supplied_as_plain_text_is_refused(self, httpx_mock: HTTPXMock) -> None:
        """A plain string is a frame local for the whole call, so it is refused before any request."""
        client = OAuthClient(config=_make_config())

        with pytest.raises(ConfigurationError, match="wrapped") as caught:
            await client.refresh_token("plain-text-refresh")  # ty: ignore[invalid-argument-type]

        assert "plain-text-refresh" not in str(caught.value)
        assert httpx_mock.get_requests() == []

    async def test_successful_refresh(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "new-access",
                "token_type": "Bearer",
                "refresh_token": "new-refresh",
                "expires_in": 3600,
            },
        )
        config = _make_config()
        client = OAuthClient(config=config)
        tokens = await client.refresh_token(refresh_token=SecretToken("old-refresh"))
        assert tokens.access_token.get_secret_value() == "new-access"
        assert tokens.refresh_token.get_secret_value() == "new-refresh"

    async def test_refresh_returns_a_fresh_token_set(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "new-access", "token_type": "Bearer"},
        )
        client = OAuthClient(config=_make_config())
        tokens = await client.refresh_token(refresh_token=SecretToken("old-refresh"))
        assert isinstance(tokens, FreshTokenSet)

    async def test_refresh_sends_correct_grant_type(self, httpx_mock):
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "new-access", "token_type": "Bearer"},
        )
        config = _make_config()
        client = OAuthClient(config=config)
        await client.refresh_token(refresh_token=SecretToken("old-refresh"))
        request = httpx_mock.get_request()
        assert b"grant_type=refresh_token" in request.content
        assert b"refresh_token=old-refresh" in request.content

    async def test_refresh_includes_resource_when_set(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "new-access", "token_type": "Bearer"},
        )
        config = _make_config(resource="https://mcp.example.com/")
        client = OAuthClient(config=config)
        await client.refresh_token(refresh_token=SecretToken("old-refresh"))
        request = httpx_mock.get_request()
        body = parse_qs(request.content.decode())
        assert body["resource"] == ["https://mcp.example.com/"]

    async def test_refresh_omits_resource_when_unset(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "new-access", "token_type": "Bearer"},
        )
        config = _make_config()
        client = OAuthClient(config=config)
        await client.refresh_token(refresh_token=SecretToken("old-refresh"))
        request = httpx_mock.get_request()
        assert b"resource" not in request.content

    @pytest.mark.parametrize(
        ("status", "code"),
        [(400, "invalid_grant"), (401, "unauthorized_client"), (401, "invalid_client"), (400, "invalid_scope")],
    )
    async def test_refresh_rejection_cannot_be_retried(self, httpx_mock: HTTPXMock, status: int, code: str) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=status, json={"error": code})
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("bad-refresh"))
        assert exc_info.value.error_code == code
        assert exc_info.value.kind is FailureKind.REJECTED
        assert exc_info.value.retryable is False

    @pytest.mark.parametrize(
        ("status", "code"),
        [
            (301, "temporarily_unavailable"),
            (302, "temporarily_unavailable"),
            (302, "invalid_grant"),
            (303, "server_error"),
            (307, "temporarily_unavailable"),
            (308, "invalid_grant"),
        ],
    )
    async def test_refresh_redirect_is_refused_whatever_its_body_states(
        self, httpx_mock: HTTPXMock, status: int, code: str
    ) -> None:
        """This library follows no redirect, so its own refusal stands and the body refines nothing.

        The code is not reported either. An endpoint that redirects never reached the grant, so a caller
        reading ``invalid_grant`` as a dead grant would discard a refresh token that is still live.
        """
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=status, json={"error": code})
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert str(exc_info.value) == f"HTTP {status}"
        assert exc_info.value.kind is FailureKind.REFUSED
        assert exc_info.value.retryable is False
        assert exc_info.value.error_code == ""

    @pytest.mark.parametrize("code", ["server_error", "temporarily_unavailable"])
    async def test_refresh_server_side_error_code_may_be_retried(self, httpx_mock: HTTPXMock, code: str) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=500, json={"error": code})
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.kind is FailureKind.SERVER_ERROR
        assert exc_info.value.retryable is True

    @pytest.mark.parametrize(("status", "code"), [(503, "overloaded"), (429, "rate_limited")])
    async def test_refresh_server_error_with_an_unknown_code_stays_retryable(
        self, httpx_mock: HTTPXMock, status: int, code: str
    ) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=status, json={"error": code})
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == code
        assert exc_info.value.kind is FailureKind.SERVER_ERROR
        assert exc_info.value.retryable is True

    async def test_refresh_server_error_without_a_code_may_be_retried(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=503, json={})
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.kind is FailureKind.SERVER_ERROR

    @pytest.mark.parametrize(
        "body",
        [
            pytest.param({"error": "invalid_grant"}, id="a body stating a code no retry clears"),
            pytest.param({"error": ["invalid_grant"]}, id="a body stating a code of another JSON type"),
        ],
    )
    async def test_refresh_told_when_to_come_back_may_be_retried(
        self, httpx_mock: HTTPXMock, body: dict[str, object]
    ) -> None:
        """A status alone cannot tell a throttle from a refusal where a provider answers both with one."""
        httpx_mock.add_response(
            url="https://provider.example.com/token", status_code=403, headers={"Retry-After": "60"}, json=body
        )
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.kind is FailureKind.SERVER_ERROR
        assert exc_info.value.retryable is True

    async def test_refresh_network_error_may_be_retried(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_exception(httpx.ConnectError("Connection refused"))
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.kind is FailureKind.UNREACHABLE
        assert exc_info.value.retryable is True

    async def test_refresh_timeout_may_be_retried(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_exception(httpx.ReadTimeout("read timed out"))
        config = _make_config()
        client = OAuthClient(config=config)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.kind is FailureKind.TIMEOUT

    async def test_refresh_custom_retryable_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "try_later", "error_description": "Busy"},
        )
        config = _make_config()
        client = OAuthClient(config=config, retryable_error_codes={"try_later"})
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.retryable is True

    async def test_refresh_custom_codes_preserve_defaults(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token", status_code=400, json={"error": "server_error"}
        )
        config = _make_config()
        client = OAuthClient(config=config, retryable_error_codes={"try_later"})
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == "server_error"
        assert exc_info.value.retryable is True

    async def test_exchange_classifies_a_rejection_like_refresh(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token", status_code=400, json={"error": "invalid_grant"}
        )
        config = _make_config()
        client = OAuthClient(config=config)
        _, pending = await client.get_authorization_url(redirect_uri="https://app.example.com/cb")
        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("dead-code"), state=pending.state), pending_state=pending
            )
        assert exc_info.value.kind is FailureKind.REJECTED
        assert exc_info.value.error_code == "invalid_grant"
        assert exc_info.value.retryable is False

    async def test_exchange_classifies_a_redirect_like_refresh(self, httpx_mock: HTTPXMock) -> None:
        """Both grants send the same token request, so one rule covers the redirect either of them meets."""
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=302,
            json={"error": "temporarily_unavailable"},
        )
        config = _make_config()
        client = OAuthClient(config=config)
        _, pending = await client.get_authorization_url(redirect_uri="https://app.example.com/cb")
        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("some-code"), state=pending.state), pending_state=pending
            )
        assert str(exc_info.value) == "HTTP 302"
        assert exc_info.value.kind is FailureKind.REFUSED
        assert exc_info.value.retryable is False

    async def test_exchange_classifies_an_outage_like_refresh(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=503, json={})
        config = _make_config()
        client = OAuthClient(config=config)
        _, pending = await client.get_authorization_url(redirect_uri="https://app.example.com/cb")
        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("some-code"), state=pending.state), pending_state=pending
            )
        assert exc_info.value.kind is FailureKind.SERVER_ERROR
        # The code may have been consumed, so the same exchange is never repeated.
        assert exc_info.value.retryable is False

    async def test_refresh_invalid_grant_exposes_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "invalid_grant", "error_description": "Token revoked"},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("revoked-refresh"))
        assert exc_info.value.error_code == "invalid_grant"

    async def test_refresh_invalid_client_exposes_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=401,
            json={"error": "invalid_client"},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("bad-refresh"))
        assert exc_info.value.error_code == "invalid_client"

    async def test_refresh_unauthorized_client_exposes_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "unauthorized_client"},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("bad-refresh"))
        assert exc_info.value.error_code == "unauthorized_client"

    async def test_refresh_transient_error_exposes_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=500,
            json={"error": "server_error"},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == "server_error"

    async def test_refresh_network_error_has_empty_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_exception(httpx.ConnectError("Connection refused"))
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""

    async def test_refresh_server_error_without_body_has_empty_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=503,
            text="Service Unavailable",
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""

    @pytest.mark.parametrize(
        "content",
        [b'["maintenance"]', b"[" * 100_000 + b"]" * 100_000],
        ids=["not an object", "deeply nested"],
    )
    async def test_refresh_server_error_with_unusable_body_keeps_status_prefix(
        self, httpx_mock: HTTPXMock, content: bytes
    ) -> None:
        """A failure body that holds no error object leaves the status as the whole message."""
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=503, content=content)
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""
        assert str(exc_info.value) == "HTTP 503"

    @pytest.mark.parametrize(
        "content",
        [b"not json", b"[" * 100_000 + b"]" * 100_000],
        ids=["not JSON", "deeply nested"],
    )
    async def test_refresh_unreadable_success_body_is_reported(self, httpx_mock: HTTPXMock, content: bytes) -> None:
        """A success body that cannot be decoded is reported as unreadable, with no chain to the decoder."""
        httpx_mock.add_response(url="https://provider.example.com/token", status_code=200, content=content)
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert str(exc_info.value) == "token response could not be read"
        assert exc_info.value.kind is FailureKind.REFUSED
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    @pytest.mark.parametrize(
        ("status", "kind", "retryable"),
        [
            (400, FailureKind.REJECTED, False),
            (401, FailureKind.REJECTED, False),
            (429, FailureKind.SERVER_ERROR, True),
            (503, FailureKind.SERVER_ERROR, True),
        ],
    )
    async def test_refresh_keeps_an_error_status_when_the_body_does_not_arrive(
        self, status: int, kind: FailureKind, retryable: bool
    ) -> None:
        """A grant the endpoint refused stays refused, so a caller does not present it again."""

        def failing(url: str) -> httpx.AsyncBaseTransport:
            return LazyBodyTransport(FailingByteStream(), status=status)

        client = OAuthClient(config=_make_config(), transport_factory=failing)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert str(exc_info.value) == f"HTTP {status}"
        assert exc_info.value.kind is kind
        assert exc_info.value.retryable is retryable
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    async def test_refresh_reports_a_success_whose_body_does_not_arrive_as_unreachable(self) -> None:
        """A success states no refusal, so the failed read is the only failure there is to report."""

        def failing(url: str) -> httpx.AsyncBaseTransport:
            return LazyBodyTransport(FailingByteStream(), status=200)

        client = OAuthClient(config=_make_config(), transport_factory=failing)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.kind is FailureKind.UNREACHABLE
        assert exc_info.value.retryable is True

    async def test_refresh_reports_a_failure_before_any_response_as_unexpected(self) -> None:
        """Only a response that arrived can have an unreadable body, so an earlier fault is not one."""

        def refusing(url: str) -> httpx.AsyncBaseTransport:
            msg = f"refusing to dial {url}"
            raise ValueError(msg)

        client = OAuthClient(config=_make_config(), transport_factory=refusing)
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))

        assert str(exc_info.value) == "request failed"
        assert exc_info.value.kind is FailureKind.UNEXPECTED
        assert "provider.example.com" not in str(exc_info.value), "a refusing factory names the URL it refused"
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    async def test_refresh_non_string_error_value_has_empty_error_code(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=500,
            json={"error": []},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""

    async def test_refresh_non_string_error_description_omitted_from_message(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=500,
            json={"error": "server_error", "error_description": {"nested": "obj"}},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == "server_error"
        assert str(exc_info.value) == "HTTP 500"

    async def test_refresh_error_description_without_error_code_states_the_status(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=500,
            json={"error_description": "backend unavailable"},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""
        assert str(exc_info.value) == "HTTP 500"

    async def test_refresh_permanent_error_non_string_description_omitted_from_message(
        self, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={
                "error": "invalid_grant",
                "error_description": {"nested": "obj", "leak": "SECRET-ISH-DATA"},
            },
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("revoked-refresh"))
        assert exc_info.value.error_code == "invalid_grant"
        assert str(exc_info.value) == "HTTP 400"
        assert "SECRET-ISH-DATA" not in str(exc_info.value)

    async def test_refresh_non_string_error_in_oauth_error_body_has_empty_error_code(
        self, httpx_mock: HTTPXMock
    ) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": {"code": "invalid_grant", "leak": "SECRET-ISH-DATA"}},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""
        assert "SECRET-ISH-DATA" not in str(exc_info.value)
        assert str(exc_info.value) == "HTTP 400"

    async def test_refresh_empty_error_code_keeps_a_descriptive_message(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": ""},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""
        assert str(exc_info.value) == "HTTP 400"

    async def test_refresh_empty_error_code_with_a_description_states_the_status(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            status_code=400,
            json={"error": "", "error_description": "authorization code expired"},
        )
        client = OAuthClient(config=_make_config())
        with pytest.raises(TokenRefreshError) as exc_info:
            await client.refresh_token(refresh_token=SecretToken("some-refresh"))
        assert exc_info.value.error_code == ""
        assert str(exc_info.value) == "HTTP 400"


class TestARefreshResponseIdToken:
    """OpenID Connect Core section 12.2 holds a refresh response's ID token to the claims of the original."""

    REVOKE_URL = "https://provider.example.com/revoke"

    async def _refresh(
        self, httpx_mock: HTTPXMock, claims: object, issuer: str | None = None, revocation_url: str | None = None
    ) -> FreshTokenSet:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-new",
                "token_type": "Bearer",
                "refresh_token": "refresh-new",
                "id_token": _id_token(claims),
            },
            is_optional=True,
        )
        client = OAuthClient(config=_make_config(issuer=issuer, revocation_url=revocation_url))
        return await client.refresh_token(SecretToken("refresh-old"))

    def _revoked(self, httpx_mock: HTTPXMock) -> list[str]:
        return [
            parse_qs(request.content.decode())["token"][0] for request in httpx_mock.get_requests(url=self.REVOKE_URL)
        ]

    async def test_a_token_issued_to_this_client_is_accepted(self, httpx_mock: HTTPXMock) -> None:
        tokens = await self._refresh(httpx_mock, _openid_claims())
        assert tokens.access_token.get_secret_value() == "access-new"

    @pytest.mark.parametrize(
        ("claims", "message"),
        [
            pytest.param({"aud": "other-client"}, "audience does not include this client", id="another audience"),
            pytest.param({"exp": time.time() - 120}, "has expired", id="expired"),
            pytest.param({"azp": "other-client"}, "authorized party is not this client", id="another party"),
        ],
    )
    async def test_a_token_not_issued_to_this_client_is_refused(
        self, httpx_mock: HTTPXMock, claims: dict[str, object], message: str
    ) -> None:
        with pytest.raises(TokenRefreshError, match=message) as exc_info:
            await self._refresh(httpx_mock, _openid_claims(**claims))

        assert exc_info.value.kind is FailureKind.REFUSED
        assert exc_info.value.retryable is False

    async def test_a_token_naming_another_issuer_is_refused(self, httpx_mock: HTTPXMock) -> None:
        with pytest.raises(TokenRefreshError, match="issuer does not match"):
            await self._refresh(
                httpx_mock,
                _openid_claims(iss="https://other.example.com"),
                issuer="https://provider.example.com",
            )

    async def test_a_token_that_cannot_be_read_is_refused(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-new", "token_type": "Bearer", "id_token": "not-a-token"},
        )
        with pytest.raises(TokenRefreshError, match="ID token could not be read"):
            await OAuthClient(config=_make_config()).refresh_token(SecretToken("refresh-old"))

    @pytest.mark.parametrize("response", [{}, {"id_token": None}], ids=["absent", "null"])
    async def test_a_response_carrying_no_id_token_is_accepted(
        self, httpx_mock: HTTPXMock, response: dict[str, object]
    ) -> None:
        """A refresh response need carry no ID token, so one that carries none states nothing to check."""
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"access_token": "access-new", "token_type": "Bearer", **response},
        )
        tokens = await OAuthClient(config=_make_config()).refresh_token(SecretToken("refresh-old"))
        assert tokens.access_token.get_secret_value() == "access-new"

    async def test_a_refused_response_revokes_what_it_issued(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)

        with pytest.raises(TokenRefreshError):
            await self._refresh(httpx_mock, _openid_claims(aud="other-client"), revocation_url=self.REVOKE_URL)

        assert sorted(self._revoked(httpx_mock)) == ["access-new", "refresh-new"]

    async def test_a_refused_response_spares_the_token_it_was_given(self, httpx_mock: HTTPXMock) -> None:
        """A provider may repeat the token it was sent, which the caller still holds."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={
                "access_token": "access-new",
                "token_type": "Bearer",
                "refresh_token": "refresh-old",
                "id_token": _id_token(_openid_claims(aud="other-client")),
            },
        )
        client = OAuthClient(config=_make_config(revocation_url=self.REVOKE_URL))

        with pytest.raises(TokenRefreshError):
            await client.refresh_token(SecretToken("refresh-old"))

        assert self._revoked(httpx_mock) == ["access-new"]


class TestRevokeToken:
    async def test_a_config_carrying_no_revocation_endpoint_states_the_condition(self, httpx_mock: HTTPXMock) -> None:
        """A provider advertising none is no fault of the caller's, so the refusal states no cause."""
        client = OAuthClient(config=_make_config(revocation_url=None))

        with pytest.raises(ConfigurationError, match="carries no revocation endpoint") as caught:
            await client.revoke_token(token=SecretToken("access-token"))

        assert "not configured" not in str(caught.value)
        assert httpx_mock.get_requests() == []

    async def test_a_callers_own_handler_is_never_reached_without_a_revocation_endpoint(self) -> None:
        """The handler is the caller's, so this library refuses before handing it a token to send."""
        reached = False

        class Handler:
            async def revoke(self, token: SecretToken, config: ProviderConfig) -> bool:
                nonlocal reached
                reached = True
                return True

        client = OAuthClient(config=_make_config(revocation_url=None), revocation_handler=Handler())

        with pytest.raises(ConfigurationError, match="carries no revocation endpoint"):
            await client.revoke_token(token=SecretToken("access-token"))

        assert not reached

    async def test_a_token_supplied_as_plain_text_is_refused(self, httpx_mock: HTTPXMock) -> None:
        """A plain string is a frame local for the whole call, so it is refused before any request."""
        client = OAuthClient(config=_make_config(revocation_url="https://provider.example.com/revoke"))

        with pytest.raises(ConfigurationError, match="wrapped") as caught:
            await client.revoke_token("plain-text-token")  # ty: ignore[invalid-argument-type]

        assert "plain-text-token" not in str(caught.value)
        assert httpx_mock.get_requests() == []

    async def test_successful_revocation(self, httpx_mock):
        from apron_auth.providers._revocation import StandardRevocationHandler

        httpx_mock.add_response(url="https://provider.example.com/revoke", status_code=200)
        config = _make_config(revocation_url="https://provider.example.com/revoke")
        handler = StandardRevocationHandler()
        client = OAuthClient(config=config, revocation_handler=handler)
        result = await client.revoke_token(token=SecretToken("access-token"))
        assert result is True

    async def test_a_handler_that_states_the_token_as_text_fails_instead_of_reporting_success(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """A handler written for a plain token sent a masked value, which an endpoint accepts as revoked.

        RFC 7009 section 2.2 answers one status for a token the endpoint does not recognize, so a
        masked value read as a completed revocation while the grant stayed live.
        """

        class HandlerWrittenForAPlainToken:
            async def revoke(self, token: object, config: ProviderConfig) -> bool:
                httpx.Request("POST", "https://provider.example.com/revoke", data={"token": token})
                return True

        config = _make_config(revocation_url="https://provider.example.com/revoke")
        client = OAuthClient(config=config, revocation_handler=HandlerWrittenForAPlainToken())

        with pytest.raises(RevocationError) as exc_info:
            await client.revoke_token(token=SecretToken("access-token"))

        assert exc_info.value.retryable is False
        assert httpx_mock.get_requests() == []

    async def test_revocation_with_default_handler(self, httpx_mock):
        httpx_mock.add_response(url="https://provider.example.com/revoke", status_code=200)
        config = _make_config(revocation_url="https://provider.example.com/revoke")
        client = OAuthClient(config=config)
        result = await client.revoke_token(token=SecretToken("access-token"))
        assert result is True

    async def test_revocation_default_handler_uses_transport_factory(self):
        """revoke_token's fallback handler routes through the client's transport_factory.

        Closes the SSRF seam gap: the revocation URL is server-supplied, so the
        default handler must honor the same transport_factory as the token request.
        """
        calls: list[str] = []

        def responder(request: httpx.Request) -> httpx.Response:
            del request
            return httpx.Response(200)

        def factory(url: str) -> httpx.MockTransport:
            calls.append(url)
            return httpx.MockTransport(responder)

        config = _make_config(revocation_url="https://provider.example.com/revoke")
        client = OAuthClient(config=config, transport_factory=factory)
        result = await client.revoke_token(token=SecretToken("access-token"))
        assert result is True
        assert calls == ["https://provider.example.com/revoke"]

    async def test_a_named_provider_revokes_through_its_own_handler(self, httpx_mock):
        """A caller who passes no handler used to get RFC 7009 revocation, which is wrong for Slack."""
        httpx_mock.add_response(url="https://slack.com/api/auth.revoke", json={"ok": True, "revoked": True})
        config = ProviderConfig(
            provider=Provider.SLACK,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url="https://slack.com/api/oauth.v2.access",
            revocation_url="https://slack.com/api/auth.revoke",
        )
        client = OAuthClient(config=config)

        assert await client.revoke_token(token=SecretToken("xoxp-live")) is True

        request = httpx_mock.get_request()
        assert request.headers["Authorization"] == "Bearer xoxp-live"
        assert b"token=" not in request.content

    async def test_a_handler_the_caller_passes_overrides_the_providers(self):
        """The override is how a named provider's token is revoked through a handler of your own."""
        revoked: list[str] = []

        class MyHandler:
            async def revoke(self, token: SecretToken, config) -> bool:
                del config
                revoked.append(token.get_secret_value())
                return True

        config = ProviderConfig(
            provider=Provider.SLACK,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url="https://slack.com/api/oauth.v2.access",
            revocation_url="https://slack.com/api/auth.revoke",
        )
        client = OAuthClient(config=config, revocation_handler=MyHandler())

        assert await client.revoke_token(token=SecretToken("xoxp-live")) is True
        assert revoked == ["xoxp-live"]

    async def test_a_provider_taking_rfc_7009_still_honors_the_transport_factory(self):
        """A provider naming no handler of its own must keep the caller's DNS pinning."""
        calls: list[str] = []

        def factory(url: str) -> httpx.MockTransport:
            calls.append(url)
            return httpx.MockTransport(lambda request: httpx.Response(200))

        config = ProviderConfig(
            provider=Provider.LINEAR,
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://linear.app/oauth/authorize",
            token_url="https://api.linear.app/oauth/token",
            revocation_url="https://api.linear.app/oauth/revoke",
            scope_separator=",",
        )
        client = OAuthClient(config=config, transport_factory=factory)

        assert await client.revoke_token(token=SecretToken("access-token")) is True
        assert calls == ["https://api.linear.app/oauth/revoke"]

    async def test_revocation_failure_raises(self, httpx_mock):
        httpx_mock.add_response(url="https://provider.example.com/revoke", status_code=503)
        config = _make_config(revocation_url="https://provider.example.com/revoke")
        client = OAuthClient(config=config)
        with pytest.raises(RevocationError):
            await client.revoke_token(token=SecretToken("access-token"))

    async def test_revocation_handler_exception_wrapped(self):
        class BrokenHandler:
            async def revoke(self, token: SecretToken, config) -> bool:
                msg = "something unexpected"
                raise RuntimeError(msg)

        config = _make_config(revocation_url="https://provider.example.com/revoke")
        client = OAuthClient(config=config, revocation_handler=BrokenHandler())
        with pytest.raises(RevocationError, match="^Failed to revoke token$") as exc_info:
            await client.revoke_token(token=SecretToken("access-token"))
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    async def test_revocation_error_not_double_wrapped(self):
        class ErrorHandler:
            async def revoke(self, token: SecretToken, config) -> bool:
                raise RevocationError("handler error", kind=FailureKind.REJECTED)

        config = _make_config(revocation_url="https://provider.example.com/revoke")
        client = OAuthClient(config=config, revocation_handler=ErrorHandler())
        with pytest.raises(RevocationError, match="handler error") as exc_info:
            await client.revoke_token(token=SecretToken("access-token"))
        assert exc_info.value.__cause__ is None


class TestFetchIdentity:
    async def test_a_token_set_reloaded_from_storage_is_refused(self, httpx_mock: HTTPXMock) -> None:
        config = _make_config(
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
        )
        client = OAuthClient(config=config)
        stored = TokenSet.model_validate({"access_token": SecretToken("access-abc"), "extras": {"id_token": "id-jwt"}})

        with pytest.raises(ConfigurationError, match="reloaded from storage"):
            await client.fetch_identity(stored)

        assert httpx_mock.get_requests() == []

    async def test_google_identity_resolved_from_the_provider(self, httpx_mock):
        httpx_mock.add_response(
            url="https://www.googleapis.com/oauth2/v3/userinfo",
            json={
                "sub": "google-user-123",
                "email": "user@example.com",
                "email_verified": True,
                "name": "Test User",
                "picture": "https://example.com/avatar.png",
            },
        )
        config = _make_config(
            provider=Provider.GOOGLE,
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="google",
            subject="google-user-123",
            email="user@example.com",
            email_verified=True,
            name="Test User",
            avatar_url="https://example.com/avatar.png",
            raw={
                "sub": "google-user-123",
                "email": "user@example.com",
                "email_verified": True,
                "name": "Test User",
                "picture": "https://example.com/avatar.png",
            },
        )

    async def test_github_identity_derives_verified_primary_email(self, httpx_mock):
        httpx_mock.add_response(
            url="https://api.github.com/user",
            json={
                "id": 42,
                "login": "octocat",
                "name": "Octo Cat",
                "email": None,
                "avatar_url": "https://example.com/octo.png",
            },
        )
        httpx_mock.add_response(
            url="https://api.github.com/user/emails",
            json=[
                {"email": "secondary@example.com", "verified": True, "primary": False},
                {"email": "primary@example.com", "verified": True, "primary": True},
            ],
        )
        config = _make_config(
            provider=Provider.GITHUB,
            authorize_url="https://github.com/login/oauth/authorize",
            token_url="https://github.com/login/oauth/access_token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity.provider == "github"
        assert identity.subject == "42"
        assert identity.email == "primary@example.com"
        assert identity.email_verified is True
        assert identity.username == "octocat"
        assert identity.name == "Octo Cat"
        # OAuth Apps issue user-scoped tokens — there is no normalized
        # tenancy concept. Assert ``()`` explicitly so a future change
        # that synthesizes a tenant from org membership trips this test.
        assert identity.tenancies == ()

    async def test_fetch_identity_unsupported_provider_raises(self):
        config = _make_config(
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        client = OAuthClient(config=config)

        with pytest.raises(IdentityNotSupportedError):
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

    async def test_a_config_on_a_provider_host_that_names_no_provider_gets_no_handler(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """The named provider decides the handler, so endpoints on a provider's own hosts do not."""
        config = _make_config(
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
        )
        client = OAuthClient(config=config)

        with pytest.raises(IdentityNotSupportedError):
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert httpx_mock.get_requests() == []

    async def test_endpoints_outside_the_named_provider_are_refused(self, httpx_mock: HTTPXMock) -> None:
        """A config whose endpoints are not the named provider's is refused before any request."""
        config = _make_config(
            provider=Provider.GOOGLE,
            authorize_url="https://attacker.example.com/authorize",
            token_url="https://attacker.example.com/token",
        )
        client = OAuthClient(config=config)

        with pytest.raises(ConfigurationError, match="Google") as exc_info:
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert not isinstance(exc_info.value, IdentityNotSupportedError)
        assert exc_info.value.kind is FailureKind.CONFIGURATION
        assert httpx_mock.get_requests() == []

    async def test_a_config_that_allows_no_handler_of_its_own_is_unsupported(self, httpx_mock: HTTPXMock) -> None:
        """The opt-out holds for a config that names a provider, so nothing reaches that provider's API."""
        config = _make_config(
            provider=Provider.GOOGLE,
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            use_builtin_identity_handler=False,
        )
        client = OAuthClient(config=config)

        with pytest.raises(IdentityNotSupportedError):
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert httpx_mock.get_requests() == []

    async def test_a_configured_handler_serves_a_config_that_allows_no_other(self) -> None:
        """The opt-out leaves the caller's own handler as the one source of identity."""

        class DummyIdentityHandler:
            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                return IdentityProfile(email="custom@example.com")

        config = _make_config(
            provider=Provider.GOOGLE,
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
            use_builtin_identity_handler=False,
        )
        client = OAuthClient(config=config, identity_handler=DummyIdentityHandler())

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity.email == "custom@example.com"

    async def test_an_explicit_handler_serves_endpoints_outside_the_named_provider(self) -> None:
        """A caller's own handler establishes identity for a config the host check refuses."""

        class DummyIdentityHandler:
            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                return IdentityProfile(email="custom@example.com")

        config = _make_config(
            provider=Provider.SALESFORCE,
            authorize_url="https://login.acme.example/services/oauth2/authorize",
            token_url="https://login.acme.example/services/oauth2/token",
        )
        client = OAuthClient(config=config, identity_handler=DummyIdentityHandler())

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity.email == "custom@example.com"

    async def test_a_configured_handler_that_is_falsy_is_still_used(self) -> None:
        """A handler is taken when it is present, so one that is falsy is not passed over."""

        class EmptyIdentityHandler:
            def __bool__(self) -> bool:
                return False

            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                return IdentityProfile(email="falsy@example.com")

        config = _make_config(
            provider=Provider.GOOGLE,
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
        )
        client = OAuthClient(config=config, identity_handler=EmptyIdentityHandler())

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity.email == "falsy@example.com"

    async def test_fetch_identity_custom_handler(self):
        class DummyIdentityHandler:
            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                assert material.access_token.get_secret_value() == "access-abc"
                assert config.client_id == "test-client"
                return IdentityProfile(email="custom@example.com")

        config = _make_config(
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        client = OAuthClient(config=config, identity_handler=DummyIdentityHandler())

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity.email == "custom@example.com"

    async def test_fetch_identity_builds_the_handler_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The client keeps the handler it built, so a handler's caches serve every sign-in."""
        built: list[object] = []

        class DummyIdentityHandler:
            def __init__(self, *, transport_factory: object = None) -> None:
                built.append(self)

            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                return IdentityProfile(email="resolved@example.com")

        monkeypatch.setattr("apron_auth.providers.google.GoogleIdentityHandler", DummyIdentityHandler)
        client = OAuthClient(
            config=_make_config(
                provider=Provider.GOOGLE,
                authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
                token_url="https://oauth2.googleapis.com/token",
            )
        )

        await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))
        await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert len(built) == 1

    async def test_fetch_identity_provider_error_wrapped(self, httpx_mock):
        httpx_mock.add_response(
            url="https://www.googleapis.com/oauth2/v3/userinfo",
            status_code=401,
            json={"error": "invalid_token"},
        )
        config = _make_config(
            provider=Provider.GOOGLE,
            authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
            token_url="https://oauth2.googleapis.com/token",
        )
        client = OAuthClient(config=config)

        with pytest.raises(IdentityFetchError, match="Failed to fetch Google identity"):
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("bad-token")))

    async def test_microsoft_identity_resolved_from_the_provider(self, httpx_mock):
        httpx_mock.add_response(
            url="https://graph.microsoft.com/oidc/userinfo",
            json={
                "sub": "ms-user-123",
                "email": "user@example.com",
                "name": "Test User",
                "picture": "https://example.com/avatar.png",
            },
        )
        config = _make_config(
            provider=Provider.MICROSOFT,
            authorize_url="https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            token_url="https://login.microsoftonline.com/common/oauth2/v2.0/token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="microsoft",
            subject="ms-user-123",
            email="user@example.com",
            email_verified=None,
            name="Test User",
            avatar_url="https://example.com/avatar.png",
            raw={
                "sub": "ms-user-123",
                "email": "user@example.com",
                "name": "Test User",
                "picture": "https://example.com/avatar.png",
            },
        )

    async def test_atlassian_identity_resolved_from_the_provider(self, httpx_mock):
        payload = {
            "account_id": "557058:abc-123",
            "email": "user@example.com",
            "name": "Test User",
            "nickname": "tuser",
            "picture": "https://example.com/avatar.png",
            "account_type": "atlassian",
            "account_status": "active",
        }
        httpx_mock.add_response(url="https://api.atlassian.com/me", json=payload)
        httpx_mock.add_response(
            url="https://api.atlassian.com/oauth/token/accessible-resources",
            json=[],
        )
        config = _make_config(
            provider=Provider.ATLASSIAN,
            authorize_url="https://auth.atlassian.com/authorize",
            token_url="https://auth.atlassian.com/oauth/token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="atlassian",
            subject="557058:abc-123",
            email="user@example.com",
            email_verified=None,
            name="Test User",
            username="tuser",
            avatar_url="https://example.com/avatar.png",
            tenancies=(),
            raw=payload,
        )

    async def test_typeform_identity_resolved_from_the_provider(self, httpx_mock):
        payload = {
            "alias": "octouser",
            "email": "user@example.com",
            "language": "en",
        }
        httpx_mock.add_response(url="https://api.typeform.com/me", json=payload)
        config = _make_config(
            provider=Provider.TYPEFORM,
            authorize_url="https://api.typeform.com/oauth/authorize",
            token_url="https://api.typeform.com/oauth/token",
            use_pkce=False,
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="typeform",
            subject=None,
            email="user@example.com",
            email_verified=None,
            name=None,
            username="octouser",
            avatar_url=None,
            raw=payload,
        )

    async def test_typeform_scope_not_granted_propagates_from_token_set(self) -> None:
        config = _make_config(
            provider=Provider.TYPEFORM,
            authorize_url="https://api.typeform.com/oauth/authorize",
            token_url="https://api.typeform.com/oauth/token",
            scopes=["accounts:read", "forms:read"],
            use_pkce=False,
        )
        client = OAuthClient(config=config)

        with pytest.raises(IdentityScopeNotGrantedError):
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc"), scope="forms:read"))

    async def test_notion_identity_resolved_from_the_provider(self, httpx_mock):
        payload = {
            "object": "user",
            "id": "11111111-1111-1111-1111-111111111111",
            "name": "Integration Bot",
            "avatar_url": "https://example.com/notion-bot.png",
            "type": "bot",
            "bot": {
                "owner": {
                    "type": "user",
                    "user": {
                        "id": "22222222-2222-2222-2222-222222222222",
                        "name": "Notion Owner",
                        "person": {"email": "owner@example.com"},
                    },
                },
                "workspace_id": "33333333-3333-3333-3333-333333333333",
                "workspace_name": "Example Workspace",
            },
        }
        httpx_mock.add_response(url="https://api.notion.com/v1/users/me", json=payload)
        config = _make_config(
            provider=Provider.NOTION,
            authorize_url="https://api.notion.com/v1/oauth/authorize",
            token_url="https://api.notion.com/v1/oauth/token",
            token_endpoint_auth_method="client_secret_basic",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="notion",
            subject="22222222-2222-2222-2222-222222222222",
            email="owner@example.com",
            email_verified=None,
            name="Notion Owner",
            username=None,
            avatar_url="https://example.com/notion-bot.png",
            tenancies=(
                TenancyContext(
                    id="33333333-3333-3333-3333-333333333333",
                    name="Example Workspace",
                ),
            ),
            raw=payload,
        )

    async def test_salesforce_identity_resolved_from_the_provider(self, httpx_mock):
        payload = {
            "sub": "https://login.salesforce.com/id/00Dxx0000001gZWEAY/005xx000001SwiUAAS",
            "email": "user@example.com",
            "email_verified": True,
            "name": "Test User",
            "nickname": "tuser",
            "picture": "https://example.com/avatar.png",
            "user_id": "005xx000001SwiUAAS",
            "organization_id": "00Dxx0000001gZWEAY",
            "urls": {"rest": "https://acme.my.salesforce.com/services/data/v{version}/"},
        }
        httpx_mock.add_response(url="https://login.salesforce.com/services/oauth2/userinfo", json=payload)
        config = _make_config(
            provider=Provider.SALESFORCE,
            authorize_url="https://login.salesforce.com/services/oauth2/authorize",
            token_url="https://login.salesforce.com/services/oauth2/token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="salesforce",
            subject="https://login.salesforce.com/id/00Dxx0000001gZWEAY/005xx000001SwiUAAS",
            email="user@example.com",
            email_verified=True,
            name="Test User",
            username="tuser",
            avatar_url="https://example.com/avatar.png",
            tenancies=(
                TenancyContext(
                    id="00Dxx0000001gZWEAY",
                    domain="login.salesforce.com",
                ),
            ),
            raw=payload,
        )

    async def test_salesforce_my_domain_identity_resolved_from_the_provider(self, httpx_mock):
        httpx_mock.add_response(
            url="https://acme.my.salesforce.com/services/oauth2/userinfo",
            json={"sub": "https://acme.my.salesforce.com/id/X/Y", "email": "user@acme.com"},
        )
        config = _make_config(
            provider=Provider.SALESFORCE,
            authorize_url="https://acme.my.salesforce.com/services/oauth2/authorize",
            token_url="https://acme.my.salesforce.com/services/oauth2/token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity.provider == "salesforce"
        assert identity.email == "user@acme.com"

    async def test_linear_identity_resolved_from_the_provider(self, httpx_mock):
        viewer = {
            "id": "user-123",
            "name": "Linear User",
            "displayName": "luser",
            "email": "user@example.com",
            "avatarUrl": "https://example.com/avatar.png",
        }
        httpx_mock.add_response(
            url="https://api.linear.app/graphql",
            json={"data": {"viewer": viewer}},
        )
        config = _make_config(
            provider=Provider.LINEAR,
            authorize_url="https://linear.app/oauth/authorize",
            token_url="https://api.linear.app/oauth/token",
        )
        client = OAuthClient(config=config)

        identity = await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert identity == IdentityProfile(
            provider="linear",
            subject="user-123",
            email="user@example.com",
            email_verified=None,
            name="Linear User",
            username="luser",
            avatar_url="https://example.com/avatar.png",
            raw=viewer,
        )

    async def test_a_handlers_configuration_fault_stays_one(self) -> None:
        """One condition keeps one class, so a config fault a handler finds is not an identity failure."""

        class RefusingHandler:
            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                msg = "the configured endpoints are not this provider's"
                raise ConfigurationError(msg)

        config = _make_config(
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        client = OAuthClient(config=config, identity_handler=RefusingHandler())

        with pytest.raises(ConfigurationError, match="not this provider's") as exc_info:
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))

        assert not isinstance(exc_info.value, IdentityFetchError)
        assert exc_info.value.kind is FailureKind.CONFIGURATION
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None

    async def test_fetch_identity_custom_handler_unexpected_error_wrapped(self):
        class BoomHandler:
            async def fetch_identity(self, material: IdentityMaterial, config: ProviderConfig) -> IdentityProfile:
                raise RuntimeError("boom")

        config = _make_config(
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
        )
        client = OAuthClient(config=config, identity_handler=BoomHandler())

        with pytest.raises(IdentityFetchError, match="^Failed to fetch identity$") as exc_info:
            await client.fetch_identity(FreshTokenSet(access_token=SecretToken("access-abc")))
        assert exc_info.value.__cause__ is None
        assert exc_info.value.__context__ is None


class TestAuthorizationUrlRedirectCredential:
    async def test_refuses_an_override_whose_authority_carries_a_credential(self) -> None:
        """The override reaches no model, so the request would carry the credential into the provider's log."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="https://app.example.com/cb",
        )

        with pytest.raises(ConfigurationError, match="must not carry userinfo"):
            await OAuthClient(config).get_authorization_url(
                redirect_uri="https://operator:sesame@app.example.com/cb"  # pragma: allowlist secret
            )

    @pytest.mark.parametrize(
        "redirect_uri",
        [
            pytest.param("https://app.example.com/cb#section", id="a-named-fragment"),
            pytest.param("https://app.example.com/cb#", id="an-empty-fragment"),
        ],
    )
    async def test_refuses_an_override_that_carries_a_fragment(self, redirect_uri: str) -> None:
        """The override is recorded on the pending state, which is where the rule refuses it."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="https://app.example.com/cb",
        )

        with pytest.raises(ConfigurationError, match="redirect_uri must not contain a fragment"):
            await OAuthClient(config).get_authorization_url(redirect_uri=redirect_uri)

    async def test_refuses_an_override_that_states_no_tls(self) -> None:
        """The authorization code arrives at this URI, so a public network must not carry it in the clear."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="https://app.example.com/cb",
        )

        with pytest.raises(ConfigurationError, match="redirect_uri must use https"):
            await OAuthClient(config).get_authorization_url(redirect_uri="http://app.example.com/cb")

    async def test_accepts_a_loopback_override_over_plain_http(self) -> None:
        """A native client listens on the loopback interface, where no network carries the code."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="https://app.example.com/cb",
        )

        url, pending = await OAuthClient(config).get_authorization_url(redirect_uri="http://127.0.0.1:8080/cb")

        assert pending.redirect_uri == "http://127.0.0.1:8080/cb"
        assert "127.0.0.1" in url

    async def test_accepts_an_override_the_config_accepts_plain_http_for(self) -> None:
        """A config that states the waiver covers the field, whichever URI the call supplies for it."""
        config = ProviderConfig.unsafe.allow_plain_http(
            "redirect_uri",
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="http://app.example.com/cb",
        )

        _, pending = await OAuthClient(config).get_authorization_url(redirect_uri="http://other.example.com/cb")

        assert pending.redirect_uri == "http://other.example.com/cb"

    @pytest.mark.parametrize(
        "override",
        [
            pytest.param("javascript:alert(document.cookie)", id="javascript"),
            pytest.param("file:///etc/passwd", id="file"),
            pytest.param("ws://app.example.com/cb", id="websocket"),
            pytest.param("data:text/html,<script></script>", id="data"),
            pytest.param("com.example.app:/cb", id="private-use scheme"),
            pytest.param("not a url at all", id="no scheme"),
        ],
    )
    async def test_a_waiver_for_the_field_accepts_plain_http_and_nothing_else(self, override: str) -> None:
        """The waiver names plain http, and this URI is the one the library hands to a browser."""
        config = ProviderConfig.unsafe.allow_plain_http(
            "redirect_uri",
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="http://app.example.com/cb",
        )

        with pytest.raises(ConfigurationError, match="redirect_uri must use https"):
            await OAuthClient(config).get_authorization_url(redirect_uri=override)

    async def test_reports_a_malformed_override_as_malformed(self) -> None:
        """A URL with no credential at all must not be reported as carrying one."""
        config = ProviderConfig(
            client_id="cid",
            client_secret=SecretStr("csec"),  # pragma: allowlist secret
            authorize_url="https://provider.example.com/authorize",
            token_url="https://provider.example.com/token",
            redirect_uri="https://app.example.com/cb",
        )

        with pytest.raises(ConfigurationError, match="redirect_uri is malformed"):
            await OAuthClient(config).get_authorization_url(redirect_uri="https://[::1/cb")


class TestAResponseThatStatesNoAccessToken:
    """RFC 6749 section 5.1 requires the field, so a response without it carries no token to return."""

    async def test_an_exchange_refuses_it(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(
            url="https://provider.example.com/token",
            json={"ok": True, "authed_user": {"id": "U1", "access_token": "xoxp-USER"}},
        )
        client = OAuthClient(config=_make_oauth_config())

        with pytest.raises(TokenExchangeError) as exc_info:
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert "xoxp-USER" not in str(exc_info.value)

    async def test_a_refresh_refuses_it(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url="https://provider.example.com/token", json={"ok": True})
        client = OAuthClient(config=_make_oauth_config())

        with pytest.raises(TokenRefreshError):
            await client.refresh_token(SecretToken("refresh-xyz"))

    async def test_a_refused_refresh_keeps_the_grant_the_caller_still_holds(self, httpx_mock: HTTPXMock) -> None:
        """A refresh response can repeat the token it was sent, so revoking it would end a usable grant."""
        revoke_url = "https://provider.example.com/revoke"
        httpx_mock.add_response(
            url="https://provider.example.com/token", json={"ok": True, "refresh_token": "callers-own-refresh"}
        )
        client = OAuthClient(config=_make_oauth_config(revocation_url=revoke_url))

        with pytest.raises(TokenRefreshError):
            await client.refresh_token(SecretToken("callers-own-refresh"))

        assert httpx_mock.get_requests(url=revoke_url) == []

    async def test_the_refusal_revokes_the_refresh_token_it_cannot_use(self, httpx_mock: HTTPXMock) -> None:
        """A refused response must leave no token valid, so the refusal runs where revocation can."""
        revoke_url = "https://provider.example.com/revoke"
        httpx_mock.add_response(url=revoke_url)
        httpx_mock.add_response(
            url="https://provider.example.com/token", json={"ok": True, "refresh_token": "refresh-xyz"}
        )
        client = OAuthClient(config=_make_oauth_config(revocation_url=revoke_url))

        with pytest.raises(TokenExchangeError):
            await client.exchange_code(_callback(), pending_state=_pending_state())

        revoked = [
            parse_qs(request.content.decode())["token"][0] for request in httpx_mock.get_requests(url=revoke_url)
        ]
        assert revoked == ["refresh-xyz"]


class TestTheDerivedExpiry:
    """Deriving an absolute expiry from what a token states."""

    def test_an_expiry_is_taken_as_stated(self) -> None:
        assert _expires_at({"expires_at": 1700000000.0}) == 1700000000.0

    def test_a_lifetime_derives_an_expiry_when_none_is_stated(self) -> None:
        assert _expires_at({"expires_in": 60}) is not None

    def test_a_token_stating_neither_derives_nothing(self) -> None:
        assert _expires_at({}) is None

    @pytest.mark.parametrize("value", ["one hour", {"seconds": 60}, [60], True, float("inf")])
    def test_a_lifetime_that_is_not_a_finite_number_derives_nothing(self, value: object) -> None:
        """The derivation adds the lifetime to a clock reading, which a value of another type cannot enter."""
        assert _expires_at({"expires_in": value}) is None

    @pytest.mark.parametrize("value", ["soon", {"at": 1.0}, [1.0], True, float("nan")])
    def test_an_expiry_that_is_not_a_finite_number_states_none(self, value: object) -> None:
        assert _expires_at({"expires_at": value}) is None


class TestATopLevelFieldOfTheWrongType:
    """A provider's value is read onto its field only where it holds what that field states."""

    WRONG = [
        ("expires_at", "soon"),
        ("expires_at", [1.0]),
        ("expires_at", {"at": 1.0}),
        ("expires_in", "3600"),
        ("expires_in", "3600.5"),
        ("expires_in", "one hour"),
        ("expires_in", True),
        ("expires_in", [3600]),
        ("expires_in", {"seconds": 3600}),
        ("refresh_token", {"token": "r"}),
        ("refresh_token", ["r"]),
        ("scope", {"granted": "chat:write"}),
        ("scope", ["chat:write"]),
        ("token_type", 7),
        ("token_type", {"kind": "Bearer"}),
    ]

    async def _exchanged(self, httpx_mock: HTTPXMock, response: dict[str, object]) -> TokenSet:
        httpx_mock.add_response(url="https://provider.example.com/token", json=response)
        client = OAuthClient(config=_make_oauth_config())
        return await client.exchange_code(_callback(), pending_state=_pending_state())

    @pytest.mark.parametrize(("field", "value"), WRONG, ids=[f"{f}={v!r}" for f, v in WRONG])
    async def test_it_does_not_refuse_the_exchange(self, httpx_mock: HTTPXMock, field: str, value: object) -> None:
        """The exchange redeemed the code, so a refusal here would strand the access token it issued."""
        tokens = await self._exchanged(httpx_mock, {"access_token": "LIVE-TOKEN", field: value})

        assert tokens.access_token.get_secret_value() == "LIVE-TOKEN"

    @pytest.mark.parametrize(("field", "value"), WRONG, ids=[f"{f}={v!r}" for f, v in WRONG])
    async def test_it_is_carried_into_the_extras(self, httpx_mock: HTTPXMock, field: str, value: object) -> None:
        """Nothing the provider sent is dropped, so the value arrives as it was sent."""
        tokens = await self._exchanged(httpx_mock, {"access_token": "LIVE-TOKEN", field: value})

        assert tokens.extras[field] == value

    @pytest.mark.parametrize(("field", "value"), WRONG, ids=[f"{f}={v!r}" for f, v in WRONG])
    async def test_the_field_states_no_value(self, httpx_mock: HTTPXMock, field: str, value: object) -> None:
        """An attribute states what this library read, so one it could not read states nothing."""
        tokens = await self._exchanged(httpx_mock, {"access_token": "LIVE-TOKEN", field: value})

        expected = "Bearer" if field == "token_type" else None
        assert getattr(tokens, field) == expected

    async def test_a_lifetime_this_library_can_read_still_derives_the_expiry(self, httpx_mock: HTTPXMock) -> None:
        tokens = await self._exchanged(httpx_mock, {"access_token": "LIVE-TOKEN", "expires_in": 3600})

        assert tokens.expires_in == 3600
        assert tokens.expires_at is not None
        assert "expires_in" not in tokens.extras

    def test_the_named_fields_are_every_field_this_client_reads_from_a_response(self) -> None:
        """A field named nowhere here is read from no response, so its attribute keeps its default in silence."""
        # The client fills these three itself rather than reading a scalar of the same name off a response.
        filled_by_this_client = {"context", "extras", "user_token"}

        named = {"access_token", *_TOKEN_SET_NUMBERS, *_TOKEN_SET_STRINGS}

        assert named == set(TokenSet.model_fields) - filled_by_this_client

    async def test_a_numeric_string_lifetime_states_no_expiry(self, httpx_mock: HTTPXMock) -> None:
        """An expiry is derived from a lifetime this library read, so one it could not read derives none."""
        tokens = await self._exchanged(httpx_mock, {"access_token": "LIVE-TOKEN", "expires_in": "3600"})

        assert tokens.expires_at is None

    async def test_a_lifetime_that_is_not_a_number_states_no_lifetime(self, httpx_mock: HTTPXMock) -> None:
        """A boolean reads as a number in Python, so it is refused here rather than taken as one second."""
        tokens = await self._exchanged(httpx_mock, {"access_token": "LIVE-TOKEN", "expires_in": True})

        assert tokens.expires_in is None
        assert tokens.extras["expires_in"] is True


class TestTheUserTokenAProviderNests:
    """Slack issues the person's token inside ``authed_user``, where nothing generic reads or revokes it."""

    SLACK_TOKEN_URL = "https://slack.com/api/oauth.v2.access"
    REVOKE_URL = "https://slack.com/api/auth.revoke"

    BOT_AND_USER = {
        "ok": True,
        "access_token": "xoxb-BOT",
        "token_type": "bot",
        "scope": "channels:read",
        "team": {"id": "T1"},
        "authed_user": {"id": "U1", "scope": "chat:write", "access_token": "xoxp-USER", "token_type": "user"},
    }

    def _config(self, **overrides: object) -> ProviderConfig:
        return _make_config(
            provider=Provider.SLACK,
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            scopes=["channels:read"],
            **overrides,
        )

    async def _exchanged(
        self, httpx_mock: HTTPXMock, response: dict[str, object], created_at: float | None = None
    ) -> TokenSet:
        httpx_mock.add_response(url=self.SLACK_TOKEN_URL, json=response)
        client = OAuthClient(config=self._config())
        pending = _pending_state() if created_at is None else _pending_state(created_at=created_at)
        return await client.exchange_code(_callback(), pending_state=pending)

    async def test_it_is_read_into_a_typed_field(self, httpx_mock: HTTPXMock) -> None:
        tokens = await self._exchanged(httpx_mock, self.BOT_AND_USER)

        assert tokens.access_token.get_secret_value() == "xoxb-BOT"
        assert tokens.user_token == UserToken(
            access_token=SecretToken("xoxp-USER"), token_type="user", scope="chat:write", user_id="U1"
        )

    async def test_it_is_kept_out_of_the_extras(self, httpx_mock: HTTPXMock) -> None:
        """A token in a free dict is a token nothing names, so nothing revokes it."""
        tokens = await self._exchanged(httpx_mock, self.BOT_AND_USER)

        assert "authed_user" not in tokens.extras
        assert "xoxp-USER" not in json.dumps(tokens.extras)

    async def test_a_rotating_user_token_keeps_its_refresh_token_and_expiry(
        self, httpx_mock: HTTPXMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _freeze_client_clock(monkeypatch)
        response = {
            **self.BOT_AND_USER,
            "authed_user": {
                "id": "U1",
                "access_token": "xoxe.xoxp-USER",
                "token_type": "user",
                "refresh_token": "xoxe-1-REFRESH",
                "expires_in": 43200,
            },
        }

        tokens = await self._exchanged(httpx_mock, response, created_at=_NOW)

        assert tokens.user_token is not None
        assert tokens.user_token.refresh_token.get_secret_value() == "xoxe-1-REFRESH"
        assert tokens.user_token.expires_in == 43200
        assert tokens.user_token.expires_at == _NOW + 43200

    async def test_a_nested_field_the_model_does_not_name_is_kept(self, httpx_mock: HTTPXMock) -> None:
        """Nothing the provider sent is dropped, so a field added later is still reachable."""
        response = {**self.BOT_AND_USER, "authed_user": {**self.BOT_AND_USER["authed_user"], "enterprise_id": "E1"}}

        tokens = await self._exchanged(httpx_mock, response)

        assert tokens.user_token is not None
        assert tokens.user_token.extras == {"enterprise_id": "E1"}

    @pytest.mark.parametrize(
        "member",
        [
            pytest.param({"token_type": None}, id="a null where a string belongs"),
            pytest.param({"scope": ["channels:read"]}, id="a list where a string belongs"),
            pytest.param({"id": {"nested": 1}}, id="an object where a string belongs"),
            pytest.param({"expires_in": "43200s"}, id="a lifetime that is not a number"),
            pytest.param({"expires_at": "2026-10-26T00:00:00Z"}, id="an expiry that is not a number"),
        ],
    )
    async def test_a_nested_member_of_the_wrong_type_does_not_refuse_the_exchange(
        self, httpx_mock: HTTPXMock, member: dict[str, object]
    ) -> None:
        """The response carries a usable access token, so a member this library cannot read must not lose it."""
        response = {**self.BOT_AND_USER, "authed_user": {"access_token": "xoxp-USER", **member}}

        tokens = await self._exchanged(httpx_mock, response)

        assert tokens.access_token.get_secret_value() == "xoxb-BOT"
        assert tokens.user_token is not None
        assert tokens.user_token.access_token.get_secret_value() == "xoxp-USER"
        assert tokens.user_token.extras == member

    async def test_a_top_level_field_named_user_token_does_not_refuse_the_promotion(
        self, httpx_mock: HTTPXMock
    ) -> None:
        """The promotion deletes the nested member from the extras, which still hold a provider's own name."""
        response = {**self.BOT_AND_USER, "user_token": {"sent": "by the provider"}}

        tokens = await self._exchanged(httpx_mock, response)

        assert tokens.user_token is not None
        assert tokens.user_token.access_token.get_secret_value() == "xoxp-USER"
        assert tokens.extras["user_token"] == {"sent": "by the provider"}
        assert "authed_user" not in tokens.extras

    def test_every_named_string_member_maps_to_a_field_the_model_states(self) -> None:
        """A name that matches no field is refused as one, which would abort an exchange that issued a token."""
        assert set(_USER_TOKEN_STRINGS.values()) <= set(UserToken.model_fields)

    async def test_a_nested_object_with_no_token_stays_in_the_extras(self, httpx_mock: HTTPXMock) -> None:
        """A bot-only install names the installer without issuing a token for them."""
        response = {**self.BOT_AND_USER, "authed_user": {"id": "U1"}}

        tokens = await self._exchanged(httpx_mock, response)

        assert tokens.user_token is None
        assert tokens.extras["authed_user"] == {"id": "U1"}

    async def test_a_config_naming_no_provider_reads_it_the_same_way(self, httpx_mock: HTTPXMock) -> None:
        """``provider`` is a field the caller chooses, and the person's token is no less live without it."""
        httpx_mock.add_response(url="https://provider.example.com/token", json=self.BOT_AND_USER)
        client = OAuthClient(config=_make_oauth_config())

        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())

        assert tokens.user_token == UserToken(
            access_token=SecretToken("xoxp-USER"), token_type="user", scope="chat:write", user_id="U1"
        )
        assert "authed_user" not in tokens.extras

    async def test_a_response_nesting_two_tokens_reads_neither(self, httpx_mock: HTTPXMock) -> None:
        """Where two members nest a token, the response states no single person, so neither is read."""
        response = {**self.BOT_AND_USER, "authed_bot": {"access_token": "xoxb-SECOND"}}
        httpx_mock.add_response(url=self.SLACK_TOKEN_URL, json=response)
        client = OAuthClient(config=self._config())

        tokens = await client.exchange_code(_callback(), pending_state=_pending_state())

        assert tokens.user_token is None
        assert tokens.extras["authed_user"]["access_token"] == "xoxp-USER"
        assert tokens.extras["authed_bot"]["access_token"] == "xoxb-SECOND"

    async def test_a_refused_response_revokes_the_nested_user_token_too(self, httpx_mock: HTTPXMock) -> None:
        """A token the library refuses must not stay valid, wherever the response carried it."""
        httpx_mock.add_response(url=self.REVOKE_URL, json={"ok": True}, is_reusable=True)
        httpx_mock.add_response(url=self.SLACK_TOKEN_URL, json={**self.BOT_AND_USER, "id_token": "not-a-token"})
        client = OAuthClient(config=self._config(revocation_url=self.REVOKE_URL))

        with pytest.raises(IdTokenValidationError):
            await client.exchange_code(
                _callback(),
                pending_state=_pending_state(nonce="sent-nonce"),
            )

        # Slack presents the token it revokes as a bearer credential, so it is not in a form body.
        revoked = [
            request.headers["Authorization"].removeprefix("Bearer ")
            for request in httpx_mock.get_requests(url=self.REVOKE_URL)
        ]
        assert sorted(revoked) == ["xoxb-BOT", "xoxp-USER"]


class TestARefusedResponseLeavesNoTokenValid:
    """A token the library refuses must not stay valid, whatever the config says and wherever it sits."""

    SLACK_TOKEN_URL = "https://slack.com/api/oauth.v2.access"
    REVOKE_URL = "https://slack.com/api/auth.revoke"

    def _revoked(self, httpx_mock: HTTPXMock) -> list[str]:
        return [
            parse_qs(request.content.decode())["token"][0] for request in httpx_mock.get_requests(url=self.REVOKE_URL)
        ]

    async def test_a_nested_token_is_revoked_without_a_named_provider(self, httpx_mock: HTTPXMock) -> None:
        """A config built by hand names no provider, and the refusal must not depend on one."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        httpx_mock.add_response(
            url=self.SLACK_TOKEN_URL,
            json={"ok": True, "app_id": "A1", "authed_user": {"id": "U1", "access_token": "xoxp-USER"}},
        )
        config = _make_config(
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            revocation_url=self.REVOKE_URL,
            scopes=["channels:read"],
        )
        client = OAuthClient(config=config)

        with pytest.raises(TokenExchangeError):
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert self._revoked(httpx_mock) == ["xoxp-USER"]

    async def test_a_refused_error_status_revokes_the_tokens_its_body_carries(self, httpx_mock: HTTPXMock) -> None:
        """An error status is a refusal, and a refusal must leave no token the response issued valid."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        httpx_mock.add_response(
            url=self.SLACK_TOKEN_URL,
            status_code=400,
            json={"access_token": "xoxb-BOT", "refresh_token": "issued-refresh"},
        )
        config = _make_config(
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            revocation_url=self.REVOKE_URL,
            scopes=["channels:read"],
        )
        client = OAuthClient(config=config)

        with pytest.raises(TokenExchangeError):
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert sorted(self._revoked(httpx_mock)) == ["issued-refresh", "xoxb-BOT"]

    async def test_a_refused_error_body_revokes_the_tokens_beside_it(self, httpx_mock: HTTPXMock) -> None:
        """A body stating an error may still carry a token, which the refusal must not leave valid."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        httpx_mock.add_response(
            url=self.SLACK_TOKEN_URL,
            json={"error": "invalid_scope", "access_token": "xoxb-BOT"},
        )
        config = _make_config(
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            revocation_url=self.REVOKE_URL,
            scopes=["channels:read"],
        )
        client = OAuthClient(config=config)

        with pytest.raises(TokenExchangeError):
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert self._revoked(httpx_mock) == ["xoxb-BOT"]

    async def test_a_refused_refresh_revokes_a_token_the_caller_never_held(self, httpx_mock: HTTPXMock) -> None:
        """Sparing the token the caller presented does not justify sparing one it was just issued."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        httpx_mock.add_response(url=self.SLACK_TOKEN_URL, json={"ok": True, "refresh_token": "rotated-refresh"})
        config = _make_config(
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            revocation_url=self.REVOKE_URL,
            scopes=["channels:read"],
        )
        client = OAuthClient(config=config)

        with pytest.raises(TokenRefreshError):
            await client.refresh_token(SecretToken("callers-own-refresh"))

        assert self._revoked(httpx_mock) == ["rotated-refresh"]

    async def test_a_refused_refresh_still_spares_the_token_it_was_given(self, httpx_mock: HTTPXMock) -> None:
        httpx_mock.add_response(url=self.REVOKE_URL, is_reusable=True)
        httpx_mock.add_response(
            url=self.SLACK_TOKEN_URL,
            json={"ok": True, "refresh_token": "callers-own-refresh", "authed_user": {"access_token": "xoxp-NEW"}},
        )
        config = _make_config(
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            revocation_url=self.REVOKE_URL,
            scopes=["channels:read"],
        )
        client = OAuthClient(config=config)

        with pytest.raises(TokenRefreshError):
            await client.refresh_token(SecretToken("callers-own-refresh"))

        assert self._revoked(httpx_mock) == ["xoxp-NEW"]

    async def test_a_body_the_token_client_cannot_decode_revokes_nothing(self, httpx_mock: HTTPXMock) -> None:
        """A body that states no object names no token, so there is nothing to revoke and nothing to log."""
        httpx_mock.add_response(url=self.REVOKE_URL, is_optional=True, is_reusable=True)
        httpx_mock.add_response(url=self.SLACK_TOKEN_URL, content=b"not json")
        config = _make_config(
            authorize_url="https://slack.com/oauth/v2/authorize",
            token_url=self.SLACK_TOKEN_URL,
            revocation_url=self.REVOKE_URL,
            scopes=["channels:read"],
        )
        client = OAuthClient(config=config)

        with pytest.raises(TokenExchangeError):
            await client.exchange_code(_callback(), pending_state=_pending_state())

        assert self._revoked(httpx_mock) == []
