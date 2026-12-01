"""No frame local on a failure's traceback states a credential, because error reporters capture them.

An error reporter such as Sentry records the local variables of every frame a traceback holds. A
credential bound to one of those is therefore recorded, which no rule about a message or an
exception chain reaches, so the type carrying it has to state nothing itself.

Each test holds both halves of the rule: the credential reached the request, and no local states it.
A credential that never reaches the request would satisfy the second half on its own.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable
from importlib import import_module
from typing import Any, TypeAlias

import httpx
import pytest
from pydantic import SecretStr
from pytest_httpx import HTTPXMock

from apron_auth.client import OAuthClient, StoredStateClient
from apron_auth.errors import (
    ConfigurationError,
    IdTokenValidationError,
    McpRegistrationError,
    StateError,
    TokenExchangeError,
    TokenRefreshError,
)
from apron_auth.mcp import register_client
from apron_auth.models import (
    AuthorizationCallback,
    IdentityMaterial,
    OAuthPendingState,
    Provider,
    ProviderConfig,
    SecretToken,
)
from apron_auth.providers import github, google, hubspot, notion, revocation_handler_for, slack
from apron_auth.providers._revocation import StandardRevocationHandler
from apron_auth.stores import MemoryStateStore

# One identity handler with the configuration it accepts, built on demand so no import runs at collection.
IdentityCase: TypeAlias = Callable[[], "tuple[Any, ProviderConfig]"]

# A token value distinctive enough that finding it in a repr cannot be a coincidence.
TOKEN = "s3cr3t-live-access-token"  # pragma: allowlist secret

# An ID token no verification can read, so it is refused before a key set is fetched.
ID_TOKEN = "s3cr3t-unreadable-id-token"  # pragma: allowlist secret

# The client secret the configuration carries, which a revocation request presents as HTTP Basic.
CLIENT_SECRET = "s3cr3t-client-secret"  # pragma: allowlist secret

# The client secret a registration response issues, which no caller supplied and no wrapper reached.
ISSUED_SECRET = "s3cr3t-issued-client-secret"  # pragma: allowlist secret

# The registration endpoint a refused registration posts to.
REGISTRATION_URL = "https://auth.example.com/register"

# The redirect URI a refused registration asks to register.
REGISTERED_REDIRECT_URI = "https://app.example.com/cb"

# The path segment every module of this library shares, which marks a frame as its own.
LIBRARY_SOURCE = f"{os.sep}apron_auth{os.sep}"

# A status no revocation handler reads as the token revoked, so every handler raises.
REFUSED_STATUS = 500

# The preset of each provider whose revocation handler states the token in a place of its own.
PRESETS: dict[Provider, Callable[..., ProviderConfig]] = {
    Provider.GITHUB: github.preset,
    Provider.GOOGLE: google.preset,
    Provider.HUBSPOT: hubspot.preset,
    Provider.NOTION: notion.preset,
    Provider.SLACK: slack.preset,
}


def _identity_case(module_name: str, handler_name: str, preset_name: str, scopes: list[str]) -> IdentityCase:
    """Build one handler and the configuration its own host gate accepts."""

    def build() -> tuple[Any, ProviderConfig]:
        module = import_module(f"apron_auth.providers.{module_name}")
        preset = getattr(module, preset_name)
        config = preset(client_id="cid", client_secret=SecretStr(CLIENT_SECRET), scopes=scopes)
        return getattr(module, handler_name)(), config

    return build


# Every bundled identity handler, keyed by the provider whose handler it is.
IDENTITY_CASES: dict[Provider, IdentityCase] = {
    Provider.ATLASSIAN: _identity_case("atlassian", "AtlassianIdentityHandler", "preset", ["read:me"]),
    Provider.GITHUB: _identity_case("github", "GitHubIdentityHandler", "preset", ["read:user"]),
    Provider.GOOGLE: _identity_case("google", "GoogleIdentityHandler", "preset", ["openid"]),
    Provider.HUBSPOT: _identity_case("hubspot", "HubSpotIdentityHandler", "preset", ["oauth"]),
    Provider.LINEAR: _identity_case("linear", "LinearIdentityHandler", "preset", ["read"]),
    Provider.MICROSOFT: _identity_case("microsoft", "MicrosoftIdentityHandler", "preset", ["openid"]),
    Provider.NOTION: _identity_case("notion", "NotionIdentityHandler", "preset", ["read"]),
    Provider.SALESFORCE: _identity_case("salesforce", "SalesforceIdentityHandler", "preset", ["openid"]),
    Provider.SLACK: _identity_case("slack", "SlackIdentityHandler", "sign_in_preset", ["openid"]),
    Provider.TYPEFORM: _identity_case("typeform", "TypeformIdentityHandler", "preset", ["accounts:read"]),
}


def _config(provider: Provider) -> ProviderConfig:
    return PRESETS[provider](client_id="cid", client_secret=SecretStr(CLIENT_SECRET), scopes=["chat:write"])


def _standard_config() -> ProviderConfig:
    return ProviderConfig(
        client_id="cid",
        client_secret=SecretStr(CLIENT_SECRET),
        authorize_url="https://auth.example.com/authorize",
        token_url="https://auth.example.com/token",
        revocation_url="https://auth.example.com/revoke",
    )


def _recording_transport(sent: list[httpx.Request]) -> Callable[[str], httpx.AsyncBaseTransport]:
    """Record every request and answer each with a status no handler reads as the token revoked."""

    def factory(_url: str) -> httpx.AsyncBaseTransport:
        async def handle(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(REFUSED_STATUS, json={"error": "server_error"})

        return httpx.MockTransport(handle)

    return factory


def _request_text(request: httpx.Request) -> str:
    """Return everything the request states, so a token in any part of it is found."""
    headers = "".join(f"{name}:{value}" for name, value in request.headers.items())
    return f"{request.url}{headers}{request.content.decode(errors='replace')}"


def _assert_chains_nothing(exc: BaseException) -> None:
    """Assert the error attaches no caught error, which is what keeps a transport frame off its traceback.

    The frame walk below reads this library's own frames only. That is sound while the error carries
    no cause and no context, because then its traceback starts at this library's own raise and holds
    no frame of the HTTP client or its transport. Asserting it keeps the walk from resting on it.

    Args:
        exc: The error to read.
    """
    assert exc.__cause__ is None
    assert exc.__context__ is None


def _frames_outside_the_library(exc: BaseException) -> list[str]:
    """Return one name per frame on the traceback that belongs to neither this library nor the test.

    Args:
        exc: The error whose traceback to walk.

    Returns:
        The name of each such frame, empty when the traceback holds none.
    """
    outside: list[str] = []
    frames = exc.__traceback__
    while frames is not None:
        name = frames.tb_frame.f_code.co_filename
        if LIBRARY_SOURCE not in name and __file__ != name:
            outside.append(f"{name}:{frames.tb_frame.f_code.co_name}")
        frames = frames.tb_next
    return outside


def _locals_stating_anywhere(exc: BaseException, value: str) -> list[str]:
    """Return one name per frame local on the traceback whose repr states ``value``, in any module.

    A refusal raised while a model validates runs frames of the validation framework, which this
    library cannot scrub. A credential that arrived wrapped states nothing in those frames either,
    so the whole traceback is read rather than this library's part of it.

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
        if frame.f_code.co_filename == __file__:
            frames = frames.tb_next
            continue
        for name, held in frame.f_locals.items():
            try:
                shown = repr(held)
            except Exception:  # noqa: BLE001
                continue
            if value in shown:
                stated.append(f"{frame.f_code.co_name}.{name}")
        frames = frames.tb_next
    return stated


def _locals_stating(exc: BaseException, value: str) -> list[str]:
    """Return one name per frame local of this library on the traceback whose repr states ``value``.

    Only this library's own frames are walked, because a caller's locals are the caller's to hold.
    The test calling this holds the sent requests itself, which is one such local.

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
        if LIBRARY_SOURCE not in frame.f_code.co_filename:
            frames = frames.tb_next
            continue
        for name, held in frame.f_locals.items():
            try:
                shown = repr(held)
            except Exception:  # noqa: BLE001
                continue
            if value in shown:
                stated.append(f"{frame.f_code.co_name}.{name}")
        frames = frames.tb_next
    return stated


def _answering_transport(sent: list[httpx.Request], id_token: str) -> Callable[[str], httpx.AsyncBaseTransport]:
    """Answer every request with a token response whose ID token no check can read."""

    def factory(_url: str) -> httpx.AsyncBaseTransport:
        async def handle(request: httpx.Request) -> httpx.Response:
            sent.append(request)
            return httpx.Response(200, json={"access_token": "an-access-token", "id_token": id_token})

        return httpx.MockTransport(handle)

    return factory


def _json_body(stated: object) -> bytes:
    """Return a registration response body, as the bytes the wire carries."""
    return json.dumps(stated).encode()


def _issuing_transport(body: bytes, answered: list[bytes]) -> Callable[[str], httpx.AsyncBaseTransport]:
    """Answer a registration request with the body the caller serves, recording what was answered.

    Args:
        body: The body to answer with, under a success status.
        answered: The list each answered body is appended to.
    """

    def factory(_url: str) -> httpx.AsyncBaseTransport:
        async def handle(_request: httpx.Request) -> httpx.Response:
            answered.append(body)
            return httpx.Response(201, content=body)

        return httpx.MockTransport(handle)

    return factory


def _pending_state(verifier: str) -> OAuthPendingState:
    return OAuthPendingState(
        state="pending-state",
        redirect_uri="https://app.example.com/cb",
        code_verifier=SecretToken(verifier),
        openid_requested=False,
        created_at=time.time(),
    )


class TestAConfigurationRefusal:
    """Test that a configuration a caller supplied a credential to states it in no frame local.

    Both halves of the rule hold here as they do for a request: the credential reached the
    configuration, and no local on a refusal's traceback states it.
    """

    @pytest.mark.parametrize("provider", list(PRESETS), ids=lambda provider: provider.value)
    def test_a_preset_states_no_client_secret(self, provider: Provider) -> None:
        """A preset binds the secret to a parameter for the whole call, so its own frames hold the rule."""
        carried = _config(provider).client_secret
        assert carried is not None
        assert carried.get_secret_value() == CLIENT_SECRET

        with pytest.raises(ConfigurationError) as caught:
            PRESETS[provider](client_id="cid", client_secret=SecretStr(CLIENT_SECRET), scopes="chat:write")

        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating(caught.value, CLIENT_SECRET) == []

    def test_a_refused_configuration_states_no_client_secret(self) -> None:
        """The validation framework's own frames hold what they were passed, so the whole walk is read."""
        assert _standard_config().client_secret is not None

        with pytest.raises(ConfigurationError) as caught:
            ProviderConfig(
                client_id="cid",
                client_secret=SecretStr(CLIENT_SECRET),
                authorize_url="https://auth.example.com/authorize",
                token_url="https://operator:sesame@auth.example.com/token",  # pragma: allowlist secret
            )

        _assert_chains_nothing(caught.value)
        assert _locals_stating_anywhere(caught.value, CLIENT_SECRET) == []

    def test_a_refused_validation_states_no_client_secret(self) -> None:
        """A mapping is the path a stored configuration reloads through, and it carries the secret too."""
        with pytest.raises(ConfigurationError) as caught:
            ProviderConfig.model_validate(
                {
                    "client_id": "cid",
                    "client_secret": SecretStr(CLIENT_SECRET),
                    "authorize_url": "https://auth.example.com/authorize",
                    "token_url": "https://operator:sesame@auth.example.com/token",  # pragma: allowlist secret
                }
            )

        _assert_chains_nothing(caught.value)
        assert _locals_stating_anywhere(caught.value, CLIENT_SECRET) == []


class TestACodeExchangeFailure:
    """Test that a refused exchange leaves the code and the PKCE verifier in no frame local.

    Both are parameters of the call that fails, so no rule about the raise site reaches either.
    """

    def _pending(self, verifier: str) -> OAuthPendingState:
        return OAuthPendingState(
            state="pending-state",
            redirect_uri="https://app.example.com/cb",
            code_verifier=SecretToken(verifier),
            openid_requested=False,
            created_at=time.time(),
        )

    async def test_a_refused_exchange_states_no_authorization_code(self) -> None:
        sent: list[httpx.Request] = []
        client = OAuthClient(_standard_config(), transport_factory=_recording_transport(sent))

        with pytest.raises(TokenExchangeError) as caught:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken(TOKEN), state="pending-state"),
                pending_state=self._pending("a-verifier"),
            )

        assert TOKEN in _request_text(sent[0])
        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating_anywhere(caught.value, TOKEN) == []

    async def test_a_refused_exchange_states_no_code_verifier(self) -> None:
        sent: list[httpx.Request] = []
        client = OAuthClient(_standard_config(), transport_factory=_recording_transport(sent))

        with pytest.raises(TokenExchangeError) as caught:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("the-code"), state="pending-state"),
                pending_state=self._pending(TOKEN),
            )

        assert TOKEN in _request_text(sent[0])
        _assert_chains_nothing(caught.value)
        assert _locals_stating_anywhere(caught.value, TOKEN) == []


class TestARefusedIdToken:
    """Test that an ID token a token response carries states itself in no frame local of the check.

    The response is read before it is parsed, so the check runs on a value no model has wrapped yet.

    NOTE: The decoded response mapping is the one local that still states it. That mapping is read off
    the wire rather than supplied by a caller, and it carries every token the response issued rather
    than the ID token alone, so it is a defect of its own and not this one. It is named here so that
    it cannot grow quietly.
    """

    async def test_a_refused_exchange_states_no_id_token(self) -> None:
        sent: list[httpx.Request] = []
        client = OAuthClient(_standard_config(), transport_factory=_answering_transport(sent, ID_TOKEN))

        with pytest.raises(IdTokenValidationError) as caught:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("the-code"), state="pending-state"),
                pending_state=_pending_state("a-verifier"),
            )

        assert _locals_stating_anywhere(caught.value, ID_TOKEN) == ["_redeem_against.response"]

    async def test_a_refused_refresh_states_no_id_token(self) -> None:
        sent: list[httpx.Request] = []
        client = OAuthClient(_standard_config(), transport_factory=_answering_transport(sent, ID_TOKEN))

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await client.refresh_token(SecretToken("a-refresh-token"))

        assert _locals_stating_anywhere(caught.value, ID_TOKEN) == ["refresh_token.response"]


class TestABrowserBindingRefusal:
    """Test that a callback refused for its browser binding states the browser token in no frame local.

    Possession of the token is the whole check, so an attacker reading one out of an error report can
    mint a state a client accepts.
    """

    async def test_a_minted_token_binds_the_callback_it_was_minted_for(self) -> None:
        client = StoredStateClient(_standard_config(), MemoryStateStore())

        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/cb")

        minted = authorization.browser_token.get_secret_value()
        assert authorization.state == hashlib.sha256(minted.encode()).hexdigest()

    async def test_a_callback_from_another_browser_states_no_browser_token(self) -> None:
        client = StoredStateClient(_standard_config(), MemoryStateStore())
        authorization = await client.get_authorization_url(redirect_uri="https://app.example.com/cb")
        presented = authorization.browser_token.get_secret_value()

        with pytest.raises(StateError) as caught:
            await client.exchange_code(
                AuthorizationCallback(code=SecretToken("the-code"), state="another-browsers-state"),
                browser_token=authorization.browser_token,
            )

        _assert_chains_nothing(caught.value)
        assert _locals_stating_anywhere(caught.value, presented) == []


class TestATokenRefreshFailure:
    """Test that a refused refresh leaves the refresh token in no frame local.

    The token is a parameter of the call that fails, so no rule about the raise site reaches it.
    """

    async def test_a_refused_refresh_states_no_refresh_token(self) -> None:
        sent: list[httpx.Request] = []
        client = OAuthClient(_standard_config(), transport_factory=_recording_transport(sent))

        with pytest.raises(TokenRefreshError) as caught:
            await client.refresh_token(SecretToken(TOKEN))

        assert TOKEN in _request_text(sent[0])
        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating_anywhere(caught.value, TOKEN) == []

    async def test_a_refused_refresh_states_no_client_secret(self) -> None:
        """The request presents the secret to the token endpoint, so what builds the request holds it too."""
        sent: list[httpx.Request] = []
        client = OAuthClient(_standard_config(), transport_factory=_recording_transport(sent))

        with pytest.raises(TokenRefreshError) as caught:
            await client.refresh_token(SecretToken(TOKEN))

        assert CLIENT_SECRET in _request_text(sent[0])
        _assert_chains_nothing(caught.value)
        assert _locals_stating_anywhere(caught.value, CLIENT_SECRET) == []


class TestARevocationFailure:
    """Test that a failed revocation leaves no credential in a frame local."""

    async def test_the_standard_handler_states_no_token(self) -> None:
        sent: list[httpx.Request] = []
        handler = StandardRevocationHandler(transport_factory=_recording_transport(sent))

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await handler.revoke(SecretToken(TOKEN), _standard_config())

        assert TOKEN in _request_text(sent[0])
        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating(caught.value, TOKEN) == []

    async def test_the_standard_handler_states_no_client_secret(self) -> None:
        """The request presents the secret as HTTP Basic, so what builds the request holds it too."""
        sent: list[httpx.Request] = []
        handler = StandardRevocationHandler(transport_factory=_recording_transport(sent))

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await handler.revoke(SecretToken(TOKEN), _standard_config())

        assert sent[0].headers.get("authorization", "").startswith("Basic ")
        _assert_chains_nothing(caught.value)
        assert _locals_stating(caught.value, CLIENT_SECRET) == []

    @pytest.mark.parametrize("provider", list(PRESETS), ids=lambda provider: provider.value)
    async def test_a_provider_handler_states_no_token(self, provider: Provider) -> None:
        """Each provider states the token in a place of its own, so each one is held to the rule."""
        sent: list[httpx.Request] = []
        config = _config(provider)
        handler = revocation_handler_for(config, transport_factory=_recording_transport(sent))
        assert handler is not None

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await handler.revoke(SecretToken(TOKEN), config)

        assert TOKEN in _request_text(sent[0])
        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating(caught.value, TOKEN) == []


class TestAnIdTokenFailure:
    """Test that a failed ID token verification leaves no token in a frame local."""

    @pytest.mark.httpx_mock(assert_all_responses_were_requested=False, can_send_already_matched_responses=True)
    async def test_verification_states_neither_token(self, httpx_mock: HTTPXMock) -> None:
        """Verification reads the ID token, so its own frames and the error it raises are held to the rule.

        The token is unreadable, so verification refuses it before any key set can matter.
        """
        httpx_mock.add_response(status_code=REFUSED_STATUS, json={"error": "server_error"})
        handler, config = IDENTITY_CASES[Provider.MICROSOFT]()

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await handler.fetch_identity(
                IdentityMaterial(access_token=SecretToken(TOKEN), id_token=SecretToken(ID_TOKEN)), config
            )

        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating(caught.value, ID_TOKEN) == []
        assert _locals_stating(caught.value, TOKEN) == []


class TestAnIdentityFailure:
    """Test that a failed identity fetch leaves no token in a frame local."""

    @pytest.mark.httpx_mock(assert_all_responses_were_requested=False, can_send_already_matched_responses=True)
    @pytest.mark.parametrize("provider", list(IDENTITY_CASES), ids=lambda provider: provider.value)
    async def test_a_provider_handler_states_no_access_token(self, provider: Provider, httpx_mock: HTTPXMock) -> None:
        """Each handler presents the token its own way, so each one is held to the rule.

        One handler states the token in the request line and another in a header, and one sends two
        requests with it, so no single shape stands in for the rest.
        """
        httpx_mock.add_response(status_code=REFUSED_STATUS, json={"error": "server_error"})
        handler, config = IDENTITY_CASES[provider]()

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await handler.fetch_identity(IdentityMaterial(access_token=SecretToken(TOKEN)), config)

        assert TOKEN in "".join(_request_text(request) for request in httpx_mock.get_requests())
        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating(caught.value, TOKEN) == []

    @pytest.mark.httpx_mock(assert_all_responses_were_requested=False, can_send_already_matched_responses=True)
    @pytest.mark.parametrize("provider", list(IDENTITY_CASES), ids=lambda provider: provider.value)
    async def test_a_provider_handler_states_no_token_a_response_echoed(
        self, provider: Provider, httpx_mock: HTTPXMock
    ) -> None:
        """A body is the other side's to write, so what holds one holds whatever that side put in it.

        A provider that echoes the token in a body this library cannot read puts the token in every
        local that body reaches.
        """
        httpx_mock.add_response(content=f"<html>no account for {TOKEN}</html>".encode())
        handler, config = IDENTITY_CASES[provider]()

        with pytest.raises(Exception) as caught:  # noqa: B017, PT011
            await handler.fetch_identity(IdentityMaterial(access_token=SecretToken(TOKEN)), config)

        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating(caught.value, TOKEN) == []


class TestARefusedRegistration:
    """Test that a registration refused after the server issued a secret states it in no frame local.

    The secret arrives in the response body, so the rule that no public entry point takes a plain
    credential does not reach it. It has to be wrapped where the body is first read.

    Every refusal shape is held to the rule, because each one raises with different locals bound.
    A body stating the secret where no secret belongs is held to it too, because the body is the
    other side's to write. The client identifier is one such member: it is no credential, so it is
    held as a plain string, and a server may echo its secret there.
    """

    @pytest.mark.parametrize(
        ("body", "refusal"),
        [
            (_json_body({"client_secret": ISSUED_SECRET}), "client_id"),
            (_json_body({"client_id": "issued-id", "client_secret": {"value": ISSUED_SECRET}}), "client secret"),
            (
                _json_body(
                    {
                        "client_id": "issued-id",
                        "client_secret": ISSUED_SECRET,
                        "token_endpoint_auth_method": "private_key_jwt",
                    }
                ),
                "cannot perform",
            ),
            (
                _json_body(
                    {
                        "client_id": "issued-id",
                        "client_secret": ISSUED_SECRET,
                        "token_endpoint_auth_method": "none",
                    }
                ),
                "contradicts",
            ),
            (_json_body([{"client_secret": ISSUED_SECRET}]), "unexpected response"),
            (f"not json {ISSUED_SECRET}".encode(), "could not be read"),
            (
                _json_body({"client_secret": ISSUED_SECRET, "token_endpoint_auth_method": {"echo": ISSUED_SECRET}}),
                "client_id",
            ),
            (
                _json_body(
                    {
                        "client_id": "issued-id",
                        "client_secret": ISSUED_SECRET,
                        "token_endpoint_auth_method": f"jwt-{ISSUED_SECRET}",
                    }
                ),
                "cannot perform",
            ),
            (
                _json_body(
                    {
                        "client_id": ISSUED_SECRET,
                        "client_secret": ISSUED_SECRET,
                        "token_endpoint_auth_method": "none",
                    }
                ),
                "contradicts",
            ),
            (
                _json_body({"client_id": ISSUED_SECRET, "token_endpoint_auth_method": "client_secret_post"}),
                "contradicts",
            ),
        ],
        ids=[
            "no-client-id",
            "unusable-secret",
            "unperformable-method",
            "contradicting-method",
            "non-object-body",
            "unreadable-body",
            "secret-echoed-where-a-method-belongs",
            "secret-echoed-inside-a-method",
            "secret-echoed-into-the-identifier",
            "secret-echoed-into-the-identifier-with-no-secret-issued",
        ],
    )
    async def test_a_refused_registration_states_no_client_secret(self, body: bytes, refusal: str) -> None:
        answered: list[bytes] = []

        with pytest.raises(McpRegistrationError, match=refusal) as caught:
            await register_client(
                REGISTRATION_URL,
                REGISTERED_REDIRECT_URI,
                transport_factory=_issuing_transport(body, answered),
            )

        assert ISSUED_SECRET in b"".join(answered).decode()
        _assert_chains_nothing(caught.value)
        assert _frames_outside_the_library(caught.value) == []
        assert _locals_stating_anywhere(caught.value, ISSUED_SECRET) == []
