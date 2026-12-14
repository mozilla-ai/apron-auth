"""Type-level assertions that a metadata member is named as a typed member rather than as its wire name.

Nothing here runs. ``ty`` checks the file, and every ``ty: ignore`` marks a call that must stay a type
error. If a call below starts type-checking, its suppression becomes unused and the check fails, so these
are assertions rather than decoration.
"""

from __future__ import annotations

from typing import Any

from apron_auth._discovery import ServerMetadataMember, strict_str_list
from apron_auth.providers._openid_documents import optional_member_url, required_member_url

document: dict[str, Any] = {"jwks_uri": "https://issuer.example.com/jwks"}


def a_required_reader_takes_a_typed_member() -> None:
    required_member_url(
        document, member=ServerMetadataMember.JWKS_URI, field="signing key set", allow_insecure_http=False
    )


def a_required_reader_refuses_a_wire_name() -> None:
    required_member_url(
        document,
        member="jwks_uri",  # ty: ignore[invalid-argument-type]
        field="signing key set",
        allow_insecure_http=False,
    )


def an_optional_reader_takes_a_typed_member() -> None:
    optional_member_url(
        document, member=ServerMetadataMember.USERINFO_ENDPOINT, field="userinfo endpoint", allow_insecure_http=False
    )


def an_optional_reader_refuses_a_wire_name() -> None:
    optional_member_url(
        document,
        member="userinfo_endpoint",  # ty: ignore[invalid-argument-type]
        field="userinfo endpoint",
        allow_insecure_http=False,
    )


def the_strict_list_reader_takes_a_typed_member() -> None:
    strict_str_list(document, ServerMetadataMember.SCOPES_SUPPORTED)


def the_strict_list_reader_refuses_a_wire_name() -> None:
    strict_str_list(document, "scopes_supported")  # ty: ignore[invalid-argument-type]
