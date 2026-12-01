"""What a URL states about its transport, read on its own.

Every model rule that accepts or refuses an endpoint reduces to these predicates, so each one is
held to its answer here rather than only through a model that happens to call it.
"""

from __future__ import annotations

import ipaddress
import string

import pytest

from apron_auth._urls import (
    ResourceIndicatorFault,
    has_fragment,
    is_loopback_host,
    is_plain_http,
    matches_suffix,
    parse_ip,
    query_parameters,
    resource_indicator_fault,
    url_host,
    uses_allowed_transport,
    uses_secure_transport,
)


class TestHasFragment:
    """Test the rule that reads the delimiter rather than the component a parser reports."""

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("https://app.example.com/cb#frag", id="named"),
            pytest.param("https://app.example.com/cb#", id="empty"),
            pytest.param("https://app.example.com/cb?q=1#frag", id="after-a-query"),
            pytest.param("#", id="the-delimiter-alone"),
        ],
    )
    def test_a_value_carrying_the_delimiter_has_a_fragment(self, url: str) -> None:
        assert has_fragment(url) is True

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("https://app.example.com/cb", id="no-delimiter"),
            pytest.param("https://app.example.com/cb?q=1", id="a-query-is-not-a-fragment"),
            pytest.param("https://app.example.com/cb?q=%23frag", id="an-encoded-delimiter-in-a-query"),
            pytest.param("", id="empty"),
        ],
    )
    def test_a_value_carrying_no_delimiter_has_none(self, url: str) -> None:
        assert has_fragment(url) is False


class TestIsLoopbackHost:
    """Only what every resolver agrees on, because this decides whether plain HTTP is accepted."""

    @pytest.mark.parametrize(
        "host",
        ["localhost", "localhost.", "127.0.0.1", "127.0.0.1.", "127.0.0.2", "::1"],
    )
    def test_a_canonical_loopback_host_is_loopback(self, host: str) -> None:
        assert is_loopback_host(host) is True

    @pytest.mark.parametrize("host", ["::ffff:127.0.0.1", "::ffff:7f00:1"])
    def test_a_mapped_loopback_address_is_loopback_on_every_interpreter(self, host: str) -> None:
        """The standard library reports the mapping itself as loopback only from some versions."""
        assert is_loopback_host(host) is True

    @pytest.mark.parametrize(
        "host",
        [
            pytest.param("foo.localhost", id="a name under localhost"),
            pytest.param("localhost.evil.example.com", id="localhost as a label"),
            pytest.param("127.1", id="short form"),
            pytest.param("2130706433", id="decimal form"),
            pytest.param("0x7f000001", id="hex form"),
            pytest.param("0177.0.0.1", id="octal form"),
            pytest.param("[::1]", id="brackets"),
            pytest.param("10.0.0.5", id="a private address"),
            pytest.param("", id="no host"),
        ],
    )
    def test_anything_resolvers_disagree_about_is_not_loopback(self, host: str) -> None:
        assert is_loopback_host(host) is False


class TestIsPlainHttp:
    @pytest.mark.parametrize("url", ["http://app.example.com/cb", "http://localhost:8080/cb", "HTTP://app.example.com"])
    def test_http_to_a_named_host_is_plain_http(self, url: str) -> None:
        assert is_plain_http(url) is True

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("https://app.example.com/cb", id="https"),
            pytest.param("http:///cb", id="no host"),
            pytest.param("ws://app.example.com/cb", id="another scheme"),
            pytest.param("//app.example.com/cb", id="no scheme"),
            pytest.param("", id="empty"),
            pytest.param("http://[::1/cb", id="unreadable host"),
            pytest.param("http://app.example.com:not-a-port/cb", id="unreadable port"),
        ],
    )
    def test_anything_else_is_not_plain_http(self, url: str) -> None:
        assert is_plain_http(url) is False


class TestMatchesSuffix:
    def test_empty_host_does_not_match(self):
        assert matches_suffix("", ("example.com",)) is False

    def test_exact_match_returns_true(self):
        assert matches_suffix("example.com", ("example.com",)) is True

    def test_label_boundary_subdomain_matches(self):
        assert matches_suffix("api.example.com", ("example.com",)) is True

    def test_lookalike_with_shared_tld_does_not_match(self):
        assert matches_suffix("evilexample.com", ("example.com",)) is False

    def test_multiple_suffixes_any_match(self):
        assert matches_suffix("graph.microsoft.com", ("salesforce.com", "graph.microsoft.com")) is True

    def test_a_mixed_case_host_matches(self):
        """DNS names are case-insensitive, and this matcher decides where a credential may be sent."""
        assert matches_suffix("API.Example.COM", ("example.com",)) is True

    def test_a_mixed_case_suffix_matches(self):
        assert matches_suffix("api.example.com", ("Example.COM",)) is True

    def test_no_suffixes_never_matches(self):
        assert matches_suffix("example.com", ()) is False

    def test_substring_after_dot_does_not_match(self):
        assert matches_suffix("attacker.com.example.com.attacker.test", ("example.com",)) is False

    def test_unrelated_host_does_not_match(self):
        assert matches_suffix("other.test", ("example.com",)) is False


class TestParseIp:
    @pytest.mark.parametrize(
        ("host", "expected"),
        [
            ("127.0.0.1", "127.0.0.1"),
            ("2130706433", "127.0.0.1"),
            ("0x7f000001", "127.0.0.1"),
            ("127.1", "127.0.0.1"),
            ("::1", "::1"),
        ],
    )
    def test_a_legacy_numeric_form_names_the_address_a_resolver_dials(self, host: str, expected: str) -> None:
        assert parse_ip(host) == ipaddress.ip_address(expected)

    @pytest.mark.parametrize(
        "host",
        [
            pytest.param("app.example.com", id="a hostname"),
            pytest.param("", id="empty"),
            pytest.param("localhost\x00.example.com", id="an embedded null"),
        ],
    )
    def test_a_host_that_names_no_address_returns_none(self, host: str) -> None:
        """A host the address parser cannot read is no address, and raising here would escape every rule."""
        assert parse_ip(host) is None


class TestQueryParameters:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            pytest.param("https://sso.example.com/auth", {}, id="no query"),
            pytest.param("https://sso.example.com/auth?", {}, id="an empty query"),
            pytest.param("https://sso.example.com/auth?prompt=consent", {"prompt": "consent"}, id="one parameter"),
            pytest.param(
                "https://sso.example.com/auth?prompt=consent&access_type=offline",
                {"prompt": "consent", "access_type": "offline"},
                id="two parameters",
            ),
            pytest.param(
                "https://sso.example.com/auth?ui_locales=en&ui_locales=fr",
                {"ui_locales": ["en", "fr"]},
                id="a repeated name keeps every value",
            ),
            pytest.param(
                "https://sso.example.com/auth?scope=openid+email",
                {"scope": "openid email"},
                id="a value is decoded",
            ),
            pytest.param(
                "https://sso.example.com/auth?prompt=",
                {"prompt": ""},
                id="a parameter with an empty value is stated",
            ),
            pytest.param(
                "https://sso.example.com/auth?prompt",
                {"prompt": ""},
                id="a parameter with no value at all is stated",
            ),
        ],
    )
    def test_reads_what_the_query_states(self, url: str, expected: dict[str, str | list[str]]) -> None:
        assert query_parameters(url) == expected

    def test_a_url_the_parser_cannot_read_states_no_parameters(self) -> None:
        """A caller deciding on the parameters must not see this reader's own failure instead."""
        assert query_parameters("https://[::1/auth?state=injected") == {}

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("https://app.example.com/cb", id="https"),
            pytest.param("http://localhost:8080/cb", id="http to localhost"),
            pytest.param("http://127.0.0.1:8080/cb", id="http to a loopback address"),
        ],
    )
    def test_what_reaches_no_network_or_crosses_it_encrypted_is_protected(self, url: str) -> None:
        assert uses_secure_transport(url) is True

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("http://app.example.com/cb", id="http to a host on the network"),
            pytest.param("https:///cb", id="https with no host"),
            pytest.param("ws://app.example.com/cb", id="another scheme"),
            pytest.param("javascript:alert(1)", id="a scheme with no transport"),
            pytest.param("com.example.app:/cb", id="private-use scheme"),
            pytest.param("", id="empty"),
            pytest.param("http://[::1/cb", id="unreadable host"),
            pytest.param("https://app.example.com:not-a-port/cb", id="unreadable port"),
            pytest.param("https://app.example.com:99999/cb", id="a port out of range"),
            pytest.param("https://app.exa\tmple.com/cb", id="a control character in the host"),
        ],
    )
    def test_everything_else_states_no_protection(self, url: str) -> None:
        """An HTTP client refuses a URL it cannot read, so this library must not call it protected."""
        assert uses_secure_transport(url) is False


class TestUrlHost:
    """The host a rule reads when it decides where a credential may be sent."""

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            pytest.param("https://slack.com/api/auth.revoke", "slack.com", id="the host it names"),
            pytest.param("https://API.Example.COM/revoke", "api.example.com", id="lowercased, as a DNS name is"),
            pytest.param("https://slack.com:8443/revoke", "slack.com", id="without the port"),
            pytest.param(
                "https://operator:sesame@attacker.example.com/collect",  # pragma: allowlist secret
                "attacker.example.com",
                id="without the userinfo",
            ),
        ],
    )
    def test_reads_the_host_a_request_would_reach(self, url: str, expected: str) -> None:
        assert url_host(url) == expected

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("https://[::1/revoke", id="unreadable host"),
            pytest.param("https://slack.com:not-a-port/revoke", id="unreadable port"),
            pytest.param("not-a-url", id="no authority at all"),
            pytest.param("https:///revoke", id="an authority with no host"),
            pytest.param("", id="empty"),
        ],
    )
    def test_a_url_no_request_can_be_sent_to_names_no_host(self, url: str) -> None:
        """A rule deciding where a credential may go must read no host rather than part of one."""
        assert url_host(url) == ""

    def test_a_port_only_the_client_can_read_still_names_its_host(self) -> None:
        """``urlparse`` refuses this port, and a rule reading no host from it would wave the URL through."""
        assert url_host("http://127.0.0.1:+54321/collect") == "127.0.0.1"

    def test_an_internationalized_host_reads_as_the_name_the_client_dials(self) -> None:
        """Both spellings of one host read the same, so a suffix list written in ASCII answers for both."""
        assert url_host("https://аррӏе.com/x") == url_host("https://xn--80ak6aa92e.com/x")


class TestUsesAllowedTransport:
    """One answer for the model rule and the per-call redirect check, so the two cannot diverge."""

    def test_a_waiver_accepts_plain_http_to_a_host_on_the_network(self) -> None:
        assert uses_allowed_transport("http://app.example.com/cb", plain_http_allowed=True) is True

    @pytest.mark.parametrize(
        "url",
        [
            pytest.param("ws://app.example.com/cb", id="another scheme"),
            pytest.param("javascript:alert(1)", id="a scheme with no transport"),
            pytest.param("http:///cb", id="plain http with no host"),
            pytest.param("", id="empty"),
        ],
    )
    def test_a_waiver_accepts_nothing_but_plain_http(self, url: str) -> None:
        assert uses_allowed_transport(url, plain_http_allowed=True) is False

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://app.example.com/cb", True),
            ("http://127.0.0.1:8080/cb", True),
            ("http://app.example.com/cb", False),
        ],
    )
    def test_without_a_waiver_it_answers_what_secure_transport_answers(self, url: str, expected: bool) -> None:
        assert uses_allowed_transport(url, plain_http_allowed=False) is expected

    @pytest.mark.parametrize(
        "dot",
        [
            pytest.param("\u3002", id="an ideographic full stop"),
            pytest.param("\uff0e", id="a fullwidth full stop"),
            pytest.param("\uff61", id="a halfwidth ideographic full stop"),
        ],
    )
    def test_a_loopback_name_written_with_another_dot_reaches_no_network(self, dot: str) -> None:
        """The client reads each of these as the loopback name, so the request it sends reaches no network."""
        assert uses_allowed_transport(f"http://localhost{dot}/cb", plain_http_allowed=False) is True

    @pytest.mark.parametrize(
        "dot",
        [
            pytest.param("\u3002", id="an ideographic full stop"),
            pytest.param("\uff0e", id="a fullwidth full stop"),
            pytest.param("\uff61", id="a halfwidth ideographic full stop"),
        ],
    )
    def test_a_loopback_address_written_with_another_dot_reaches_no_network(self, dot: str) -> None:
        """The client reads each of these as the loopback address under the root, which names that address."""
        assert uses_allowed_transport(f"http://127.0.0.1{dot}/cb", plain_http_allowed=False) is True

    @pytest.mark.parametrize(
        "host",
        [
            pytest.param("slack\u3002com", id="a dot variant between labels"),
            pytest.param("\u0430\u0440\u0440\u04cf\u0435.com", id="a host in another script"),
            pytest.param("127.0.0.1.evil.com", id="a loopback literal as a label"),
        ],
    )
    def test_plain_http_to_a_host_on_the_network_is_still_refused(self, host: str) -> None:
        """Reading the host the client dials must not turn a host off this machine into a loopback one."""
        assert uses_allowed_transport(f"http://{host}/cb", plain_http_allowed=False) is False

    def test_a_port_the_standard_parser_refuses_is_refused(self) -> None:
        """The client drops this port and dials the default, so the URL states a port it never sends."""
        assert uses_allowed_transport("https://app.example.com:+443/cb", plain_http_allowed=False) is False


class TestResourceIndicatorFault:
    """RFC 8707 asks a resource indicator for an absolute URI, which is a scheme and no fragment."""

    @pytest.mark.parametrize(
        "resource",
        [
            pytest.param("https://mcp.example.com", id="an origin"),
            pytest.param("https://mcp.example.com/server/mcp", id="a path under one"),
            pytest.param("https://mcp.example.com/mcp?tenant=acme", id="a query, which RFC 8707 permits"),
            pytest.param("urn:example:mcp-service", id="a URN, which names no authority"),
            pytest.param("https://mcp.example.com:8443/mcp", id="an explicit port"),
            pytest.param("https://mcp.example.com/ok%2Fpath", id="a percent escape"),
            pytest.param("https://mcp.example.com/p(1)!$&'*+,;=:@", id="the sub-delimiters RFC 3986 allows"),
            pytest.param("https://[::1]/mcp", id="an address literal in brackets"),
            pytest.param("https://[::1]:8443/mcp", id="an address literal with a port"),
            pytest.param("https://[fe80::1%25eth0]/mcp", id="a zone identifier, which RFC 6874 escapes"),
            pytest.param("https://mcp.example.com/a%5Bb%5D", id="a bracket percent-encoded in a path"),
            pytest.param("https://user@mcp.example.com/mcp", id="userinfo, which this rule does not police"),
        ],
    )
    def test_an_absolute_uri_carries_no_fault(self, resource: str) -> None:
        assert resource_indicator_fault(resource) is None

    @pytest.mark.parametrize(
        ("resource", "expected"),
        [
            pytest.param("https://mcp.example.com#tag", ResourceIndicatorFault.FRAGMENT, id="a fragment"),
            pytest.param("https://mcp.example.com#", ResourceIndicatorFault.FRAGMENT, id="an empty fragment"),
            pytest.param("/mcp", ResourceIndicatorFault.RELATIVE, id="an absolute path"),
            pytest.param("mcp.example.com/mcp", ResourceIndicatorFault.RELATIVE, id="an authority with no scheme"),
            pytest.param("", ResourceIndicatorFault.RELATIVE, id="nothing at all"),
            pytest.param("https://[broken", ResourceIndicatorFault.MALFORMED, id="an authority that cannot be read"),
            pytest.param("https://mcp.example.com/a b", ResourceIndicatorFault.MALFORMED, id="a raw space"),
            pytest.param("https://mcp.example.com/a[b]", ResourceIndicatorFault.MALFORMED, id="raw brackets in a path"),
            pytest.param(
                "https://mcp.example.com/mcp?q=[1]", ResourceIndicatorFault.MALFORMED, id="raw brackets in a query"
            ),
            pytest.param(
                "urn:example:a[b]", ResourceIndicatorFault.MALFORMED, id="raw brackets where no authority holds them"
            ),
            pytest.param(
                "https://mcp.example.com:abc/mcp", ResourceIndicatorFault.MALFORMED, id="a port that is no number"
            ),
            pytest.param(" https://mcp.example.com/mcp", ResourceIndicatorFault.MALFORMED, id="a leading space"),
            pytest.param("https://mcp.example.com/mcp ", ResourceIndicatorFault.MALFORMED, id="a trailing space"),
            pytest.param("\x00https://mcp.example.com/mcp", ResourceIndicatorFault.MALFORMED, id="a leading null"),
            pytest.param("\x1fhttps://mcp.example.com/mcp", ResourceIndicatorFault.MALFORMED, id="a leading control"),
            pytest.param("https://mcp.example.com/mcp\x7f", ResourceIndicatorFault.MALFORMED, id="a delete character"),
            pytest.param("https://mcp.example.com/a\tb", ResourceIndicatorFault.MALFORMED, id="a tab"),
            pytest.param("https://mcp.example.com/a\nb", ResourceIndicatorFault.MALFORMED, id="a line break"),
            pytest.param(
                "https://mcp.example.com/%zz", ResourceIndicatorFault.MALFORMED, id="a percent escape of no digits"
            ),
            pytest.param(
                "https://mcp.example.com/%2", ResourceIndicatorFault.MALFORMED, id="a percent escape cut short"
            ),
            pytest.param(
                "https://mcp.example.com/caf\u00e9", ResourceIndicatorFault.MALFORMED, id="a character outside ASCII"
            ),
        ],
    )
    def test_a_value_no_token_could_name_carries_its_fault(
        self, resource: str, expected: ResourceIndicatorFault
    ) -> None:
        assert resource_indicator_fault(resource) is expected

    def test_no_character_outside_the_uri_repertoire_is_accepted_anywhere(self) -> None:
        """The parser deletes some characters and strips others off both ends, so the value is read first.

        A rule reading only the parser's components cannot see what it removed, and the set it removes is
        the parser's to change. Sweeping the value itself holds the rule to RFC 3986 rather than to that set.
        """
        repertoire = set(string.ascii_letters + string.digits + "-._~!$&'()*+,;=:/?#[]@%")
        positions = (
            "{c}https://mcp.example.com/a",
            "https://mcp.example.com/a{c}",
            "https://mcp.example.com/a{c}b",
            "https://mcp.example.com/a?x={c}",
            "https://mcp{c}.example.com/a",
        )
        accepted = [
            template.format(c=character)
            for code_point in range(0x300)
            for character in (chr(code_point),)
            # The fragment check owns this one and reports a fault of its own.
            if character != "#" and character not in repertoire
            for template in positions
            if resource_indicator_fault(template.format(c=character)) is None
        ]
        assert accepted == []

    def test_a_fragment_is_read_before_the_rest(self) -> None:
        """A value with both faults reports the fragment, so one message names one condition."""
        assert resource_indicator_fault("/mcp#tag") is ResourceIndicatorFault.FRAGMENT
