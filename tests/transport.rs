mod common;

use std::time::Duration;

use common::{
    Fixture, ProxyFixture, SocksFixture, TlsOriginFixture, TlsProxyFixture, run_x8, run_x8_with_env,
};

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Writes a wordlist with a single parameter.
fn wordlist(name: &str) -> String {
    let path = std::env::temp_dir().join(format!("x8-{name}-wordlist.txt"));
    std::fs::write(&path, "magic\n").unwrap();
    path.to_string_lossy().to_string()
}

#[test]
fn preserves_raw_request_target() {
    let fixture = Fixture::start();
    let url = fixture.url("/a/../b//c%2f?x=1&%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    let line = &requests[0].line;
    assert!(
        line.starts_with("GET /a/../b//c%2f?x=1&"),
        "unexpected request line: {line}"
    );
}

#[test]
fn preserves_literal_spaces_and_drops_fragments() {
    let fixture = Fixture::start();
    let url = fixture.url("/a b?x=1&%s#section");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    let line = &requests[0].line;
    assert!(
        line.starts_with("GET /a b?x=1&"),
        "unexpected request line: {line}"
    );
    assert!(!line.contains("#section"), "fragment leaked: {line}");
}

#[test]
fn forward_proxy_uses_absolute_form() {
    let fixture = Fixture::start();
    let url = "http://example.test/foo/../bar?x=1&%s";
    let proxy = format!("http://{}", fixture.address);
    let output = run_x8(&[
        "--test",
        "-x",
        &proxy,
        "-u",
        url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    let line = &requests[0].line;
    assert!(
        line.starts_with("GET http://example.test/foo/../bar?x=1&"),
        "unexpected request line: {line}"
    );
    assert_eq!(requests[0].header("host"), Some("example.test"));
    assert!(requests[0].header("proxy-connection").is_none());
}

#[test]
fn follows_redirects_with_referer() {
    let fixture = Fixture::start();
    let url = fixture.url("/redirect?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests[1].line.starts_with("GET /final "),
        "{}",
        requests[1].line
    );
    let referer = requests[1].header("referer").expect("referer header");
    assert!(referer.starts_with("http://"), "{referer}");
    assert!(referer.contains("/redirect?"), "{referer}");
}

#[test]
fn refuses_to_follow_non_http_redirects() {
    let fixture = Fixture::start();
    let url = fixture.url("/redirect-file?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.requests().len(), 1, "{:#?}", fixture.requests());
    assert!(
        stdout(&output).contains("HTTP/1.1 302"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn rejects_too_many_redirects() {
    let fixture = Fixture::start();
    let url = fixture.url("/loop?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("too many redirects"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn keeps_one_cookie_jar_per_scan_client() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie");
    let url = fixture.url("/setcookie?%s");
    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(requests.len() >= 2, "{requests:#?}");
    assert!(requests[0].header("cookie").is_none());
    assert!(
        requests[1..]
            .iter()
            .any(|request| request.header("cookie") == Some("session=abc123")),
        "{requests:#?}"
    );
}

#[test]
fn decodes_gzip_and_hides_decoding_headers() {
    let fixture = Fixture::start();
    let url = fixture.url("/gzip?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("gzipped\":true"), "{stdout}");
    assert!(!stdout.contains("content-encoding"), "{stdout}");
    assert!(!stdout.contains("content-length"), "{stdout}");
}

#[test]
fn a_transfer_coded_gzip_response_is_reported() {
    let fixture = Fixture::start();
    let url = fixture.url("/gzip-transfer?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("unsupported transfer encoding"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn keeps_an_uppercase_content_encoding_untouched() {
    let fixture = Fixture::start();
    let url = fixture.url("/gzip-uppercase?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("content-encoding: GZIP"), "{stdout}");
    assert!(!stdout.contains("gzipped\":true"), "{stdout}");
}

#[test]
fn reports_a_page_changing_parameter_in_every_output_mode() {
    let fixture = Fixture::start();
    let wordlist = wordlist("vary");

    let json = run_x8(&[
        "-u",
        &url_of(&fixture, "/vary?%s"),
        "-w",
        &wordlist,
        "-O",
        "json",
        "--max",
        "1",
        "--disable-custom-parameters",
        "--disable-progress-bar",
        "--remove-banner",
    ]);
    assert!(json.status.success(), "{}", stderr(&json));
    let json_stdout = stdout(&json);
    let json_start = json_stdout.find("[{").expect("json output");
    let parsed: serde_json::Value = serde_json::from_str(&json_stdout[json_start..]).unwrap();
    assert_eq!(parsed[0]["found_params"][0]["name"], "magic", "{parsed}");

    let url_output = run_x8(&[
        "-u",
        &url_of(&fixture, "/vary?%s"),
        "-w",
        &wordlist,
        "-O",
        "url",
        "--max",
        "1",
        "--disable-custom-parameters",
        "--disable-progress-bar",
        "--remove-banner",
    ]);
    assert!(url_output.status.success(), "{}", stderr(&url_output));
    assert!(
        stdout(&url_output).contains("magic="),
        "{}",
        stdout(&url_output)
    );

    let request_output = run_x8(&[
        "-u",
        &url_of(&fixture, "/vary?%s"),
        "-w",
        &wordlist,
        "-O",
        "request",
        "--max",
        "1",
        "--disable-custom-parameters",
        "--disable-progress-bar",
        "--remove-banner",
    ]);
    assert!(
        request_output.status.success(),
        "{}",
        stderr(&request_output)
    );
    let request = stdout(&request_output);
    assert!(request.contains("GET /vary?magic="), "{request}");
    assert!(request.contains("HTTP/1.1"), "{request}");
}

fn url_of(fixture: &Fixture, path: &str) -> String {
    fixture.url(path)
}

#[test]
fn request_files_get_the_previous_default_headers() {
    let fixture = Fixture::start();
    let request_file = std::env::temp_dir().join(format!("x8-request-{}.txt", std::process::id()));
    std::fs::write(
        &request_file,
        format!(
            "GET /raw/../path?%s HTTP/1.1\r\nHost: {}\r\n\r\n",
            fixture.address
        ),
    )
    .unwrap();

    let output = run_x8(&[
        "--test",
        "-r",
        request_file.to_str().unwrap(),
        "--proto",
        "http",
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests[0].header("accept"), Some("*/*"));
    assert_eq!(requests[0].header("accept-encoding"), Some("gzip"));
    assert!(requests[0].header("user-agent").is_none());
    assert!(
        requests[0].line.starts_with("GET /raw/../path?"),
        "{}",
        requests[0].line
    );
}

#[test]
fn request_file_range_does_not_gain_accept_encoding() {
    let fixture = Fixture::start();
    let request_file =
        std::env::temp_dir().join(format!("x8-range-request-{}.txt", std::process::id()));
    std::fs::write(
        &request_file,
        format!(
            "GET /range HTTP/1.1\r\nHost: {}\r\nRange: bytes=0-10\r\n\r\n",
            fixture.address
        ),
    )
    .unwrap();

    let output = run_x8(&[
        "--test",
        "-r",
        request_file.to_str().unwrap(),
        "--proto",
        "http",
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests[0].header("range"), Some("bytes=0-10"));
    assert_eq!(requests[0].header("accept-encoding"), None);
}

#[test]
fn skips_invalid_utf8_wordlist_lines() {
    let fixture = Fixture::start();
    let wordlist =
        std::env::temp_dir().join(format!("x8-invalid-wordlist-{}.txt", std::process::id()));
    std::fs::write(&wordlist, b"aaa\n\xff\nbbb\n").unwrap();
    let url = fixture.url("/vary?%s");

    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        wordlist.to_str().unwrap(),
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests.iter().any(|request| request.line.contains("aaa=")),
        "{requests:#?}"
    );
    assert!(
        requests.iter().any(|request| request.line.contains("bbb=")),
        "{requests:#?}"
    );
}

#[test]
fn bodyless_post_does_not_gain_content_type() {
    let fixture = Fixture::start();
    let wordlist = wordlist("post");
    let url = fixture.url("/headers");

    let output = run_x8(&[
        "--headers",
        "-X",
        "POST",
        "-u",
        &url,
        "-w",
        &wordlist,
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests[0].line.split_whitespace().next(), Some("POST"));
    assert_eq!(requests[0].header("content-type"), None);
    assert_eq!(requests[0].header("content-length"), Some("0"));
}

#[test]
fn normalizes_uppercase_header_names() {
    let fixture = Fixture::start();
    let url = fixture.url("/headers?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "-H",
        "X-API-KEY: value",
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests[0]
            .headers
            .iter()
            .any(|(key, value)| key == "X-Api-Key" && value == "value"),
        "{:#?}",
        requests[0]
    );
}

#[test]
fn header_discovery_title_cases_wire_names() {
    let fixture = Fixture::start();
    let wordlist =
        std::env::temp_dir().join(format!("x8-header-wordlist-{}.txt", std::process::id()));
    std::fs::write(&wordlist, "foo-bar\n").unwrap();
    let url = fixture.url("/headers");

    let output = run_x8(&[
        "--headers",
        "-u",
        &url,
        "-w",
        wordlist.to_str().unwrap(),
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.headers.iter().any(|(key, _)| key == "Foo-Bar")),
        "{requests:#?}"
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.headers.iter().any(|(key, _)| key == "foo-bar")),
        "{requests:#?}"
    );
}

#[test]
fn sends_bodies_for_custom_methods() {
    let fixture = Fixture::start();
    let url = fixture.url("/post");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "-X",
        "POST",
        "--body",
        "a=1&%s",
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests[0].line.starts_with("POST /post "),
        "{}",
        requests[0].line
    );
    assert!(
        String::from_utf8_lossy(&requests[0].body).starts_with("a=1&"),
        "{:?}",
        String::from_utf8_lossy(&requests[0].body)
    );
}

#[test]
fn sends_empty_header_values() {
    let fixture = Fixture::start();
    let url = fixture.url("/headers?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "-H",
        "X-Empty:",
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests[0].header("x-empty"), Some(""));
}

#[test]
fn preserves_duplicate_response_headers() {
    let fixture = Fixture::start();
    let url = fixture.url("/duplicate-headers?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert_eq!(stdout.matches("x-dup: one").count(), 1, "{stdout}");
    assert_eq!(stdout.matches("x-dup: two").count(), 1, "{stdout}");
}

#[test]
fn reports_http_1_0_responses() {
    let fixture = Fixture::start();
    let url = fixture.url("/old-http?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("HTTP/1.0 200"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn discards_binary_bodies_unless_requested() {
    let fixture = Fixture::start();
    let url = fixture.url("/binary?%s");

    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stdout(&output).contains("PNG"), "{}", stdout(&output));

    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--check-binary",
        "--remove-banner",
        "--disable-progress-bar",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("PNG"), "{}", stdout(&output));
}

// ---------------------------------------------------------------- proxies

#[test]
fn an_explicit_proxy_wins_over_the_environment_bypass() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-x",
            &proxy.url(),
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("NO_PROXY", "127.0.0.1")],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET http://127.0.0.1:"),
        "{}",
        requests[0].line
    );
    assert!(fixture.requests().is_empty(), "{:#?}", fixture.requests());
}

#[test]
fn an_ambient_proxy_is_skipped_for_an_excluded_network() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("HTTP_PROXY", &proxy.url()), ("NO_PROXY", "127.0.0.0/8")],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(proxy.requests().is_empty(), "{:#?}", proxy.requests());
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET /foo?"),
        "{}",
        requests[0].line
    );
}

#[test]
fn an_ambient_proxy_is_used_when_the_host_is_not_excluded() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("http_proxy", &proxy.url())],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET http://127.0.0.1:"),
        "{}",
        requests[0].line
    );
}

#[test]
fn the_uppercase_http_proxy_is_ignored_in_a_cgi_environment() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("HTTP_PROXY", &proxy.url()), ("REQUEST_METHOD", "GET")],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(proxy.requests().is_empty(), "{:#?}", proxy.requests());
    assert_eq!(fixture.requests().len(), 1, "{:#?}", fixture.requests());
}

#[test]
fn a_self_signed_https_proxy_is_accepted() {
    let fixture = Fixture::start();
    let proxy = TlsProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8(&[
        "--test",
        "-x",
        &proxy.url(),
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(
        output.status.success(),
        "{} {}",
        stdout(&output),
        stderr(&output)
    );
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET http://127.0.0.1:"),
        "{}",
        requests[0].line
    );
}

#[test]
fn the_connect_response_of_a_proxy_does_not_hide_the_origin_response() {
    let origin = TlsOriginFixture::start();
    let proxy = TlsProxyFixture::start();
    let url = origin.url("/foo?%s");
    let output = run_x8(&[
        "--test",
        "-x",
        &proxy.url(),
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(
        output.status.success(),
        "{} {}",
        stdout(&output),
        stderr(&output)
    );
    let stdout = stdout(&output);
    // the response of the origin is the one that is reported
    assert!(stdout.contains("HTTP/1.1 403"), "{stdout}");
    assert!(stdout.contains("forbidden"), "{stdout}");
    assert!(stdout.contains("x-origin: marker"), "{stdout}");
    // the headers of the proxy are not a part of it
    assert!(!stdout.contains("x-proxy"), "{stdout}");
}

#[test]
fn a_rejected_connect_fails_the_tunnel() {
    let origin = TlsOriginFixture::start();
    let proxy = TlsProxyFixture::start_rejecting();
    let url = origin.url("/foo?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-x",
        &proxy.url(),
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    // the redirect of the proxy is not an origin redirect
    assert!(!output.status.success(), "{}", stdout(&output));
    let stdout = stdout(&output);
    assert!(!stdout.contains("HTTP/1.1 302"), "{stdout}");
    assert!(!stdout.contains("too many redirects"), "{stdout}");
    assert!(origin.requests().is_empty(), "{:#?}", origin.requests());
    // the tunnel is not established again and again
    assert!(proxy.requests().len() <= 3, "{:#?}", proxy.requests());
}

#[test]
fn a_status_line_without_a_reason_phrase_is_parsed() {
    let fixture = Fixture::start();
    let url = fixture.url("/reasonless?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests[1].line.starts_with("GET /final "),
        "{}",
        requests[1].line
    );
}

#[test]
fn an_interim_response_without_a_reason_phrase_is_not_the_final_one() {
    let fixture = Fixture::start();
    let url = fixture.url("/reasonless-early?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 403"), "{stdout}");
    assert!(stdout.contains("forbidden"), "{stdout}");
    assert!(!stdout.contains("rel=preload"), "{stdout}");
}

#[test]
fn a_protocol_switch_ends_at_the_headers() {
    let fixture = Fixture::start();
    let url = fixture.url("/upgrade?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--timeout",
        "5",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 101"), "{stdout}");
}

#[test]
fn a_tab_in_a_location_is_removed() {
    let fixture = Fixture::start();
    let url = fixture.url("/location-tab?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests[1].line.starts_with("GET /final "),
        "{}",
        requests[1].line
    );
}

#[test]
fn a_cookie_is_not_inherited_by_a_redirect_out_of_its_scope() {
    let fixture = Fixture::start();
    let url = fixture.url("/scope/start?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 3, "{requests:#?}");
    // the cookie is scoped to /scope, so it is sent inside it
    assert_eq!(
        requests[1].header("cookie"),
        Some("session=abc123"),
        "{requests:#?}"
    );
    // and it is not sent out of it
    assert!(requests[2].header("cookie").is_none(), "{requests:#?}");
}

#[test]
fn the_cookies_of_a_complete_header_block_are_kept() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-truncated");
    let url = fixture.url("/truncated?%s");
    run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    // the body of the response is truncated, so the transfer of the first
    // request fails and it is retried
    let requests = fixture.requests();
    assert!(requests.len() >= 2, "{requests:#?}");
    // the cookie of the complete header block is sent by the retry
    assert!(
        requests
            .iter()
            .skip(1)
            .any(|request| request.header("cookie") == Some("session=abc123")),
        "{requests:#?}"
    );
}

#[test]
fn a_response_that_ends_with_an_abrupt_tls_close_is_kept() {
    let origin = TlsOriginFixture::start();
    let url = origin.url("/abrupt?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 403"), "{stdout}");
    assert!(stdout.contains("forbidden"), "{stdout}");
}

#[test]
fn a_truncated_tls_response_is_rejected() {
    let origin = TlsOriginFixture::start();
    let url = origin.url("/truncated?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    // the body of the response is truncated
    assert!(!output.status.success(), "{}", stdout(&output));
}

#[test]
fn an_url_with_surrounding_whitespace_is_accepted() {
    let fixture = Fixture::start();
    let url = format!("  {}  ", fixture.url("/foo?%s"));
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
}

#[test]
fn a_backslash_does_not_change_the_authority() {
    let fixture = Fixture::start();
    let url = format!("http://{}\\foo", fixture.address);
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    // the request reaches the origin, so the authority is the expected one
    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
}

#[test]
fn a_default_port_bypass_is_used_by_the_preflight_and_the_transfer() {
    let proxy = ProxyFixture::start();
    let output = run_x8_with_env(
        &[
            "--test",
            "--http",
            "2",
            "-u",
            "http://localhost:80/start",
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("HTTP_PROXY", &proxy.url()), ("NO_PROXY", "localhost:80")],
    );

    // the bypass applies, so the proxy is not used and the route is not
    // rejected as an unsupported one
    assert!(proxy.requests().is_empty(), "{:#?}", proxy.requests());
    assert!(
        !stdout(&output).contains("cannot be used through"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn a_port_qualified_bypass_is_used() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = format!("http://localhost:{}/start", fixture.port());
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[
            ("HTTP_PROXY", &proxy.url()),
            ("NO_PROXY", &format!("localhost:{}", fixture.port())),
        ],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(proxy.requests().is_empty(), "{:#?}", proxy.requests());
    assert_eq!(fixture.requests().len(), 1, "{:#?}", fixture.requests());
}

#[test]
fn a_malformed_proxy_variable_is_skipped() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[
            ("HTTP_PROXY", "http://[invalid"),
            ("http_proxy", &proxy.url()),
        ],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(proxy.requests().len(), 1, "{:#?}", proxy.requests());
}

#[test]
fn an_explicit_cookie_is_replaced_by_a_learned_one_on_a_redirect() {
    let fixture = Fixture::start();
    let url = fixture.url("/cookie-explicit?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-H",
        "Cookie: session=old",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    // the explicit cookie is used on the initial hop
    assert_eq!(
        requests[0].header("cookie"),
        Some("session=old"),
        "{requests:#?}"
    );
    // the learned cookie is used on the redirect hop
    assert_eq!(
        requests[1].header("cookie"),
        Some("session=new"),
        "{requests:#?}"
    );
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 200"), "{stdout}");
    assert!(stdout.contains("learned"), "{stdout}");
}

#[test]
fn the_cookies_of_a_stalled_response_are_kept() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-stalled");
    let url = fixture.url("/stall?%s");
    run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--timeout",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    // the body of the response never arrives, so the attempts time out
    let requests = fixture.requests();
    assert!(requests.len() >= 2, "{requests:#?}");
    // the cookie of the headers is sent by the retry
    assert!(
        requests
            .iter()
            .skip(1)
            .any(|request| request.header("cookie") == Some("session=abc123")),
        "{requests:#?}"
    );
}

#[test]
fn an_unsupported_proxy_scheme_is_skipped() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[
            ("HTTP_PROXY", "ftp://127.0.0.1:8080"),
            ("http_proxy", &proxy.url()),
        ],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(proxy.requests().len(), 1, "{:#?}", proxy.requests());
}

#[test]
fn a_proxy_value_with_whitespace_is_normalized() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("HTTP_PROXY", &format!("  {}  ", proxy.url()))],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(proxy.requests().len(), 1, "{:#?}", proxy.requests());
}

#[test]
fn a_backslash_and_a_tab_are_normalized_in_the_target() {
    let fixture = Fixture::start();
    let url = format!("http://{}/fo\tto", fixture.address);
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    // the bytes of the target are the ones of the standard url parser
    assert!(
        requests[0].line.starts_with("GET /foto?"),
        "{}",
        requests[0].line
    );
}

#[test]
fn the_headers_of_an_empty_gzip_response_are_kept() {
    let fixture = Fixture::start();
    let url = fixture.url("/empty-gzip?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("content-encoding: gzip"), "{stdout}");
    assert!(stdout.contains("content-length: 0"), "{stdout}");
}

#[test]
fn a_forced_http2_through_a_proxy_is_rejected() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8(&[
        "--test",
        "--http",
        "2",
        "-x",
        &proxy.url(),
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(!output.status.success());
    assert!(stdout(&output).contains("HTTP/2"), "{}", stdout(&output));
    assert!(proxy.requests().is_empty(), "{:#?}", proxy.requests());
}

#[test]
fn the_uppercase_proxy_variable_wins() {
    let fixture = Fixture::start();
    let proxy = ProxyFixture::start();
    let other = ProxyFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8_with_env(
        &[
            "--test",
            "-u",
            &url,
            "--max",
            "1",
            "--remove-banner",
            "--disable-progress-bar",
        ],
        &[("HTTP_PROXY", &proxy.url()), ("http_proxy", &other.url())],
    );

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(proxy.requests().len(), 1, "{:#?}", proxy.requests());
    assert!(other.requests().is_empty(), "{:#?}", other.requests());
}

#[test]
fn a_socks5_proxy_tunnels_the_request() {
    let fixture = Fixture::start();
    let socks = SocksFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8(&[
        "--test",
        "-x",
        &socks.url(),
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(
        output.status.success(),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    let requests = socks.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    // the name is resolved by the client
    assert_eq!(requests[0].address_type, 1, "{requests:#?}");
    assert_eq!(requests[0].address, "127.0.0.1", "{requests:#?}");
    assert_eq!(requests[0].port, fixture.port(), "{requests:#?}");
}

#[test]
fn a_socks5h_proxy_resolves_the_name() {
    let fixture = Fixture::start();
    let socks = SocksFixture::start();
    let url = format!("http://localhost:{}/foo?%s", fixture.port());
    let proxy = format!("socks5h://{}", socks.address);
    let output = run_x8(&[
        "--test",
        "-x",
        &proxy,
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = socks.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    // the name is resolved by the proxy
    assert_eq!(requests[0].address_type, 3, "{requests:#?}");
    assert_eq!(requests[0].address, "localhost", "{requests:#?}");
}

#[test]
fn a_forced_http2_through_a_socks_proxy_is_not_rejected() {
    let fixture = Fixture::start();
    let socks = SocksFixture::start();
    let url = fixture.url("/foo?%s");
    let output = run_x8(&[
        "--test",
        "--http",
        "2",
        "-x",
        &socks.url(),
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    // the socks proxy establishes a tunnel, so the route is supported
    assert!(
        !stdout(&output).contains("cannot be used through"),
        "{}",
        stdout(&output)
    );
    // the request is sent through the tunnel: the h2c one cannot be
    // answered by a plain http server, so it is retried
    assert!(!socks.requests().is_empty(), "{:#?}", socks.requests());
}

// ------------------------------------------------------------- redirects

#[test]
fn a_slow_redirect_body_does_not_block_the_next_hop() {
    let fixture = Fixture::start();
    let url = fixture.url("/slow-redirect?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "--timeout",
        "1",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.line.starts_with("GET /final")),
        "{requests:#?}"
    );
}

#[test]
fn a_chain_that_exceeds_the_timeout_of_the_attempt_fails() {
    let fixture = Fixture::start();
    let url = fixture.url("/slow-redirect-chain?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "--timeout",
        "1",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(!output.status.success(), "{}", stdout(&output));
    assert!(stdout(&output).contains("timed out"), "{}", stdout(&output));
}

#[test]
fn a_redirect_keeps_the_raw_path() {
    let fixture = Fixture::start();
    let url = fixture.url("/raw-redirect?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests[1].line.starts_with("GET /raw/a/.././b/%2e/%2f"),
        "{}",
        requests[1].line
    );
}

#[test]
fn an_invalid_location_is_not_followed() {
    let fixture = Fixture::start();
    let url = fixture.url("/invalid-location?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.requests().len(), 1, "{:#?}", fixture.requests());
    assert!(
        stdout(&output).contains("HTTP/1.1 302"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn the_redirect_limit_matches_the_previous_policy() {
    let fixture = Fixture::start();
    let url = fixture.url("/chain0?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(!output.status.success());
    assert!(
        stdout(&output).contains("too many redirects"),
        "{}",
        stdout(&output)
    );
    // the tenth redirect response is the last one that is received
    let requests = fixture.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.line.contains("/chain9")),
        "{requests:#?}"
    );
    assert!(
        !requests
            .iter()
            .any(|request| request.line.contains("/chain10")),
        "{requests:#?}"
    );
}

#[test]
fn a_response_with_a_location_is_not_a_redirect() {
    let fixture = Fixture::start();
    let url = fixture.url("/location-ok?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    // the original response is kept
    assert_eq!(fixture.requests().len(), 1, "{:#?}", fixture.requests());
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 200"), "{stdout}");
    assert!(stdout.contains("the original body"), "{stdout}");
}

#[test]
fn an_unusable_location_keeps_the_body() {
    let fixture = Fixture::start();
    let url = fixture.url("/invalid-url-location?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fixture.requests().len(), 1, "{:#?}", fixture.requests());
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 302"), "{stdout}");
    assert!(stdout.contains("redirecting"), "{stdout}");
}

#[test]
fn a_same_scheme_reference_stays_on_the_host() {
    let fixture = Fixture::start();
    let url = fixture.url("/dir/start?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests[1].line.starts_with("GET /dir/next "),
        "{}",
        requests[1].line
    );
}

#[test]
fn a_fragment_is_not_a_part_of_the_referer() {
    let fixture = Fixture::start();
    let url = fixture.url("/redirect-fragment?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(
        requests[1].line.starts_with("GET /final "),
        "{}",
        requests[1].line
    );
    let referer = requests[1].header("referer").expect("referer header");
    assert!(!referer.contains('#'), "{referer}");
}

#[test]
fn the_credentials_are_dropped_on_another_origin() {
    let fixture = Fixture::start();
    let other = Fixture::start();
    let url = format!("{}?to={}/final", fixture.url("/redirect-to"), other.address);
    let output = run_x8(&[
        "--test",
        "-L",
        "-H",
        "Authorization: Bearer secret",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = other.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].header("authorization").is_none(),
        "{requests:#?}"
    );
}

#[test]
fn the_credentials_are_kept_within_the_same_origin() {
    let fixture = Fixture::start();
    let url = fixture.url("/redirect?%s");
    let output = run_x8(&[
        "--test",
        "-L",
        "-H",
        "Authorization: Bearer secret",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert_eq!(
        requests[1].header("authorization"),
        Some("Bearer secret"),
        "{requests:#?}"
    );
}

// ----------------------------------------------------------------- cookies

#[test]
fn a_cookie_is_scoped_to_the_raw_path() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-raw");
    let url = fixture.url("/a/%2e%2e/special/start?%s");
    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.header("cookie") == Some("session=abc123")),
        "{requests:#?}"
    );
}

#[test]
fn a_cookie_of_another_domain_is_ignored() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-domain");
    let url = fixture.url("/setcookie-other-domain?%s");
    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(requests.len() >= 2, "{requests:#?}");
    assert!(
        requests
            .iter()
            .all(|request| request.header("cookie").is_none()),
        "{requests:#?}"
    );
}

#[test]
fn a_non_ascii_cookie_value_is_preserved() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-non-ascii");
    let url = fixture.url("/setcookie-non-ascii?%s");
    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.header("cookie") == Some("session=caf\u{e9}")),
        "{requests:#?}"
    );
}

#[test]
fn an_invalid_cookie_path_falls_back_to_the_default_one() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-path");
    let url = fixture.url("/setcookie-invalid-path?%s");
    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.header("cookie") == Some("session=abc123")),
        "{requests:#?}"
    );
}

#[test]
fn an_expired_cookie_removes_the_stored_one() {
    let fixture = Fixture::start();
    let wordlist = wordlist("cookie-delete");
    let url = fixture.url("/setcookie-delete?%s");
    let output = run_x8(&[
        "-u",
        &url,
        "-w",
        &wordlist,
        "--reflected-only",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(requests.len() >= 3, "{requests:#?}");
    // the second response deletes the cookie
    assert!(
        !requests[2..]
            .iter()
            .any(|request| request.header("cookie").is_some()),
        "{requests:#?}"
    );
}

// -------------------------------------------------------------------- head

#[test]
fn a_head_request_sends_its_body() {
    let fixture = Fixture::start();
    let url = fixture.url("/head");
    let output = run_x8(&[
        "--test",
        "-X",
        "HEAD",
        "--invert",
        "--body",
        "v=%s",
        "-u",
        &url,
        "--max",
        "0",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("HEAD /head "),
        "{}",
        requests[0].line
    );
    assert_eq!(requests[0].header("content-length"), Some("2"));
    assert_eq!(requests[0].body, b"v=".to_vec());
}

#[test]
fn a_head_upload_reuses_the_connections() {
    let fixture = Fixture::start();
    let wordlist = wordlist("head-reuse");
    let url = fixture.url("/head-keepalive?%s");
    let output = run_x8(&[
        "-X",
        "HEAD",
        "--invert",
        "--body",
        "v=%s",
        "-u",
        &url,
        "-w",
        &wordlist,
        "-c",
        "4",
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(requests.len() >= 8, "{requests:#?}");
    // the connection of a head upload is reused
    assert!(
        fixture.connections() <= 4,
        "the connections were not reused: {}",
        fixture.connections()
    );
}

#[test]
fn a_head_upload_finishes_at_the_response_headers() {
    let fixture = Fixture::start();
    // the response announces a length, but no body is sent
    let url = fixture.url("/head-keepalive");
    let started = std::time::Instant::now();
    let output = run_x8(&[
        "--test",
        "-X",
        "HEAD",
        "--invert",
        "--body",
        "v=%s",
        "-u",
        &url,
        "--max",
        "0",
        "--timeout",
        "5",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("HEAD /head-keepalive "),
        "{}",
        requests[0].line
    );
    assert_eq!(requests[0].header("content-length"), Some("2"));
    assert_eq!(requests[0].body, b"v=".to_vec());
    assert!(
        stdout(&output).contains("HTTP/1.1 200"),
        "{}",
        stdout(&output)
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the transfer waited for the body of the response: {:?}",
        started.elapsed()
    );
}

// --------------------------------------------------------------- responses

#[test]
fn an_http_0_9_response_is_reported_as_a_successful_one() {
    let fixture = Fixture::start();
    let url = fixture.url("/http09?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("HTTP/0.9 200"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn the_first_content_type_defines_the_body() {
    let fixture = Fixture::start();
    let url = fixture.url("/two-content-types?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("a plain text body"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn the_trailers_are_not_a_part_of_the_headers() {
    let fixture = Fixture::start();
    let url = fixture.url("/trailers?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("hello"), "{stdout}");
    assert!(!stdout.contains("x-trailer"), "{stdout}");
}

#[test]
fn a_non_ascii_header_value_is_not_printed() {
    let fixture = Fixture::start();
    let url = fixture.url("/non-ascii?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("x-caf"), "{stdout}");
    assert!(!stdout.contains("café"), "{stdout}");
}

#[test]
fn an_interim_response_does_not_hide_the_origin_response() {
    let fixture = Fixture::start();
    let url = fixture.url("/early-hints?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 403"), "{stdout}");
    assert!(stdout.contains("forbidden"), "{stdout}");
    // the headers of the interim response are not a part of the response
    assert!(!stdout.contains("x-link"), "{stdout}");
    assert!(!stdout.contains("rel=preload"), "{stdout}");
}

#[test]
fn a_continue_response_does_not_hide_the_origin_response() {
    let fixture = Fixture::start();
    let url = fixture.url("/continue?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let stdout = stdout(&output);
    assert!(stdout.contains("HTTP/1.1 200"), "{stdout}");
    assert!(stdout.contains("ok"), "{stdout}");
}

// --------------------------------------------------------------------- cli

#[test]
fn a_header_value_template_is_accepted() {
    let fixture = Fixture::start();
    let wordlist = wordlist("template");
    let url = fixture.url("/headers");
    let output = run_x8(&[
        "--headers",
        "-H",
        "X-Example: prefix %s",
        "--param-template",
        "%k:%v",
        "-u",
        &url,
        "-w",
        &wordlist,
        "--max",
        "1",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests.iter().any(|request| request
            .header("x-example")
            .is_some_and(|value| value.starts_with("prefix magic:"))),
        "{requests:#?}"
    );
}

#[test]
fn a_url_file_with_a_single_slash_is_accepted() {
    let fixture = Fixture::start();
    // an url with a single slash after the scheme
    let url_file = std::env::temp_dir().join(format!("x8-urls-{}.txt", std::process::id()));
    std::fs::write(
        &url_file,
        format!("http:/127.0.0.1:{}/foo\n", fixture.port()),
    )
    .unwrap();

    let output = run_x8(&[
        "--test",
        "-u",
        url_file.to_str().unwrap(),
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET /foo"),
        "{}",
        requests[0].line
    );
}

#[test]
fn a_url_file_entry_with_whitespace_is_accepted() {
    let fixture = Fixture::start();
    let url_file = std::env::temp_dir().join(format!("x8-urls-space-{}.txt", std::process::id()));
    std::fs::write(&url_file, format!("  http://{}/foo  \n", fixture.address)).unwrap();

    let output = run_x8(&[
        "--test",
        "-u",
        url_file.to_str().unwrap(),
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET /foo"),
        "{}",
        requests[0].line
    );
}

#[test]
fn a_url_with_four_slashes_keeps_the_path() {
    let fixture = Fixture::start();
    let url = format!("http:////{}/foo", fixture.address);

    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert!(
        requests[0].line.starts_with("GET /foo"),
        "{}",
        requests[0].line
    );
}

#[test]
fn a_header_name_keeps_its_utf8_bytes() {
    let fixture = Fixture::start();
    let url = fixture.url("/headers?%s");
    let output = run_x8(&[
        "--test",
        "-u",
        &url,
        "-H",
        "X-Café: value",
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert!(
        requests[0]
            .headers
            .iter()
            .any(|(key, value)| key == "X-Café" && value == "value"),
        "{:#?}",
        requests[0]
    );
}

#[test]
fn a_user_issued_connect_uses_the_authority_form() {
    let fixture = Fixture::start();
    let url = fixture.url("/connect");
    let output = run_x8(&[
        "--test",
        "-X",
        "CONNECT",
        "-u",
        &url,
        "--max",
        "1",
        "--remove-banner",
        "--disable-progress-bar",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let requests = fixture.requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    assert_eq!(
        requests[0].line.trim(),
        format!("CONNECT {} HTTP/1.1", fixture.address)
    );
}

// ------------------------------------------------------------- concurrency

#[test]
fn every_url_gets_a_row_in_the_output() {
    let fixture = Fixture::start();
    let wordlist = wordlist("concurrent");
    let url_file = std::env::temp_dir().join(format!("x8-concurrent-{}.txt", std::process::id()));
    let urls: Vec<String> = (0..16)
        .map(|number| fixture.url(&format!("/url{number}?%s")))
        .collect();
    std::fs::write(&url_file, urls.join("\n")).unwrap();

    let output_file =
        std::env::temp_dir().join(format!("x8-concurrent-{}.out", std::process::id()));

    let output = run_x8(&[
        "-u",
        url_file.to_str().unwrap(),
        "-w",
        &wordlist,
        "-W",
        "0",
        "-o",
        output_file.to_str().unwrap(),
        "--disable-custom-parameters",
        "--disable-progress-bar",
        "--remove-banner",
    ]);

    assert!(output.status.success(), "{}", stderr(&output));
    let rows = std::fs::read_to_string(&output_file).unwrap();
    assert_eq!(rows.lines().count(), 16, "{rows}");
    for number in 0..16 {
        assert!(
            rows.contains(&format!("/url{number}")),
            "the url {number} is missing: {rows}"
        );
    }
}

// ------------------------------------------------------------ cancellation

#[tokio::test]
async fn a_canceled_request_is_dropped() {
    use curl::easy::HttpVersion;
    use x8::network::curl_client::{CurlClient, TransferPlan};

    let fixture = Fixture::start();
    let client = CurlClient::new(None, Some(Duration::from_secs(4)), false, HttpVersion::Any);

    let plan = TransferPlan {
        method: "GET".to_string(),
        dial_url: fixture.url("/hang"),
        request_target: "/hang".to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        has_body: false,
        proxy: None,
        deadline: Some(std::time::Instant::now() + Duration::from_secs(4)),
        base: x8::network::target::Target {
            scheme: "http".to_string(),
            host: "127.0.0.1".to_string(),
            port: None,
            path: "/hang".to_string(),
        },
        http_version: HttpVersion::Any,
        check_binary: false,
        follow_redirects: false,
    };

    let started = std::time::Instant::now();
    // the caller drops the request future
    let _ = tokio::time::timeout(Duration::from_millis(200), client.execute(plan)).await;

    // the peer must see the connection closed long before the transfer timeout
    let mut waited = Duration::ZERO;
    let closed = loop {
        let closed = *fixture.closed.lock().unwrap();
        if closed.is_some() || waited >= Duration::from_secs(3) {
            break closed;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += Duration::from_millis(50);
    };

    assert!(
        closed.is_some(),
        "the connection was not closed: {started:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the connection was closed too late: {:?}",
        started.elapsed()
    );
}
