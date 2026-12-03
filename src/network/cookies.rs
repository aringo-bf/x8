//! A minimal cookie jar.
//!
//! The jar works with the *raw* request path, the very same bytes that are
//! sent to the server. The standard URL parser normalizes dot segments and
//! percent-encoded dots, so a cookie learned for `/a/%2e%2e/special` would
//! never be matched against a request to `/a/%2e%2e/special/start`.
//! Keeping the raw path makes the cookie scope match the request exactly.
//!
//! The origin of a cookie is still validated: a response of `127.0.0.1`
//! cannot change a cookie of `localhost`, and a cookie of an address
//! literal is not shared with its neighbours.

use std::{net::IpAddr, time::UNIX_EPOCH};

/// The current unix time in seconds.
fn unix_time() -> u64 {
    UNIX_EPOCH
        .elapsed()
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Removes the brackets of an ipv6 literal.
fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// Whether the host is an address literal.
fn is_address(host: &str) -> bool {
    unbracket(host).parse::<IpAddr>().is_ok()
}

/// Whether the domain of a cookie matches the host of a request.
///
/// RFC 6265, section 5.1.3: the strings have to be identical, or the host
/// has to be a subdomain of the domain. The latter is not allowed for the
/// address literals: `0.0.1` is not a parent of `127.0.0.1`.
fn domain_matches(domain: &str, host: &str) -> bool {
    let domain = unbracket(domain);
    let host = unbracket(host);

    if domain.eq_ignore_ascii_case(host) {
        return true;
    }

    // the subdomains of an address literal are not a thing
    if is_address(host) {
        return false;
    }

    host.len() > domain.len()
        && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// Whether the origin is a secure one.
///
/// The previous transport treated the localhost and the loopback addresses
/// as secure ones, so a `Secure` cookie is still sent to them.
fn is_secure_origin(host: &str, secure_origin: bool) -> bool {
    if secure_origin {
        return true;
    }

    let host = unbracket(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }

    host.parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

/// A cookie stored by the jar.
#[derive(Debug, Clone)]
struct StoredCookie {
    name: String,
    value: String,
    /// the domain the cookie belongs to
    domain: String,
    /// whether the cookie was stored without an explicit `Domain` attribute
    host_only: bool,
    /// the path the cookie is scoped to
    path: String,
    /// whether the cookie may only be sent over https
    secure: bool,
    /// the unix time the cookie expires at
    expires: Option<u64>,
}

impl StoredCookie {
    fn is_expired(&self, now: u64) -> bool {
        self.expires.is_some_and(|expires| expires <= now)
    }

    /// RFC 6265, section 5.1.3
    fn domain_matches(&self, host: &str) -> bool {
        if self.host_only {
            // a cookie without a domain attribute belongs to the very same
            // host: its subdomains do not get it
            return unbracket(&self.domain).eq_ignore_ascii_case(unbracket(host));
        }

        domain_matches(&self.domain, host)
    }

    /// RFC 6265, section 5.1.4
    fn path_matches(&self, request_path: &str) -> bool {
        if request_path == self.path {
            return true;
        }

        if !request_path.starts_with(&self.path) {
            return false;
        }

        self.path.ends_with('/') || request_path.as_bytes().get(self.path.len()) == Some(&b'/')
    }
}

/// The default path of a cookie, RFC 6265, section 5.1.4.
fn default_path(request_path: &str) -> String {
    if !request_path.starts_with('/') {
        return "/".to_string();
    }

    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(index) => request_path[..index].to_string(),
    }
}

/// Strips the query string from a raw path.
fn path_only(request_path: &str) -> &str {
    match request_path.find('?') {
        Some(index) => &request_path[..index],
        None => request_path,
    }
}

/// A cookie jar shared by every request of a scan.
#[derive(Debug, Default)]
pub struct CookieJar {
    cookies: Vec<StoredCookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores the `Set-Cookie` headers of a response.
    ///
    /// `host` and `path` are the raw authority and path of the request that
    /// produced the response. The values are the raw ones: the printed
    /// headers are not always the same as the received ones.
    pub fn store_response_cookies(&mut self, set_cookies: &[String], host: &str, path: &str) {
        let now = unix_time();

        for value in set_cookies {
            let Ok(cookie) = cookie::Cookie::parse(value.clone()) else {
                continue;
            };

            let name = cookie.name().to_string();
            let cookie_value = cookie.value().to_string();

            // The domain of the cookie has to match the origin of the
            // response: a cookie of another domain is ignored entirely, so
            // it neither replaces nor removes anything.
            let (domain, host_only) = match cookie.domain() {
                Some(domain) => {
                    let domain = domain.trim().trim_start_matches('.');
                    if domain.is_empty() {
                        // an empty domain attribute means a host only cookie
                        (unbracket(host).to_ascii_lowercase(), true)
                    } else {
                        // The domain is canonicalized with the same rules as
                        // the host of the request, so a matching
                        // internationalized domain is accepted.
                        let Ok(domain) = idna::domain_to_ascii(domain) else {
                            log::debug!("the cookie domain cannot be used");
                            continue;
                        };
                        let domain = domain.to_lowercase();

                        if !domain_matches(&domain, host) {
                            log::debug!("the cookie of {domain} does not match {host}");
                            continue;
                        }

                        (domain, false)
                    }
                }
                None => (unbracket(host).to_ascii_lowercase(), true),
            };

            // An invalid path attribute is ignored: the default path of the
            // raw request path is used instead.
            let cookie_path = match cookie.path() {
                Some(path) if path.starts_with('/') => path.to_string(),
                _ => default_path(path_only(path)),
            };

            let secure = cookie.secure().unwrap_or(false);

            let expires = match cookie.max_age() {
                Some(max_age) => {
                    if max_age <= std::time::Duration::ZERO {
                        // the cookie is deleted right away
                        self.remove(&name, &domain, &cookie_path);
                        continue;
                    }
                    Some(now.saturating_add(max_age.whole_seconds().max(0) as u64))
                }
                None => cookie
                    .expires()
                    .and_then(|expires| expires.datetime())
                    .map(|datetime| datetime.unix_timestamp().max(0) as u64),
            };

            let stored = StoredCookie {
                name: name.clone(),
                value: cookie_value,
                domain,
                host_only,
                path: cookie_path,
                secure,
                expires,
            };

            // a cookie with the same name, domain and path is replaced
            self.cookies.retain(|existing| {
                !(existing.name == stored.name
                    && existing.domain.eq_ignore_ascii_case(&stored.domain)
                    && existing.path == stored.path)
            });

            self.cookies.push(stored);
        }

        self.cookies.retain(|cookie| !cookie.is_expired(now));
    }

    fn remove(&mut self, name: &str, domain: &str, path: &str) {
        self.cookies.retain(|existing| {
            !(existing.name == name
                && existing.domain.eq_ignore_ascii_case(domain)
                && existing.path == path)
        });
    }

    /// Returns the value of the `Cookie` header for the given request.
    pub fn request_header(&self, host: &str, path: &str, secure_origin: bool) -> Option<String> {
        let request_path = path_only(path);
        let now = unix_time();
        let secure = is_secure_origin(host, secure_origin);

        let mut header = String::new();

        for cookie in &self.cookies {
            if cookie.is_expired(now) {
                continue;
            }
            if cookie.secure && !secure {
                continue;
            }
            if !cookie.domain_matches(host) {
                continue;
            }
            if !cookie.path_matches(request_path) {
                continue;
            }

            if !header.is_empty() {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(&cookie.value);
        }

        if header.is_empty() {
            None
        } else {
            Some(header)
        }
    }

    /// The number of stored cookies.
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Whether the jar is empty.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(value: &str) -> Vec<String> {
        vec![value.to_string()]
    }

    #[test]
    fn default_path_follows_the_raw_request_path() {
        assert_eq!(default_path("/a/%2e%2e/special/start"), "/a/%2e%2e/special");
        assert_eq!(default_path("/a/b"), "/a");
        assert_eq!(default_path("/a"), "/");
        assert_eq!(default_path("/"), "/");
    }

    #[test]
    fn matches_cookies_against_the_raw_path() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(
            &header("session=abc123"),
            "example.test",
            "/a/%2e%2e/special/start",
        );

        assert_eq!(
            jar.request_header("example.test", "/a/%2e%2e/special/start", false),
            Some("session=abc123".to_string())
        );
        assert_eq!(jar.request_header("example.test", "/other", false), None);
    }

    #[test]
    fn keeps_the_explicit_path_attribute() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(
            &header("session=abc123; Path=/a/%2e%2e/special"),
            "example.test",
            "/a/%2e%2e/special/start",
        );

        assert_eq!(
            jar.request_header("example.test", "/a/%2e%2e/special/start", false),
            Some("session=abc123".to_string())
        );
        assert_eq!(jar.request_header("example.test", "/a/other", false), None);
    }

    #[test]
    fn an_invalid_path_attribute_falls_back_to_the_default_one() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(
            &header("session=abc123; Path=bogus"),
            "example.test",
            "/a/b/start",
        );

        assert_eq!(
            jar.request_header("example.test", "/a/b/start", false),
            Some("session=abc123".to_string())
        );
        assert_eq!(jar.request_header("example.test", "/other", false), None);
    }

    #[test]
    fn secure_cookies_are_not_sent_over_plaintext() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=abc123; Secure"), "example.test", "/");

        assert_eq!(jar.request_header("example.test", "/", false), None);
        assert_eq!(
            jar.request_header("example.test", "/", true),
            Some("session=abc123".to_string())
        );
    }

    #[test]
    fn the_loopback_addresses_are_secure_ones() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=abc123; Secure"), "127.0.0.1", "/");
        jar.store_response_cookies(&header("token=def456; Secure"), "localhost", "/");

        assert_eq!(
            jar.request_header("127.0.0.1", "/", false),
            Some("session=abc123".to_string())
        );
        assert_eq!(
            jar.request_header("localhost", "/", false),
            Some("token=def456".to_string())
        );
    }

    #[test]
    fn replaces_a_cookie_with_the_same_scope() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=first"), "example.test", "/");
        jar.store_response_cookies(&header("session=second"), "example.test", "/");

        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.request_header("example.test", "/", false),
            Some("session=second".to_string())
        );
    }

    #[test]
    fn a_cookie_of_another_domain_is_ignored() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=first"), "localhost", "/");

        // the response of another origin cannot change the cookie
        jar.store_response_cookies(
            &header("session=second; Domain=localhost"),
            "127.0.0.1",
            "/",
        );

        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.request_header("localhost", "/", false),
            Some("session=first".to_string())
        );
        assert_eq!(jar.request_header("127.0.0.1", "/", false), None);
    }

    #[test]
    fn a_cookie_of_another_domain_cannot_delete_a_cookie() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=first"), "localhost", "/");

        jar.store_response_cookies(
            &header("session=; Domain=localhost; Max-Age=0"),
            "127.0.0.1",
            "/",
        );

        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.request_header("localhost", "/", false),
            Some("session=first".to_string())
        );
    }

    #[test]
    fn an_expired_cookie_removes_the_stored_one() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=first"), "example.test", "/");

        jar.store_response_cookies(&header("session=; Max-Age=0"), "example.test", "/");

        assert_eq!(jar.len(), 0);
        assert_eq!(jar.request_header("example.test", "/", false), None);
    }

    #[test]
    fn a_subdomain_of_the_domain_shares_the_cookie() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(
            &header("session=abc123; Domain=example.test"),
            "example.test",
            "/",
        );

        assert_eq!(
            jar.request_header("sub.example.test", "/", false),
            Some("session=abc123".to_string())
        );
        assert_eq!(jar.request_header("notexample.test", "/", false), None);
    }

    #[test]
    fn a_host_only_cookie_is_not_shared_with_the_subdomains() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=abc123"), "example.test", "/");

        assert_eq!(
            jar.request_header("example.test", "/", false),
            Some("session=abc123".to_string())
        );
        assert_eq!(jar.request_header("sub.example.test", "/", false), None);
    }

    #[test]
    fn an_address_literal_is_not_a_parent_of_another_one() {
        let mut jar = CookieJar::new();

        // the suffix of an address is not a domain
        jar.store_response_cookies(&header("session=abc123; Domain=0.0.1"), "127.0.0.1", "/");

        assert_eq!(jar.len(), 0);
        assert_eq!(jar.request_header("127.0.0.1", "/", false), None);
    }

    #[test]
    fn an_exact_address_literal_is_accepted() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(
            &header("session=abc123; Domain=127.0.0.1"),
            "127.0.0.1",
            "/",
        );

        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.request_header("127.0.0.1", "/", false),
            Some("session=abc123".to_string())
        );
    }

    #[test]
    fn an_ipv6_literal_is_compared_without_the_brackets() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=abc123"), "[::1]", "/");

        assert_eq!(
            jar.request_header("[::1]", "/", false),
            Some("session=abc123".to_string())
        );
    }

    #[test]
    fn an_internationalized_domain_is_canonicalized() {
        let mut jar = CookieJar::new();
        // the host of the request is the punycode form of the domain
        jar.store_response_cookies(
            &header("session=abc123; Domain=éxample.test"),
            "xn--xample-9ua.test",
            "/",
        );

        assert_eq!(jar.len(), 1);
        assert_eq!(
            jar.request_header("xn--xample-9ua.test", "/", false),
            Some("session=abc123".to_string())
        );
    }

    #[test]
    fn a_non_ascii_value_is_preserved() {
        let mut jar = CookieJar::new();
        jar.store_response_cookies(&header("session=caf\u{e9}"), "example.test", "/");

        assert_eq!(
            jar.request_header("example.test", "/", false),
            Some("session=caf\u{e9}".to_string())
        );
    }
}
