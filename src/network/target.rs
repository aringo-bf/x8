//! The request target: the parsed parts of an url and the raw path.
//!
//! The raw path is the very same bytes that are sent to the server, so the
//! dot segments, the escapes and the duplicate slashes are preserved.

use url::Url;

/// A request target: the parsed parts of an url and the raw path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    /// the path and the query of the request
    pub path: String,
}

impl Target {
    /// Builds a target from a parsed url and a raw path.
    pub fn from_url(url: &Url, path: &str) -> Self {
        let host = url.host_str().unwrap_or_default().to_string();
        let port = url
            .port()
            .filter(|port| Some(*port) != default_port(url.scheme()));

        Self {
            scheme: url.scheme().to_string(),
            host,
            port,
            path: strip_fragment(path).to_string(),
        }
    }

    /// The authority of the target, as it goes on the wire.
    pub fn authority(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{}", self.host, port),
            None => self.host.clone(),
        }
    }

    /// The port of the origin: the default one of the scheme is implied.
    ///
    /// The port is elided in the formatted urls, but the comparison of two
    /// origins has to use the real one.
    pub fn effective_port(&self) -> Option<u16> {
        self.port.or_else(|| default_port(&self.scheme))
    }

    /// Whether the two targets point to the same origin.
    ///
    /// The scheme and the effective port are a part of the origin: a
    /// redirect from `https://host` to `http://host` is a different one,
    /// even though both of the ports are elided.
    pub fn same_origin(&self, other: &Target) -> bool {
        self.scheme.eq_ignore_ascii_case(&other.scheme)
            && self.host.eq_ignore_ascii_case(&other.host)
            && self.effective_port() == other.effective_port()
    }
}

/// The location of a redirect response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectLocation {
    /// a location that can be used
    Valid(String),
    /// the location is not a valid utf-8 string
    Invalid,
}

/// The next hop of a redirect, if the response schedules one.
///
/// The decision is made in a single place: the transfer stops reading the
/// body of a redirect and the request follows it only when this function
/// returns a target.
pub fn redirect_target(
    status: u16,
    location: Option<&RedirectLocation>,
    base: &Target,
) -> Option<Target> {
    // a response that is not a redirect is never followed
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }

    let Some(RedirectLocation::Valid(location)) = location else {
        return None;
    };

    let next = resolve(base, location)?;

    // only the http ones are supported
    if !matches!(next.scheme.as_str(), "http" | "https") {
        return None;
    }

    Some(next)
}

/// The default port of a scheme.
pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Resolves a location against a target without normalizing the path.
pub fn resolve(base: &Target, location: &str) -> Option<Target> {
    // The tabs, the newlines and the backslashes are normalized, the same
    // way the standard url parser does it.
    let location = normalize_target(location);
    let location = strip_fragment(&location);

    if location.is_empty() {
        return Some(base.clone());
    }

    // an absolute location
    if let Some((scheme, rest)) = split_scheme(location) {
        // A reference with the same scheme is a relative one, RFC 3986,
        // section 5.2.2: `http:next` points to `next` of the base path.
        if scheme.eq_ignore_ascii_case(&base.scheme) && !rest.starts_with("//") {
            return resolve_relative(base, rest);
        }

        return target_from_parts(scheme, rest);
    }

    // a location with an authority only
    if let Some(rest) = location.strip_prefix("//") {
        return target_from_parts(&base.scheme, rest);
    }

    resolve_relative(base, location)
}

/// Resolves a relative reference against a target.
fn resolve_relative(base: &Target, reference: &str) -> Option<Target> {
    let reference = strip_fragment(reference);

    if reference.is_empty() {
        return Some(base.clone());
    }

    let path = if reference.starts_with('/') {
        reference.to_string()
    } else if reference.starts_with('?') {
        // a query only reference keeps the path of the base
        format!("{}{}", path_only(&base.path), reference)
    } else {
        // a relative path is merged with the directory of the base
        let base_path = path_only(&base.path);
        let directory = match base_path.rfind('/') {
            Some(index) => &base_path[..=index],
            None => "/",
        };

        format!("{directory}{reference}")
    };

    Some(Target {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        port: base.port,
        path,
    })
}

/// Builds a target from a scheme and the rest of an url.
fn target_from_parts(scheme: &str, rest: &str) -> Option<Target> {
    let rest = rest.trim_start_matches('/');
    let authority_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];

    let mut path = rest[authority_end..].to_string();
    if let Some(fragment) = path.find('#') {
        path.truncate(fragment);
    }
    if path.is_empty() {
        path.push('/');
    } else if path.starts_with('?') {
        path.insert(0, '/');
    }

    let url = Url::parse(&format!("{scheme}://{authority}/")).ok()?;
    Some(Target::from_url(&url, &path))
}

/// Splits the scheme of an url from the rest of it.
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];

    let mut bytes = scheme.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }

    if !scheme
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return None;
    }

    Some((scheme, &url[colon + 1..]))
}

/// The raw path of an url: the bytes that go on the wire.
pub fn raw_path_from_url(url: &str) -> Option<String> {
    let (_scheme, rest) = split_scheme(url)?;
    let rest = rest.trim_start_matches('/');
    // A backslash ends the authority of the special schemes, the same way
    // the standard url parser does it.
    let authority_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());

    let mut target = rest[authority_end..].to_string();
    if let Some(fragment) = target.find('#') {
        target.truncate(fragment);
    }

    let mut target = normalize_target(&target).into_owned();

    if target.is_empty() {
        target.push('/');
    } else if target.starts_with('?') {
        target.insert(0, '/');
    }

    Some(target)
}

/// Normalizes the bytes of a request target.
///
/// The tabs and the newlines are removed from it and the backslashes of the
/// special schemes become slashes, the same way the standard url parser
/// does it. The dot segments and the escapes are kept as they are.
fn normalize_target(target: &str) -> std::borrow::Cow<'_, str> {
    if !target.contains(['\t', '\n', '\r', '\\']) {
        return std::borrow::Cow::Borrowed(target);
    }

    let mut normalized = String::with_capacity(target.len());
    for character in target.chars() {
        match character {
            '\t' | '\n' | '\r' => {}
            '\\' => normalized.push('/'),
            _ => normalized.push(character),
        }
    }

    std::borrow::Cow::Owned(normalized)
}

/// Builds an origin-form request target and strips a client-side fragment.
pub fn origin_form_target(path: &str) -> String {
    let path = strip_fragment(path);

    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

/// Removes the client side fragment of a path.
fn strip_fragment(path: &str) -> &str {
    match path.find('#') {
        Some(position) => &path[..position],
        None => path,
    }
}

/// Strips the query string from a raw path.
fn path_only(request_path: &str) -> &str {
    match request_path.find('?') {
        Some(index) => &request_path[..index],
        None => request_path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(scheme: &str, host: &str, port: Option<u16>, path: &str) -> Target {
        Target {
            scheme: scheme.to_string(),
            host: host.to_string(),
            port,
            path: path.to_string(),
        }
    }

    #[test]
    fn the_default_port_is_a_part_of_the_origin() {
        let secure = target("https", "host", None, "/");
        let plain = target("http", "host", None, "/");

        assert_eq!(secure.effective_port(), Some(443));
        assert_eq!(plain.effective_port(), Some(80));
        assert!(!secure.same_origin(&plain));
    }

    #[test]
    fn the_elided_port_does_not_change_the_origin() {
        let secure = target("https", "host", None, "/");
        let explicit = target("https", "host", Some(443), "/");

        assert!(secure.same_origin(&explicit));
        assert_eq!(secure.authority(), "host");
        assert_eq!(explicit.authority(), "host:443");

        // the default port is elided in the formatted urls
        let url = Url::parse("https://host/a?x=1#fragment").expect("the url");
        let formatted = Target::from_url(&url, "/a?x=1");
        assert_eq!(formatted.authority(), "host");
        assert_eq!(formatted.effective_port(), Some(443));
        assert_eq!(formatted.path, "/a?x=1");
    }

    #[test]
    fn another_host_or_port_is_another_origin() {
        let base = target("http", "host", Some(8080), "/");

        assert!(!base.same_origin(&target("http", "other", Some(8080), "/")));
        assert!(!base.same_origin(&target("http", "host", Some(8081), "/")));
        assert!(!base.same_origin(&target("https", "host", Some(8080), "/")));
        assert!(base.same_origin(&target("http", "HOST", Some(8080), "/")));
    }

    #[test]
    fn a_same_scheme_reference_is_a_relative_one() {
        let base = target("http", "host", Some(80), "/dir/start");
        let next = resolve(&base, "http:next").expect("the resolved target");

        assert_eq!(next.host, "host");
        assert_eq!(next.path, "/dir/next");
    }

    #[test]
    fn an_absolute_location_is_not_merged_with_the_base() {
        let base = target("http", "host", Some(80), "/dir/start");
        let next = resolve(&base, "http://other/next").expect("the resolved target");

        assert_eq!(next.host, "other");
        assert_eq!(next.path, "/next");
    }

    #[test]
    fn a_relative_location_is_merged_with_the_base() {
        let base = target("http", "host", Some(80), "/dir/start");

        assert_eq!(
            resolve(&base, "next").expect("the resolved target").path,
            "/dir/next"
        );
        assert_eq!(
            resolve(&base, "/next").expect("the resolved target").path,
            "/next"
        );
        assert_eq!(
            resolve(&base, "?x=1").expect("the resolved target").path,
            "/dir/start?x=1"
        );
    }

    #[test]
    fn a_fragment_is_never_a_part_of_the_target() {
        let base = target("http", "host", Some(80), "/dir/start");
        let next = resolve(&base, "/next#fragment").expect("the resolved target");

        assert_eq!(next.path, "/next");
        assert_eq!(origin_form_target("/a?x=1#fragment"), "/a?x=1");
    }

    #[test]
    fn only_a_redirect_response_schedules_a_next_hop() {
        let base = target("http", "host", Some(80), "/start");
        let location = RedirectLocation::Valid("/final".to_string());

        assert!(redirect_target(302, Some(&location), &base).is_some());
        assert!(redirect_target(200, Some(&location), &base).is_none());
        assert!(redirect_target(202, Some(&location), &base).is_none());
        assert!(redirect_target(302, Some(&RedirectLocation::Invalid), &base).is_none());
        assert!(redirect_target(302, None, &base).is_none());
    }

    #[test]
    fn an_unusable_location_does_not_schedule_a_next_hop() {
        let base = target("http", "host", Some(80), "/start");
        let location = RedirectLocation::Valid("http://[invalid".to_string());

        assert!(redirect_target(302, Some(&location), &base).is_none());
    }

    #[test]
    fn a_non_http_location_does_not_schedule_a_next_hop() {
        let base = target("http", "host", Some(80), "/start");
        let location = RedirectLocation::Valid("file:///etc/hostname".to_string());

        assert!(redirect_target(302, Some(&location), &base).is_none());
    }
}
