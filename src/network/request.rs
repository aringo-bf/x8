use crate::{RANDOM_LENGTH, VALUE_LENGTH, config::structs::Config, utils::random_line};
use itertools::Itertools;
use percent_encoding::utf8_percent_encode;
use regex::Regex;
use std::sync::LazyLock;
use std::{
    collections::HashMap,
    error::Error,
    iter::FromIterator,
    time::{Duration, Instant},
};
use url::Url;

use curl::easy::HttpVersion;

/// in order to be able to use make_query() for headers as well
const HEADERS_TEMPLATE: &str = "%k\x00@%=%@\x00%v";
const HEADERS_MIDDLE: &str = "\x00@%=%@\x00";
const HEADERS_JOINER: &str = "\x01@%&%@\x01";

/// The amount of redirect responses that is accepted.
///
/// The previous transport stopped on the tenth redirect response.
const REDIRECT_LIMIT: usize = 10;

use super::{
    curl_client::{
        CurlClient, RawResponse, TransferPlan, decode_gzip, forwards_absolute_form,
        is_http_forward_proxy,
    },
    response::Response,
    target::{Target, origin_form_target, raw_path_from_url},
    utils::{DataType, FRAGMENT, Headers, InjectionPlace, create_client, is_binary_content},
};

/// An error that must not be retried.
///
/// A configuration that cannot work will not start working after a delay.
#[derive(Debug)]
pub struct FatalError(pub String);

impl std::fmt::Display for FatalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Error for FatalError {}

#[derive(Debug, Clone, Default)]
pub struct RequestDefaults {
    /// default request data
    pub method: String,
    pub scheme: String,
    pub path: String,
    pub host: String,
    pub port: u16,

    /// custom user supplied headers or default ones
    pub custom_headers: Vec<(String, String)>,

    /// how much to sleep between requests in millisecs
    pub delay: Duration, //MOVE to config

    /// default transport client
    pub client: CurlClient,

    /// parameter template, for example %k=%v
    pub template: String,

    /// how to join parameters, for example '&'
    pub joiner: String,

    /// whether to encode the query like param1=value1&param2=value2 -> param1%3dvalue1%26param2%3dvalue2
    pub encode: bool,

    /// to replace {"key": "false"} with {"key": false}
    pub is_json: bool,

    /// default body
    pub body: String,

    /// whether to include parameters like debug=true to the list
    pub disable_custom_parameters: bool,

    /// parameters to add to every request
    /// it is used in recursion search
    pub parameters: Vec<(String, String)>,

    /// where the injection point is
    pub injection_place: InjectionPlace,

    /// the default amount of reflection per non existing parameter
    pub amount_of_reflections: usize,

    /// check body of responses with binary content type
    pub check_binary: bool,
}

#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub defaults: &'a RequestDefaults,

    /// vector of supplied parameters
    pub parameters: Vec<String>,

    /// parsed parameters (key, value)
    pub prepared_parameters: Vec<(String, String)>,

    /// parameters with not random values
    /// we need this vector to ignore searching for reflections for these parameters
    /// for example admin=1 - its obvious that 1 can be reflected unpredictable amount of times
    pub non_random_parameters: Vec<(String, String)>,

    pub headers: Vec<(String, String)>,

    pub body: String,

    /// we can't use defaults.path because there can be {{random}} variable that need to be replaced
    pub path: String,

    /// whether the request was prepared
    /// {{random}} things replaced, prepared_parameters filled
    pub prepared: bool,
}

impl<'a> Request<'a> {
    pub fn new(l: &'a RequestDefaults, parameters: Vec<String>) -> Self {
        Self {
            path: l.path.to_owned(),
            defaults: l,
            headers: Vec::new(),
            body: l.body.clone(),
            parameters,
            prepared_parameters: Vec::new(), //l.parameters.clone(),
            non_random_parameters: Vec::new(),
            prepared: false,
        }
    }

    pub fn new_random(l: &'a RequestDefaults, max: usize) -> Self {
        let parameters = Vec::from_iter((0..max).map(|_| random_line(VALUE_LENGTH)));
        Request::new(l, parameters)
    }

    pub fn set_header<S: Into<String>>(&mut self, key: S, value: S) {
        self.headers.push((key.into(), value.into()));
    }

    pub fn set_headers(&mut self, headers: Vec<(String, String)>) {
        for (k, v) in headers {
            self.headers.push((k, v));
        }
    }

    pub fn url(&self) -> String {
        format!(
            "{}://{}:{}{}",
            self.defaults.scheme, self.defaults.host, self.defaults.port, self.path
        )
    }

    pub fn make_query(&self) -> String {
        static RE_JSON_WORDS_WITHOUT_QUOTES: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"^([1-9]\d*|null|false|true)$"#).unwrap());

        let query = if self.defaults.is_json {
            self.prepared_parameters
                .iter()
                .chain(self.defaults.parameters.iter())
                // not very optimal because we know that there's a lot of random parameters
                // that doesn't need to be checked
                .map(|(k, v)| {
                    if RE_JSON_WORDS_WITHOUT_QUOTES.is_match(v) {
                        self.defaults.template.replace("%k", k).replace("%v", v)
                    } else {
                        self.defaults
                            .template
                            .replace("%k", k)
                            .replace("%v", &format!("\"{}\"", v))
                    }
                })
                .collect::<Vec<String>>()
                .join(&self.defaults.joiner)
        } else {
            self.prepared_parameters
                .iter()
                .chain(self.defaults.parameters.iter())
                .map(|(k, v)| self.defaults.template.replace("%k", k).replace("%v", v))
                .collect::<Vec<String>>()
                .join(&self.defaults.joiner)
        };

        if self.defaults.encode {
            utf8_percent_encode(&query, &FRAGMENT).to_string()
        } else {
            query
        }
    }

    /// replace injection points with parameters
    /// replace templates ({{random}}) with random values
    /// additional param is for reflection counting TODO REMOVE
    ///
    /// in case self.parameters contains parameter with "="
    /// it gets splitted by =  and the default random value gets replaced with the right part:
    /// admin=true -> (admin, true) vs admin -> (admin, df32w)
    pub fn prepare(&mut self) {
        if self.prepared {
            return;
        }
        self.prepared = true;

        self.non_random_parameters = Vec::from_iter(
            self.parameters
                .iter()
                .filter(|x| x.contains('='))
                .map(|x| x.split('='))
                .map(|mut x| {
                    (
                        x.next().unwrap().to_owned(),
                        x.next().unwrap_or("").to_owned(),
                    )
                }),
        );

        self.prepared_parameters = Vec::from_iter(
            // append self.prepared_parameters (can be set from RequestDefaults using recursive search)
            self.prepared_parameters
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                // append parameters with not random values
                .chain(
                    self.non_random_parameters
                        .iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned())),
                )
                // append random parameters
                .chain(
                    self.parameters
                        .iter()
                        .filter(|x| !x.is_empty() && !x.contains("="))
                        .map(|x| (x.to_owned(), random_line(VALUE_LENGTH))),
                ),
        );

        if self.defaults.injection_place != InjectionPlace::HeaderValue {
            for (k, v) in self.defaults.custom_headers.iter() {
                self.set_header(k, &v.replace("{{random}}", &random_line(RANDOM_LENGTH)));
            }
        }
        self.path = self.path.replace("{{random}}", &random_line(RANDOM_LENGTH));
        self.body = self.body.replace("{{random}}", &random_line(RANDOM_LENGTH));

        match self.defaults.injection_place {
            InjectionPlace::Path => self.path = self.path.replace("%s", &self.make_query()),
            InjectionPlace::Body => {
                self.body = self.body.replace("%s", &self.make_query());

                if !self.defaults.custom_headers.contains_key("Content-Type") {
                    if self.defaults.is_json {
                        self.set_header("Content-Type", "application/json");
                    } else {
                        self.set_header("Content-Type", "application/x-www-form-urlencoded");
                    }
                }
            }
            InjectionPlace::HeaderValue => {
                // in case someone searches headers while sending a valid body - it's usually important to set Content-Type header as well.
                if !self.defaults.custom_headers.contains_key("Content-Type")
                    && self.defaults.method != "GET"
                    && self.defaults.method != "HEAD"
                    && !self.body.is_empty()
                {
                    if self.body.starts_with('{') {
                        self.set_header("Content-Type", "application/json");
                    } else {
                        self.set_header("Content-Type", "application/x-www-form-urlencoded");
                    }
                }

                for (k, v) in self.defaults.custom_headers.iter() {
                    self.set_header(
                        k,
                        &v.replace("{{random}}", &random_line(RANDOM_LENGTH))
                            .replace("%s", &self.make_query()),
                    );
                }
            }
            InjectionPlace::Headers => {
                // in case someone searches headers while sending a valid body - it's usually important to set Content-Type header as well.
                if !self.defaults.custom_headers.contains_key("Content-Type")
                    && self.defaults.method != "GET"
                    && self.defaults.method != "HEAD"
                    && !self.body.is_empty()
                {
                    if self.body.starts_with('{') {
                        self.set_header("Content-Type", "application/json");
                    } else {
                        self.set_header("Content-Type", "application/x-www-form-urlencoded");
                    }
                }

                let headers: Vec<(String, String)> = self
                    .make_query()
                    .split(&self.defaults.joiner)
                    .filter(|x| !x.is_empty())
                    .map(|x| x.split(HEADERS_MIDDLE))
                    .map(|mut x| {
                        (
                            x.next().unwrap_or_default().to_owned(),
                            x.next().unwrap_or_default().to_owned(),
                        )
                    })
                    .collect();

                self.set_headers(headers);
            }
        }
    }

    pub async fn send_by(self, clients: &CurlClient) -> Result<Response<'a>, Box<dyn Error>> {
        // an unsupported configuration is rejected before the retry delay
        self.check_configuration(clients)?;

        match self.clone().request(clients).await {
            Ok(val) => Ok(val),
            Err(err) => {
                if err.downcast_ref::<FatalError>().is_some() {
                    // the error is not a temporary one: a retry won't help
                    return Err(err);
                }

                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(self.clone().request(clients).await?)
            }
        }
    }

    /// Checks whether the configuration of the request is supported.
    fn check_configuration(&self, client: &CurlClient) -> Result<(), Box<dyn Error>> {
        if rejects_http_version(
            client,
            &self.defaults.scheme,
            &self.defaults.host,
            Some(self.defaults.port),
        ) {
            Err(FatalError(
                "forced HTTP/2 (prior knowledge) cannot be used through an HTTP proxy".to_string(),
            ))?;
        }

        Ok(())
    }

    // we need to somehow impl Send and Sync for error (for using send() within async recursive func)
    // therefore we are wrapping the original call to send()
    // not a good way tho, maybe someone can suggest a better one
    pub async fn wrapped_send(self) -> Result<Response<'a>, Box<dyn Error + Send + Sync>> {
        match self.send().await {
            Err(err) => Err(err.to_string().into()),
            Ok(val) => Ok(val),
        }
    }

    pub async fn send(self) -> Result<Response<'a>, Box<dyn Error>> {
        let dc = &self.defaults.client;
        self.send_by(dc).await
    }

    async fn request(mut self, client: &CurlClient) -> Result<Response<'a>, Box<dyn Error>> {
        self.prepare();
        tokio::time::sleep(self.defaults.delay).await;

        let mut method = self.defaults.method.clone();
        let mut body = self.body.clone().into_bytes();
        let mut headers = self.headers.clone();

        // The headers that are generated by x8 are kept apart of the ones
        // of the user: every hop builds its own cookie and referer.
        let mut referer: Option<String> = None;

        let fallback_url = format!(
            "{}://{}:{}/",
            self.defaults.scheme, self.defaults.host, self.defaults.port
        );
        let initial_url = format!(
            "{}://{}:{}{}",
            self.defaults.scheme, self.defaults.host, self.defaults.port, self.path
        );
        let parsed = parse_base_url(&initial_url, &fallback_url)?;

        // the raw path is kept aside of the parsed url: it is the very same
        // bytes that are sent to the server
        let mut target = Target::from_url(&parsed, &self.path);

        // a single deadline is shared by every hop of the attempt
        let attempt_start = Instant::now();
        let deadline = client
            .timeout()
            .and_then(|timeout| attempt_start.checked_add(timeout));

        let mut first = true;
        let mut redirects = 0usize;

        loop {
            let proxy = client.proxy_for(&target.scheme, &target.host, target.effective_port());

            // a forced HTTP/2 (prior knowledge) cannot be spoken to an HTTP proxy
            if rejects_http_version(
                client,
                &target.scheme,
                &target.host,
                target.effective_port(),
            ) {
                Err(FatalError(
                    "forced HTTP/2 (prior knowledge) cannot be used through an HTTP proxy"
                        .to_string(),
                ))?;
            }

            let target_form = origin_form_target(&target.path);
            let request_target = if method == "CONNECT" {
                // a user issued CONNECT uses the authority form
                target.authority()
            } else if forwards_absolute_form(proxy.as_deref(), &target.scheme) {
                format!("{}://{}{}", target.scheme, target.authority(), target_form)
            } else {
                target_form
            };

            let secure_origin = target.scheme == "https";

            // the cookie of the jar belongs to the scope of this hop
            let jar_cookie = client.cookie_header(&target.host, &target.path, secure_origin);

            let mut request_headers = headers.clone();
            if first {
                // the explicit cookie of the user has the priority on the
                // initial hop
                if headers.get_index_case_insensitive("cookie").is_none()
                    && let Some(cookie) = &jar_cookie
                {
                    request_headers.push(("Cookie".to_string(), cookie.clone()));
                }
            } else {
                // the learned cookie belongs to the scope of this hop, so it
                // replaces the one of the previous hop
                request_headers.retain(|(key, _)| !key.eq_ignore_ascii_case("cookie"));
                if let Some(cookie) = &jar_cookie {
                    request_headers.push(("Cookie".to_string(), cookie.clone()));
                }
            }

            if let Some(referer) = &referer {
                request_headers.retain(|(key, _)| !key.eq_ignore_ascii_case("referer"));
                request_headers.push(("Referer".to_string(), referer.clone()));
            }

            let plan = TransferPlan {
                method: method.clone(),
                dial_url: format!("{}://{}/", target.scheme, target.authority()),
                request_target,
                headers: request_headers,
                body: body.clone(),
                has_body: !body.is_empty(),
                proxy: proxy.clone(),
                deadline,
                base: target.clone(),
                http_version: client.http_version(),
                check_binary: self.defaults.check_binary,
                follow_redirects: client.follow_redirects(),
            };

            let raw = client.execute(plan).await?;
            client.store_cookies(&target.host, &target.path, &raw.set_cookies);

            // the next hop is decided by the transfer: the body of a redirect
            // is terminated only when the redirect is actually followed
            if let Some(next) = raw.next {
                if redirects + 1 >= REDIRECT_LIMIT {
                    Err("too many redirects")?;
                }
                redirects += 1;

                // the referer of this hop: a downgrade has none, so the one
                // of the previous hop is not kept
                referer = make_referer(&next, &target);

                // The credentials are kept only within the same origin: the
                // scheme and the effective port are a part of it.
                if !next.same_origin(&target) {
                    headers.retain(|(key, _)| {
                        !matches!(
                            key.to_ascii_lowercase().as_str(),
                            "authorization"
                                | "cookie"
                                | "cookie2"
                                | "proxy-authorization"
                                | "www-authenticate"
                        )
                    });
                }

                match raw.code {
                    301..=303 => {
                        body.clear();
                        headers.retain(|(key, _)| {
                            !matches!(
                                key.to_ascii_lowercase().as_str(),
                                "transfer-encoding"
                                    | "content-encoding"
                                    | "content-type"
                                    | "content-length"
                            )
                        });

                        if method != "GET" && method != "HEAD" {
                            method = "GET".to_string();
                        }
                    }
                    307 | 308 => {}
                    _ => {}
                }

                target = next;
                first = false;
                continue;
            }

            let RawResponse {
                code,
                mut headers,
                body,
                http_version,
                headers_at,
                ..
            } = raw;

            let body = decode_gzip(body, &mut headers)?;
            let content_type = headers.get_value_case_insensitive("content-type");
            let text = if is_binary_content(content_type) && !self.defaults.check_binary {
                String::new()
            } else {
                String::from_utf8_lossy(&body).to_string()
            };

            // the time is measured from the start of the attempt
            let time_to_headers = headers_at
                .map(|at| at.saturating_duration_since(attempt_start))
                .unwrap_or_default();

            let mut response = Response {
                code,
                headers,
                time: time_to_headers.as_millis(),
                text,
                request: Some(self),
                reflected_parameters: HashMap::new(),
                http_version,
            };

            response.beautify_body();
            response.add_headers();

            return Ok(response);
        }
    }

    /// the function is used when there was a error during the request
    pub fn empty_response(mut self) -> Response<'a> {
        self.prepare();
        Response {
            time: 0,
            code: 0,
            headers: Vec::new(),
            text: String::new(),
            reflected_parameters: HashMap::new(),
            request: Some(self),
            http_version: None,
        }
    }

    pub fn print(&mut self) -> String {
        self.prepare();
        self.print_sent()
    }

    pub fn print_sent(&self) -> String {
        let host = if self.headers.contains_key("Host") {
            self.headers.get_value("Host").unwrap()
        } else {
            self.defaults.host.to_owned()
        };

        let mut str_req = format!(
            "{} {} HTTP/1.1\nHost: {}\n",
            self.defaults.method, self.path, host
        );

        for (k, v) in self.headers.iter().sorted() {
            if k != "Host" {
                str_req += &format!("{}: {}\n", k, v)
            }
        }

        str_req += &format!("\n{}", self.body);

        str_req
    }
}

fn parse_base_url(raw: &str, fallback: &str) -> Result<Url, Box<dyn Error>> {
    Url::parse(raw)
        .or_else(|_| Url::parse(&raw.replace(' ', "%20")))
        .or_else(|_| Url::parse(fallback))
        .map_err(Into::into)
}

/// Whether the route cannot speak the forced HTTP version.
///
/// The forced HTTP/2 (prior knowledge) is a cleartext protocol: an HTTP
/// forward proxy speaks `HTTP/1.1` only. A socks proxy establishes a
/// tunnel, so the request is not forwarded by the proxy itself.
fn rejects_http_version(client: &CurlClient, scheme: &str, host: &str, port: Option<u16>) -> bool {
    matches!(client.http_version(), HttpVersion::V2PriorKnowledge)
        && scheme == "http"
        && client
            .proxy_for(scheme, host, port)
            .as_deref()
            .is_some_and(is_http_forward_proxy)
}

/// The referer of a redirect.
///
/// The fragment of the previous url is never a part of it: it is not sent
/// to the server either.
fn make_referer(next: &Target, previous: &Target) -> Option<String> {
    if next.scheme == "http" && previous.scheme == "https" {
        return None;
    }

    Some(format!(
        "{}://{}{}",
        previous.scheme,
        previous.authority(),
        previous.path
    ))
}

impl<'a> RequestDefaults {
    pub fn from_config<S: Into<String>>(
        config: &Config,
        method: S,
        url: S,
    ) -> Result<Self, Box<dyn Error>> {
        Self::new(
            method.into().as_str(), //method needs to be set explicitly via .set_method()
            url.into().as_str(),    //as well as url
            config.custom_headers.clone(),
            config.delay,
            create_client(config, false)?,
            config.template.clone(),
            config.joiner.clone(),
            config.encode,
            config.data_type.clone(),
            config.invert,
            config.headers_discovery,
            &config.body,
            config.disable_custom_parameters,
            config.check_binary,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new<S: Into<String> + From<String> + std::fmt::Debug>(
        method: &str,
        url: &str,
        custom_headers: Vec<(String, String)>,
        delay: Duration,
        client: CurlClient,
        template: Option<S>,
        joiner: Option<S>,
        encode: bool,
        mut data_type: Option<DataType>,
        invert: bool,
        headers_discovery: bool,
        body: &str,
        disable_custom_parameters: bool,
        check_binary: bool,
    ) -> Result<Self, Box<dyn Error>> {
        let mut injection_place = if headers_discovery {
            InjectionPlace::Headers
        } else if (method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE")
            && !invert
            || (method != "POST"
                && method != "PUT"
                && method != "PATCH"
                && method != "DELETE"
                && invert)
        {
            InjectionPlace::Body
        } else {
            InjectionPlace::Path
        };

        if headers_discovery {
            data_type = Some(DataType::Headers);

            if custom_headers.iter().any(|x| x.1.contains("%s")) {
                injection_place = InjectionPlace::HeaderValue;
            }
        }

        // the template is applied to the header names or to the header values,
        // so it makes sense only when a header value holds the injection point
        if headers_discovery && injection_place == InjectionPlace::Headers && template.is_some() {
            Err(
                "--param-template cannot be used with the header name discovery. \
Use a header value with %s instead",
            )?;
        }

        let data_type = if data_type != Some(DataType::ProbablyJson) {
            data_type

        // explained in DataType enum comments
        // tl.dr. data_type was taken from a parsed request's content-type so we are not 100% sure what did a user mean
        // we don't need probablyurlencoded because urlencoded is fine for get requests
        } else if injection_place == InjectionPlace::Body
            && data_type == Some(DataType::ProbablyJson)
        {
            Some(DataType::Json)
        } else if injection_place == InjectionPlace::Path {
            Some(DataType::Urlencoded)
        } else {
            unreachable!()
        };

        let (guessed_template, guessed_joiner, is_json, data_type) =
            RequestDefaults::guess_data_format(body, &injection_place, data_type);

        let (template, joiner) = (
            template
                .unwrap_or_else(|| guessed_template.to_string().into())
                .into(),
            joiner
                .unwrap_or_else(|| guessed_joiner.to_string().into())
                .into()
                .replace("\\r", "\r")
                .replace("\\n", "\n"),
        );

        // The surrounding whitespace is not a part of an url, the same way it
        // is not a part of an url of a file.
        let url = url.trim();

        let raw_path = raw_path_from_url(url).ok_or("Unable to parse url path")?;
        let url = Url::parse(url)?;

        let (path, body) = if let Some(data_type) = data_type {
            RequestDefaults::fix_path_and_body(
                // use the raw path rather than url.path() so dot segments, escapes,
                // duplicate slashes, and literal spaces reach the wire unchanged
                &raw_path,
                body,
                &joiner,
                &injection_place,
                data_type,
            )
        } else {
            // injection within headers
            (raw_path, body.to_owned())
        };

        Ok(Self {
            method: method.to_string(),
            scheme: url.scheme().to_string(),
            path,
            host: url.host().ok_or("Host missing")?.to_string(),
            custom_headers,
            port: url.port_or_known_default().ok_or("Wrong scheme")?,
            delay,
            client,
            template,
            joiner,
            encode,
            is_json,
            body,
            disable_custom_parameters,
            injection_place,

            amount_of_reflections: 0,

            parameters: Vec::new(),

            check_binary,
        })
    }

    /// returns template, joiner, whether the data is json, DataType if the injection point isn't within headers
    fn guess_data_format(
        body: &str,
        injection_place: &InjectionPlace,
        data_type: Option<DataType>,
    ) -> (&'a str, &'a str, bool, Option<DataType>) {
        if data_type.is_some() && data_type != Some(DataType::Headers) {
            match data_type {
                // %v isn't within quotes because not every json value needs to be in quotes
                Some(DataType::Json) => ("\"%k\":%v", ",", true, Some(DataType::Json)),
                Some(DataType::Urlencoded) => ("%k=%v", "&", false, Some(DataType::Urlencoded)),
                _ => unreachable!(),
            }
        } else {
            match injection_place {
                InjectionPlace::Body => {
                    if body.starts_with('{') {
                        ("\"%k\":%v", ",", true, Some(DataType::Json))
                    } else {
                        ("%k=%v", "&", false, Some(DataType::Urlencoded))
                    }
                }
                InjectionPlace::HeaderValue => ("%k=%v", ";", false, None),
                InjectionPlace::Path => ("%k=%v", "&", false, Some(DataType::Urlencoded)),
                InjectionPlace::Headers => (HEADERS_TEMPLATE, HEADERS_JOINER, false, None),
            }
        }
    }

    /// adds injection points where necessary
    fn fix_path_and_body(
        path: &str,
        body: &str,
        joiner: &str,
        injection_place: &InjectionPlace,
        data_type: DataType,
    ) -> (String, String) {
        match injection_place {
            InjectionPlace::Body => {
                if body.contains("%s") {
                    (path.to_string(), body.to_string())
                } else if body.is_empty() {
                    match data_type {
                        DataType::Urlencoded => (path.to_string(), "%s".to_string()),
                        DataType::Json => (path.to_string(), "{%s}".to_string()),
                        _ => unreachable!(),
                    }
                } else {
                    match data_type {
                        DataType::Urlencoded => (path.to_string(), format!("{}{}%s", body, joiner)),
                        DataType::Json => {
                            let mut body = body.to_owned();
                            body.pop(); // remove the last '}'
                            if body != "{" {
                                (path.to_string(), format!("{},%s}}", body))
                            } else {
                                // the json body was empty so the first comma is not needed
                                (path.to_string(), format!("{}%s}}", body))
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
            InjectionPlace::Path => {
                if path.contains("%s") {
                    (path.to_string(), body.to_string())
                } else if path.contains('?') {
                    (format!("{}{}%s", path, joiner), body.to_string())
                } else if joiner == "&" {
                    (format!("{}?%s", path), body.to_string())
                } else {
                    // some very non-standart configuration
                    (format!("{}%s", path), body.to_string())
                }
            }
            _ => (path.to_string(), body.to_string()),
        }
    }

    /// recreates url
    pub fn url(&self) -> String {
        format!("{}://{}:{}{}", self.scheme, self.host, self.port, self.path)
    }

    /// recreates url without default port
    pub fn url_without_default_port(&self) -> String {
        let port = if self.port == 443 || self.port == 80 {
            String::new()
        } else {
            format!(":{}", self.port)
        };

        format!("{}://{}{}{}", self.scheme, self.host, port, self.path)
    }
}
