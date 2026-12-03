use std::{
    collections::HashMap,
    error::Error,
    ffi::CString,
    io::Read,
    net::IpAddr,
    sync::{Arc, LazyLock, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use curl::easy::{Easy2, Handler, HttpVersion, List, ReadError, WriteError};
use curl::multi::{Easy2Handle, Multi, MultiWaker};
use url::Url;

use crate::network::{cookies::CookieJar, utils::is_binary_content};

use super::target::{RedirectLocation, Target, redirect_target};

/// `CURLOPT_REQUEST_TARGET` from the vendored curl 8.22 headers
/// (`CURLOPTTYPE_OBJECTPOINT` + 266). The Rust bindings do not wrap it.
const CURLOPT_REQUEST_TARGET: curl_sys::CURLoption = 10266;

/// `CURLOPT_SUPPRESS_CONNECT_HEADERS` from the vendored curl 8.22 headers
/// (`CURLOPTTYPE_LONG` + 265). The Rust bindings do not wrap it.
///
/// The headers of a proxy's CONNECT response are not a part of the origin
/// response: they have to be hidden from the user.
const CURLOPT_SUPPRESS_CONNECT_HEADERS: curl_sys::CURLoption = 265;

/// The maximum amount of requests waiting to be picked up by the engine.
const MAX_QUEUED_REQUESTS: usize = 1024;

/// A single request/response exchange without redirect handling.
pub struct TransferPlan {
    pub method: String,
    pub dial_url: String,
    pub request_target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub has_body: bool,
    pub proxy: Option<String>,
    /// the moment the attempt has to be finished by
    pub deadline: Option<Instant>,
    /// the target of the request: the redirect locations are resolved against it
    pub base: Target,
    pub http_version: HttpVersion,
    pub check_binary: bool,
    /// whether a redirect response should be followed
    pub follow_redirects: bool,
}

/// Raw response data produced by one exchange.
pub struct RawResponse {
    pub code: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub http_version: Option<http::Version>,
    /// the moment the response headers were received
    pub headers_at: Option<Instant>,
    /// the raw values of the `set-cookie` headers
    pub set_cookies: Vec<String>,
    /// the next hop of a redirect, if the response schedules one
    pub next: Option<Target>,
}

/// A transfer that did not finish.
pub struct TransferFailure {
    /// the message that describes the failure
    pub message: String,
    /// the raw values of the `set-cookie` headers of a complete header block
    pub set_cookies: Vec<String>,
}

/// Builds a failure without any cookie.
fn failed(message: &str) -> TransferFailure {
    TransferFailure {
        message: message.to_string(),
        set_cookies: Vec::new(),
    }
}

struct Job {
    plan: TransferPlan,
    reply: tokio::sync::oneshot::Sender<Result<RawResponse, TransferFailure>>,
    /// the jar of the client: the cookies of a response are recorded as
    /// soon as its headers arrive
    jar: Option<Arc<Mutex<CookieJar>>>,
}

struct CurlEngine {
    jobs: tokio::sync::mpsc::Sender<Job>,
    waker: MultiWaker,
}

impl CurlEngine {
    fn global() -> &'static CurlEngine {
        static ENGINE: LazyLock<CurlEngine> = LazyLock::new(CurlEngine::spawn);
        &ENGINE
    }

    fn spawn() -> CurlEngine {
        // the amount of the waiting requests is bounded: a caller waits for a
        // free slot instead of piling the requests up
        let (jobs, mut receiver) = tokio::sync::mpsc::channel(MAX_QUEUED_REQUESTS);
        let (ready, ready_receiver) = mpsc::channel();

        thread::Builder::new()
            .name("x8-libcurl".to_string())
            .spawn(move || {
                let mut multi = Multi::new();
                ready
                    .send(multi.waker())
                    .expect("libcurl engine receiver disappeared");
                run_engine(&mut multi, &mut receiver);
            })
            .expect("failed to start libcurl engine thread");

        CurlEngine {
            jobs,
            waker: ready_receiver
                .recv()
                .expect("libcurl engine failed to start"),
        }
    }

    async fn execute(
        &self,
        plan: TransferPlan,
        jar: Option<Arc<Mutex<CookieJar>>>,
    ) -> Result<RawResponse, TransferFailure> {
        let (reply, response) = tokio::sync::oneshot::channel();
        let deadline = plan.deadline;

        // The deadline covers the queue admission and the answer of the
        // worker: the time that is spent in the queue is a part of it.
        let permit = match deadline {
            Some(deadline) => {
                match tokio::time::timeout_at(deadline.into(), self.jobs.reserve()).await {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => return Err(failed("libcurl engine stopped")),
                    Err(_) => return Err(failed("operation timed out")),
                }
            }
            None => self
                .jobs
                .reserve()
                .await
                .map_err(|_| failed("libcurl engine stopped"))?,
        };

        permit.send(Job { plan, reply, jar });
        self.waker.wakeup().ok();

        match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline.into(), response).await {
                Ok(result) => result.map_err(|_| failed("libcurl engine stopped"))?,
                Err(_) => Err(failed("operation timed out")),
            },
            None => response
                .await
                .map_err(|_| failed("libcurl engine stopped"))?,
        }
    }
}

fn run_engine(multi: &mut Multi, jobs: &mut tokio::sync::mpsc::Receiver<Job>) {
    let mut handles: HashMap<usize, Easy2Handle<TransferState>> = HashMap::new();
    let mut next_token = 0usize;
    let mut shutting_down = false;

    loop {
        loop {
            match jobs.try_recv() {
                Ok(Job { plan, reply, jar }) => {
                    // the caller is gone - there is no reason to send the request
                    if reply.is_closed() {
                        continue;
                    }

                    next_token += 1;
                    let token = next_token;
                    match build_easy(plan, jar) {
                        Ok(easy) => match multi.add2(easy) {
                            Ok(mut handle) => match handle.set_token(token) {
                                Ok(()) => {
                                    handle.get_mut().reply = Some(reply);
                                    handle.get_mut().started = Instant::now();
                                    handles.insert(token, handle);
                                }
                                Err(err) => {
                                    let _ = reply.send(Err(TransferFailure {
                                        message: format!("{err}"),
                                        set_cookies: Vec::new(),
                                    }));
                                }
                            },
                            Err(err) => {
                                let _ = reply.send(Err(TransferFailure {
                                    message: format!("{err}"),
                                    set_cookies: Vec::new(),
                                }));
                            }
                        },
                        Err(err) => {
                            let _ = reply.send(Err(TransferFailure {
                                message: format!("{err}"),
                                set_cookies: Vec::new(),
                            }));
                        }
                    }
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    shutting_down = true;
                    break;
                }
            }
        }

        if !handles.is_empty()
            && let Err(err) = multi.perform()
        {
            log::debug!("libcurl multi perform failed: {err}");
            fail_everything(multi, &mut handles);
            // the pending requests cannot be answered anymore
            while let Ok(Job { reply, .. }) = jobs.try_recv() {
                let _ = reply.send(Err(TransferFailure {
                    message: "libcurl engine failed".to_string(),
                    set_cookies: Vec::new(),
                }));
            }
        }

        let mut completed = Vec::new();
        multi.messages(|message| {
            if let Ok(token) = message.token()
                && let Some(handle) = handles.get(&token)
                && let Some(result) = message.result_for2(handle)
            {
                completed.push((token, result));
            }
        });

        for (token, outcome) in completed {
            if let Some(mut handle) = handles.remove(&token) {
                let mut state = std::mem::take(handle.get_mut());
                let reply = state.reply.take();
                let response = build_response(&mut handle, &mut state, outcome);

                if let Some(reply) = reply {
                    let _ = reply.send(response);
                }

                if let Ok(easy) = multi.remove2(handle) {
                    drop(easy);
                }
            }
        }

        // the caller dropped the request - the transfer must not hold the
        // connection anymore
        let mut abandoned = Vec::new();
        for (token, handle) in handles.iter() {
            if handle
                .get_ref()
                .reply
                .as_ref()
                .is_some_and(|reply| reply.is_closed())
            {
                abandoned.push(*token);
            }
        }

        for token in abandoned {
            if let Some(handle) = handles.remove(&token)
                && let Ok(easy) = multi.remove2(handle)
            {
                drop(easy);
            }
        }

        if shutting_down && handles.is_empty() {
            break;
        }

        // an idle engine waits for the waker, a busy one checks the canceled
        // requests often
        let timeout = if handles.is_empty() {
            Duration::from_secs(1)
        } else {
            multi
                .get_timeout()
                .ok()
                .flatten()
                .unwrap_or(Duration::from_millis(100))
                .min(Duration::from_millis(100))
        };

        if let Err(err) = multi.poll(&mut [], timeout) {
            log::debug!("libcurl multi poll failed: {err}");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Answers every pending request with an error.
fn fail_everything(multi: &mut Multi, handles: &mut HashMap<usize, Easy2Handle<TransferState>>) {
    let tokens: Vec<usize> = handles.keys().copied().collect();
    for token in tokens {
        if let Some(mut handle) = handles.remove(&token) {
            let state = std::mem::take(handle.get_mut());
            if let Some(reply) = state.reply {
                let _ = reply.send(Err(TransferFailure {
                    message: "libcurl engine failed".to_string(),
                    set_cookies: Vec::new(),
                }));
            }
            if let Ok(easy) = multi.remove2(handle) {
                drop(easy);
            }
        }
    }
}

/// Builds the response of a finished transfer.
fn build_response(
    handle: &mut Easy2Handle<TransferState>,
    state: &mut TransferState,
    outcome: Result<(), curl::Error>,
) -> Result<RawResponse, TransferFailure> {
    let code = if state.status_code != 0 {
        state.status_code
    } else {
        handle.response_code().unwrap_or(0) as u16
    };

    // the response was rejected while its headers were parsed
    if let Some(reason) = state.rejected.take() {
        return Err(TransferFailure {
            message: reason,
            set_cookies: Vec::new(),
        });
    }

    // the transfer was stopped on purpose: the body of a redirect is not
    // needed, or the response of a HEAD request ends with its headers
    if state.stopped {
        return Ok(RawResponse {
            code,
            headers: std::mem::take(&mut state.headers),
            body: std::mem::take(&mut state.body),
            http_version: state.http_version,
            headers_at: state.header_end,
            set_cookies: std::mem::take(&mut state.set_cookies),
            next: state.next.take(),
        });
    }

    match outcome {
        Ok(()) => {
            // a response without a status line is an HTTP/0.9 one
            let (code, http_version) = if state.saw_status {
                (code, state.http_version)
            } else {
                (200, Some(http::Version::HTTP_09))
            };

            Ok(RawResponse {
                code,
                headers: std::mem::take(&mut state.headers),
                body: std::mem::take(&mut state.body),
                http_version,
                headers_at: state.header_end,
                set_cookies: std::mem::take(&mut state.set_cookies),
                next: state.next.take(),
            })
        }
        Err(err) => Err(TransferFailure {
            message: describe_curl_error(&err),
            // The cookies of a complete header block are kept, even when the
            // body of the response could not be read.
            set_cookies: if state.headers_complete {
                std::mem::take(&mut state.set_cookies)
            } else {
                Vec::new()
            },
        }),
    }
}

/// Turns a libcurl error into a message that can be understood by a user.
fn describe_curl_error(error: &curl::Error) -> String {
    match error.code() {
        curl_sys::CURLE_BAD_CONTENT_ENCODING => {
            "unsupported transfer encoding: the response body is compressed in a way x8 cannot decode"
                .to_string()
        }
        curl_sys::CURLE_OPERATION_TIMEDOUT => "operation timed out".to_string(),
        _ => error.to_string(),
    }
}

fn build_easy(
    plan: TransferPlan,
    jar: Option<Arc<Mutex<CookieJar>>>,
) -> Result<Easy2<TransferState>, Box<dyn Error + Send + Sync>> {
    let mut easy = Easy2::new(TransferState::new(
        plan.check_binary,
        plan.follow_redirects,
        &plan.body,
        &plan.base,
        jar,
    ));
    easy.url(&plan.dial_url)?;
    easy.path_as_is(true)?;
    easy.http_09_allowed(true)?;
    easy.ssl_verify_peer(false)?;
    easy.ssl_verify_host(false)?;
    easy.http_version(plan.http_version)?;
    set_allowed_protocols(easy.raw())?;

    // The deadline is absolute: the time spent in the queue and the time
    // spent before the engine picks the job up are a part of it.
    if let Some(deadline) = plan.deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err("operation timed out")?;
        }

        set_timeout(&mut easy, remaining)?;
    }

    if let Some(proxy) = plan.proxy.as_deref() {
        easy.proxy(proxy)?;
        // the proxy's certificate is trusted as much as the origin's one
        easy.proxy_ssl_verify_peer(false)?;
        easy.proxy_ssl_verify_host(false)?;
    } else {
        // an empty proxy disables the proxy and the environment detection
        easy.proxy("")?;
    }

    // the route is decided by x8, libcurl must not apply the environment's
    // bypass list on its own
    easy.noproxy("")?;

    // The headers of a proxy's CONNECT response belong to the proxy, not to
    // the origin: they must not be mixed with the response of the origin.
    suppress_connect_headers(easy.raw())?;

    easy.custom_request(&plan.method)?;
    if plan.method == "HEAD" {
        if plan.body.is_empty() {
            // no response body is expected
            easy.nobody(true)?;
        } else {
            // The request carries a body, so the upload mode is used. The
            // response of a HEAD request has no body: the "no body" flag is
            // set after the upload one, so it is not reset by it.
            easy.upload(true)?;
            easy.in_filesize(plan.body.len() as u64)?;
            easy.nobody(true)?;
        }
    } else if plan.has_body || plan.method == "POST" {
        easy.post_fields_copy(&plan.body)?;
    }

    let mut list = List::new();
    for (key, value) in &plan.headers {
        let key = title_case_header_name(key);
        if value.is_empty() {
            list.append(&format!("{key};"))?;
        } else {
            list.append(&format!("{key}: {value}"))?;
        }
    }
    // Match the automatic headers of the previous transport for request-file scans.
    if !plan
        .headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("accept"))
    {
        list.append("Accept: */*")?;
    }
    let has_accept_encoding = plan
        .headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("accept-encoding"));
    let has_range = plan
        .headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("range"));
    if !has_accept_encoding && !has_range {
        list.append("Accept-Encoding: gzip")?;
    }
    // The previous transport did not send a default User-Agent.
    if !plan
        .headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("user-agent"))
    {
        list.append("User-Agent:")?;
    }
    if !plan
        .headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("content-type"))
    {
        list.append("Content-Type:")?;
    }
    // Prevent libcurl from injecting headers the previous transport did not send.
    list.append("Expect:")?;
    list.append("Proxy-Connection:")?;
    easy.http_headers(list)?;

    set_request_target(easy.raw(), &plan.request_target)?;

    Ok(easy)
}

/// Title cases a header name without touching the bytes that are not ASCII.
fn title_case_header_name(name: &str) -> String {
    let mut title: Vec<u8> = Vec::with_capacity(name.len());
    let mut previous = b'-';
    for byte in name.bytes() {
        let normalized = if previous == b'-' {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        title.push(normalized);
        previous = byte;
    }

    String::from_utf8(title).unwrap_or_else(|_| name.to_string())
}

fn set_allowed_protocols(easy: *mut curl_sys::CURL) -> Result<(), Box<dyn Error + Send + Sync>> {
    let protocols = (curl_sys::CURLPROTO_HTTP | curl_sys::CURLPROTO_HTTPS) as std::os::raw::c_long;

    for option in [
        curl_sys::CURLOPT_PROTOCOLS,
        curl_sys::CURLOPT_REDIR_PROTOCOLS,
    ] {
        let code = unsafe { curl_sys::curl_easy_setopt(easy, option, protocols) };
        if code != curl_sys::CURLE_OK {
            return Err(format!("unable to restrict protocols (curl code {code})").into());
        }
    }

    Ok(())
}

fn set_request_target(
    easy: *mut curl_sys::CURL,
    target: &str,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let target = CString::new(target)?;
    let code = unsafe { curl_sys::curl_easy_setopt(easy, CURLOPT_REQUEST_TARGET, target.as_ptr()) };
    if code != curl_sys::CURLE_OK {
        return Err(format!("unable to set request target (curl code {code})").into());
    }
    Ok(())
}

/// Sets the timeout of a transfer.
///
/// The milliseconds are used on purpose: the seconds of `CURLOPT_TIMEOUT`
/// cannot express a timeout that is shorter than a second, and a zero one
/// means "no limit" for libcurl. The value is rounded up, so a positive
/// timeout never becomes the zero that disables the limit.
fn set_timeout(
    easy: &mut Easy2<TransferState>,
    timeout: Duration,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let milliseconds = u64::try_from(timeout.as_millis().max(1)).unwrap_or(u64::MAX);
    easy.timeout(Duration::from_millis(milliseconds))?;
    Ok(())
}

/// Hides the headers of a proxy's CONNECT response from the user.
fn suppress_connect_headers(easy: *mut curl_sys::CURL) -> Result<(), Box<dyn Error + Send + Sync>> {
    let code = unsafe {
        curl_sys::curl_easy_setopt(
            easy,
            CURLOPT_SUPPRESS_CONNECT_HEADERS,
            1 as std::os::raw::c_long,
        )
    };
    if code != curl_sys::CURLE_OK {
        return Err(format!("unable to suppress the connect headers (curl code {code})").into());
    }
    Ok(())
}

struct TransferState {
    reply: Option<tokio::sync::oneshot::Sender<Result<RawResponse, TransferFailure>>>,
    started: Instant,
    /// the moment the response header block was completed
    header_end: Option<Instant>,
    /// whether the header block is over - everything after it is a trailer
    headers_complete: bool,
    /// whether the current header block is an interim one
    interim: bool,
    /// whether a status line was received
    saw_status: bool,
    /// the status code of the response
    status_code: u16,
    /// the location of a redirect: `None` when there is no location at all,
    /// `Some(None)` when the location is not a valid utf-8 string
    location: Option<Option<String>>,
    /// the effective content type, the first one wins
    content_type: Option<String>,
    headers: Vec<(String, String)>,
    header_buffer: Vec<u8>,
    body: Vec<u8>,
    /// the raw values of the `set-cookie` headers
    set_cookies: Vec<String>,
    check_binary: bool,
    discard_body: bool,
    http_version: Option<http::Version>,
    follow_redirects: bool,
    /// the target of the request
    base: Target,
    /// the next hop of a redirect
    next: Option<Target>,
    /// whether the transfer was stopped on purpose
    stopped: bool,
    /// the reason the response was rejected
    rejected: Option<String>,
    /// the body of the request
    upload: Vec<u8>,
    /// how much of the request body was sent already
    upload_position: usize,
    /// the jar of the client: the cookies are recorded as soon as the
    /// headers of the origin arrive, so a deadline that expires before the
    /// worker answers still sees them
    jar: Option<Arc<Mutex<CookieJar>>>,
}

impl TransferState {
    fn new(
        check_binary: bool,
        follow_redirects: bool,
        upload: &[u8],
        base: &Target,
        jar: Option<Arc<Mutex<CookieJar>>>,
    ) -> Self {
        Self {
            reply: None,
            started: Instant::now(),
            header_end: None,
            headers_complete: false,
            interim: false,
            saw_status: false,
            status_code: 0,
            location: None,
            content_type: None,
            headers: Vec::new(),
            header_buffer: Vec::new(),
            body: Vec::new(),
            set_cookies: Vec::new(),
            check_binary,
            discard_body: false,
            http_version: None,
            follow_redirects,
            base: base.clone(),
            next: None,
            stopped: false,
            rejected: None,
            upload: upload.to_vec(),
            upload_position: 0,
            jar,
        }
    }
}

impl Default for TransferState {
    fn default() -> Self {
        Self::new(
            false,
            false,
            &[],
            &Target {
                scheme: "http".to_string(),
                host: "localhost".to_string(),
                port: None,
                path: "/".to_string(),
            },
            None,
        )
    }
}

impl Handler for TransferState {
    fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        if !self.discard_body {
            self.body.extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn read(&mut self, data: &mut [u8]) -> Result<usize, ReadError> {
        let rest = &self.upload[self.upload_position..];
        let length = rest.len().min(data.len());
        data[..length].copy_from_slice(&rest[..length]);
        self.upload_position += length;
        Ok(length)
    }

    fn header(&mut self, data: &[u8]) -> bool {
        // trailer fields are not part of the final response header block
        if self.headers_complete {
            return true;
        }

        self.header_buffer.extend_from_slice(data);

        while let Some(position) = self.header_buffer.iter().position(|byte| *byte == b'\n') {
            let mut line = self.header_buffer.drain(..=position).collect::<Vec<u8>>();
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }

            if line.is_empty() {
                if self.interim {
                    // an interim response is followed by the final one
                    self.interim = false;
                    self.headers.clear();
                    self.content_type = None;
                    self.location = None;
                    continue;
                }

                self.headers_complete = true;
                self.header_end = Some(Instant::now());
                self.finish_header_block();
                self.record_cookies();
                if self.stopped {
                    // the body of the redirect is not needed at all, and the
                    // response of a HEAD request ends with its headers
                    return false;
                }
                continue;
            }

            // an obsolete folded header is rejected
            if line
                .first()
                .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
            {
                self.rejected = Some("the response contains an obsolete folded header".to_string());
                return false;
            }

            if let Some(rest) = line.strip_prefix(b"HTTP/") {
                let rest = String::from_utf8_lossy(rest);
                let status = parse_status_code(&rest);

                // an interim response is not the final one: its headers are
                // not a part of the response of the origin
                self.interim = (100..200).contains(&status) && status != 101;

                if !self.interim {
                    self.headers.clear();
                    self.content_type = None;
                    self.location = None;
                    self.saw_status = true;
                    self.http_version = parse_http_version(&rest);
                    self.status_code = status;
                }

                continue;
            }

            // the headers of an interim response are not a part of the
            // response of the origin
            if self.interim {
                continue;
            }

            // HTTP/2 pseudo headers are not part of the final response header set.
            if line.starts_with(b":") {
                continue;
            }

            let Some(separator) = line.iter().position(|byte| *byte == b':') else {
                continue;
            };

            let key = String::from_utf8_lossy(&line[..separator])
                .trim()
                .to_ascii_lowercase();
            let value = match std::str::from_utf8(&line[separator + 1..]) {
                Ok(value) => value.trim().to_string(),
                Err(_) => {
                    log::debug!("Unable to parse {} header", key);
                    String::new()
                }
            };

            // the first content type defines the type of the body
            if key == "content-type" && self.content_type.is_none() {
                self.content_type = Some(value.clone());
            }

            // the validity of a location is kept apart from its printable value
            if key == "location" && self.location.is_none() {
                self.location = Some(
                    std::str::from_utf8(&line[separator + 1..])
                        .ok()
                        .map(|value| value.trim().to_string()),
                );
            }

            // the cookies are parsed with their original value: the printed
            // one is not always the same
            if key == "set-cookie" {
                self.set_cookies.push(value.clone());
            }

            // only the visible ascii values are printable
            let value = if value.bytes().all(is_visible_ascii) {
                value
            } else {
                log::debug!("Unable to print the {} header", key);
                String::new()
            };

            self.headers.push((key, value));
        }

        true
    }
}

/// Whether the byte is a printable ascii one.
fn is_visible_ascii(byte: u8) -> bool {
    (32..127).contains(&byte) || byte == b'\t'
}

impl TransferState {
    /// Decides what to do with the body once the header block is over.
    fn finish_header_block(&mut self) {
        let content_type = self.content_type.clone();
        self.discard_body = !self.check_binary && is_binary_content(content_type);

        // The next hop is decided in a single place: the body of a redirect
        // is terminated only when the redirect is really followed.
        let location = self.redirect_location();
        self.next = if self.follow_redirects {
            redirect_target(self.status_code, location.as_ref(), &self.base)
        } else {
            None
        };

        // the body of a redirect is not needed, the next hop starts right away
        if self.next.is_some() {
            self.stopped = true;
        }

        // A protocol switch is an upgrade: the traffic that follows is not
        // a part of the response, so the transfer ends with the headers.
        if self.status_code == 101 {
            self.stopped = true;
        }
    }

    /// Records the cookies of the response in the jar of the client.
    ///
    /// They are recorded as soon as the headers of the origin arrive, so a
    /// deadline that expires before the worker answers still sees them.
    fn record_cookies(&mut self) {
        if self.set_cookies.is_empty() {
            return;
        }

        let Some(jar) = &self.jar else {
            return;
        };

        let Ok(mut jar) = jar.lock() else {
            return;
        };
        jar.store_response_cookies(&self.set_cookies, &self.base.host, &self.base.path);
    }

    /// The location of the response, if it has one.
    fn redirect_location(&self) -> Option<RedirectLocation> {
        match &self.location {
            Some(Some(location)) => Some(RedirectLocation::Valid(location.clone())),
            Some(None) => Some(RedirectLocation::Invalid),
            None => None,
        }
    }
}

/// Parses the status code of a status line.
///
/// The reason phrase is optional, so the numeric token is parsed without
/// requiring a separator after it: `HTTP/1.1 302` is a valid status line.
fn parse_status_code(status: &str) -> u16 {
    let Some((_, rest)) = status.split_once(' ') else {
        return 0;
    };

    rest.split_whitespace()
        .next()
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn parse_http_version(status: &str) -> Option<http::Version> {
    let version = status.split_once(' ').map(|(version, _)| version)?;
    Some(match version {
        "0.9" => http::Version::HTTP_09,
        "1.0" => http::Version::HTTP_10,
        "1.1" => http::Version::HTTP_11,
        "2" | "2.0" => http::Version::HTTP_2,
        "3" | "3.0" => http::Version::HTTP_3,
        _ => http::Version::HTTP_11,
    })
}

pub struct CurlClient {
    inner: Arc<CurlClientInner>,
}

struct CurlClientInner {
    cookies: Arc<Mutex<CookieJar>>,
    proxy: Option<String>,
    timeout: Option<Duration>,
    follow_redirects: bool,
    http_version: HttpVersion,
}

impl Default for CurlClient {
    fn default() -> Self {
        Self {
            inner: Arc::new(CurlClientInner {
                cookies: Arc::new(Mutex::new(CookieJar::new())),
                proxy: None,
                timeout: None,
                follow_redirects: true,
                http_version: HttpVersion::Any,
            }),
        }
    }
}

impl std::fmt::Debug for CurlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CurlClient").finish_non_exhaustive()
    }
}

impl Clone for CurlClient {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl CurlClient {
    pub fn new(
        proxy: Option<String>,
        timeout: Option<Duration>,
        follow_redirects: bool,
        http_version: HttpVersion,
    ) -> Self {
        Self {
            inner: Arc::new(CurlClientInner {
                cookies: Arc::new(Mutex::new(CookieJar::new())),
                proxy,
                timeout,
                follow_redirects,
                http_version,
            }),
        }
    }

    pub fn follow_redirects(&self) -> bool {
        self.inner.follow_redirects
    }

    pub fn http_version(&self) -> HttpVersion {
        self.inner.http_version
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.inner.timeout
    }

    /// Explicit proxy first, then the process environment.
    pub fn proxy_for(&self, scheme: &str, host: &str, port: Option<u16>) -> Option<String> {
        self.inner
            .proxy
            .clone()
            .or_else(|| environment_proxy(scheme, host, port))
    }

    /// The value of the `Cookie` header for the given request.
    pub fn cookie_header(&self, host: &str, path: &str, secure_origin: bool) -> Option<String> {
        let store = self.inner.cookies.lock().ok()?;
        store.request_header(host, path, secure_origin)
    }

    /// Stores the cookies of a response.
    ///
    /// The values are the raw ones: the printed headers are not always the
    /// same as the received ones.
    pub fn store_cookies(&self, host: &str, path: &str, set_cookies: &[String]) {
        let Ok(mut store) = self.inner.cookies.lock() else {
            return;
        };
        store.store_response_cookies(set_cookies, host, path);
    }

    pub async fn execute(&self, plan: TransferPlan) -> Result<RawResponse, Box<dyn Error>> {
        // Preserve the previous transport's zero-timeout behavior.
        if self.inner.timeout == Some(Duration::ZERO) {
            return Err("operation timed out".into());
        }

        // the target is kept aside of the plan: the cookies of a failed
        // transfer belong to it
        let target = plan.base.clone();

        match CurlEngine::global()
            .execute(plan, Some(Arc::clone(&self.inner.cookies)))
            .await
        {
            Ok(response) => Ok(response),
            Err(failure) => {
                // The cookies of a complete response header block are kept,
                // even when the body of the response could not be read.
                self.store_cookies(&target.host, &target.path, &failure.set_cookies);
                Err(failure.message.into())
            }
        }
    }
}

/// Whether the process runs in a CGI environment.
fn cgi_environment() -> bool {
    std::env::var_os("REQUEST_METHOD").is_some()
}

/// Reads an environment variable.
fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// The proxy of the environment, if there is one.
///
/// The uppercase names have the priority over the lowercase ones, the same
/// way the previous transport did it. A value that cannot be used as a
/// proxy is discarded, so the next candidate is used.
fn environment_proxy(scheme: &str, host: &str, port: Option<u16>) -> Option<String> {
    if no_proxy_matches(host, port) {
        return None;
    }

    let proxy = match scheme {
        "https" => env_proxy(&["HTTPS_PROXY", "https_proxy"]),
        "http" => {
            if cgi_environment() {
                // The uppercase name is not used in CGI environments: a web
                // server can inject it through the "Proxy:" request header.
                env_proxy(&["http_proxy"])
            } else {
                env_proxy(&["HTTP_PROXY", "http_proxy"])
            }
        }
        _ => None,
    };

    proxy.or_else(|| env_proxy(&["ALL_PROXY", "all_proxy"]))
}

/// The first usable proxy of the environment variables.
fn env_proxy(names: &[&str]) -> Option<String> {
    for name in names {
        let Some(value) = env_var(name) else {
            continue;
        };

        if let Some(proxy) = usable_proxy(&value) {
            return Some(proxy);
        }

        log::debug!("the {name} proxy value cannot be used");
    }

    None
}

/// The proxy value, if it can be used.
///
/// The scheme may be missing, the same way the previous transport accepted
/// a `host:port` pair. Only the supported schemes are usable, and the value
/// is returned without the whitespace that surrounds it.
fn usable_proxy(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    // the scheme may be missing
    let candidate = if value.contains("://") {
        value.to_string()
    } else {
        format!("http://{value}")
    };

    let url = Url::parse(&candidate).ok()?;

    // only the schemes that libcurl can speak are usable
    if !matches!(
        url.scheme(),
        "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h"
    ) {
        return None;
    }

    // the authority has to be a host
    url.host_str()?;

    Some(value.to_string())
}

/// Whether the host is excluded from the proxying by the environment.
fn no_proxy_matches(host: &str, port: Option<u16>) -> bool {
    let Ok(no_proxy) = std::env::var("NO_PROXY").or_else(|_| std::env::var("no_proxy")) else {
        return false;
    };

    // the brackets of an ipv6 literal are not a part of the address
    let host = unbracket(host);

    no_proxy
        .split(',')
        .any(|entry| no_proxy_entry_matches(entry.trim(), host, port))
}

/// Whether an entry of the bypass list matches the host.
fn no_proxy_entry_matches(entry: &str, host: &str, port: Option<u16>) -> bool {
    if entry.is_empty() {
        return false;
    }
    if entry == "*" {
        return true;
    }

    // the brackets of an ipv6 literal are not a part of the address
    let host = unbracket(host);

    let (entry_host, entry_port) = split_host_port(entry);
    if let Some(entry_port) = entry_port
        && port != Some(entry_port)
    {
        return false;
    }

    let entry_host = unbracket(entry_host.trim_start_matches('.'));
    if entry_host.is_empty() {
        return false;
    }

    // a network entry only matches an address literal
    if let Some((network, bits)) = split_cidr(entry_host) {
        if let Ok(address) = host.parse::<IpAddr>()
            && cidr_contains(network, bits, address)
        {
            return true;
        }
        return false;
    }

    // an address literal matches only the very same address
    if let Ok(entry_address) = entry_host.parse::<IpAddr>() {
        return host
            .parse::<IpAddr>()
            .is_ok_and(|address| address == entry_address);
    }

    // a hostname matches the host itself and its subdomains
    host.parse::<IpAddr>().is_err()
        && (host.eq_ignore_ascii_case(entry_host)
            || host
                .strip_suffix(entry_host)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

/// Removes the brackets of an ipv6 literal.
fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// Splits a `host:port` pair.
fn split_host_port(value: &str) -> (&str, Option<u16>) {
    if let Some(rest) = value.strip_prefix('[')
        && let Some((host, rest)) = rest.split_once(']')
    {
        let port = rest.strip_prefix(':').and_then(|port| port.parse().ok());
        return (host, port);
    }

    // a bare address literal is not a host:port pair
    if value.parse::<IpAddr>().is_ok() {
        return (value, None);
    }

    match value.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => (host, port.parse().ok()),
        _ => (value, None),
    }
}

/// Splits a `network/bits` pair.
fn split_cidr(value: &str) -> Option<(IpAddr, u8)> {
    let (network, bits) = value.split_once('/')?;
    let network = network.parse::<IpAddr>().ok()?;
    let bits = bits.parse::<u8>().ok()?;
    Some((network, bits))
}

/// Whether the address belongs to the network.
fn cidr_contains(network: IpAddr, bits: u8, address: IpAddr) -> bool {
    match (network, address) {
        (IpAddr::V4(network), IpAddr::V4(address)) => {
            if bits > 32 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (u32::from(network) & mask) == (u32::from(address) & mask)
        }
        (IpAddr::V6(network), IpAddr::V6(address)) => {
            if bits > 128 {
                return false;
            }
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            (u128::from(network) & mask) == (u128::from(address) & mask)
        }
        _ => false,
    }
}

/// Whether the proxy forwards cleartext HTTP requests in absolute form.
pub fn forwards_absolute_form(proxy: Option<&str>, scheme: &str) -> bool {
    scheme == "http" && proxy.is_some_and(is_http_forward_proxy)
}

/// Whether the proxy forwards the requests itself.
///
/// A socks proxy establishes a tunnel, so the request is not forwarded by
/// the proxy itself.
pub fn is_http_forward_proxy(proxy: &str) -> bool {
    !proxy
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase().starts_with("socks"))
        .unwrap_or(false)
}

/// Decodes a gzip encoded body.
///
/// Only the exact `gzip` value is decoded - the same way the previous
/// transport did it.
pub fn decode_gzip(
    body: Vec<u8>,
    headers: &mut Vec<(String, String)>,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let is_gzip = headers
        .iter()
        .any(|(key, value)| key.eq_ignore_ascii_case("content-encoding") && value.trim() == "gzip");

    if !is_gzip {
        return Ok(body);
    }

    if body.is_empty() {
        // No body is decoded, so the headers of the response are kept.
        return Ok(body);
    }

    // Match the previous transport: decoded responses no longer expose these headers.
    headers.retain(|(key, _)| {
        !key.eq_ignore_ascii_case("content-encoding") && !key.eq_ignore_ascii_case("content-length")
    });

    let mut decoder = flate2::read::GzDecoder::new(body.as_slice());
    let mut decoded = Vec::new();
    decoder.read_to_end(&mut decoded)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::target::origin_form_target;

    #[test]
    fn request_targets_preserve_raw_input() {
        assert_eq!(origin_form_target("/a/../b//c%2f"), "/a/../b//c%2f");
        assert_eq!(origin_form_target("/a b"), "/a b");
        assert_eq!(origin_form_target(""), "/");
        assert_eq!(origin_form_target("?x=1"), "/?x=1");
        assert_eq!(origin_form_target("/a?x=1#fragment"), "/a?x=1");
    }

    #[test]
    fn header_names_match_the_old_title_case_behavior() {
        assert_eq!(title_case_header_name("host"), "Host");
        assert_eq!(title_case_header_name("foo-bar"), "Foo-Bar");
        assert_eq!(title_case_header_name("x-api-key"), "X-Api-Key");
        assert_eq!(title_case_header_name("X-API-KEY"), "X-Api-Key");
    }

    #[test]
    fn header_names_keep_their_non_ascii_bytes() {
        assert_eq!(title_case_header_name("X-Café"), "X-Café");
        assert_eq!(
            title_case_header_name("X-Café").as_bytes(),
            "X-Café".as_bytes()
        );
    }

    #[test]
    fn parses_http_versions() {
        assert_eq!(parse_http_version("2 200"), Some(http::Version::HTTP_2));
        assert_eq!(
            parse_http_version("1.0 200 OK"),
            Some(http::Version::HTTP_10)
        );
    }

    #[test]
    fn only_http_forward_proxies_use_absolute_form() {
        assert!(forwards_absolute_form(
            Some("http://127.0.0.1:8080"),
            "http"
        ));
        assert!(forwards_absolute_form(Some("127.0.0.1:8080"), "http"));
        assert!(!forwards_absolute_form(
            Some("socks5://127.0.0.1:1080"),
            "http"
        ));
        assert!(!forwards_absolute_form(
            Some("http://127.0.0.1:8080"),
            "https"
        ));
        assert!(!forwards_absolute_form(None, "http"));
    }

    #[test]
    fn matches_networks_of_the_bypass_list() {
        assert!(cidr_contains(
            "127.0.0.0".parse().unwrap(),
            8,
            "127.0.0.1".parse().unwrap()
        ));
        assert!(!cidr_contains(
            "127.0.0.0".parse().unwrap(),
            8,
            "128.0.0.1".parse().unwrap()
        ));
        assert!(cidr_contains(
            "::1".parse().unwrap(),
            128,
            "::1".parse().unwrap()
        ));
    }

    #[test]
    fn the_ipv6_loopback_is_excluded_by_the_bypass_list() {
        // the brackets are not a part of the address
        assert!(no_proxy_entry_matches("::1", "::1", None));
        assert!(no_proxy_entry_matches("[::1]", "::1", None));
        assert!(no_proxy_entry_matches("::1", "[::1]", None));
        assert!(no_proxy_entry_matches("[::1]", "[::1]", None));

        // the network of the loopback
        assert!(no_proxy_entry_matches("::1/128", "::1", None));

        // another address is not excluded
        assert!(!no_proxy_entry_matches("::1", "::2", None));
        assert!(!no_proxy_entry_matches("::2/128", "::1", None));
    }

    #[test]
    fn the_bypass_list_matches_the_hosts_and_their_subdomains() {
        assert!(no_proxy_entry_matches("example.test", "example.test", None));
        assert!(no_proxy_entry_matches(
            "example.test",
            "sub.example.test",
            None
        ));
        assert!(no_proxy_entry_matches(
            ".example.test",
            "sub.example.test",
            None
        ));
        assert!(!no_proxy_entry_matches(
            "example.test",
            "notexample.test",
            None
        ));

        // the port has to be the same one
        assert!(no_proxy_entry_matches(
            "example.test:8080",
            "example.test",
            Some(8080)
        ));
        assert!(!no_proxy_entry_matches(
            "example.test:8080",
            "example.test",
            Some(8081)
        ));
    }

    #[test]
    fn only_http_forward_proxies_are_the_unsupported_ones() {
        assert!(is_http_forward_proxy("http://127.0.0.1:8080"));
        assert!(is_http_forward_proxy("https://127.0.0.1:8080"));
        assert!(is_http_forward_proxy("127.0.0.1:8080"));
        assert!(!is_http_forward_proxy("socks5://127.0.0.1:1080"));
        assert!(!is_http_forward_proxy("socks5h://127.0.0.1:1080"));
        assert!(!is_http_forward_proxy("socks4://127.0.0.1:1080"));
    }
}
