use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

/// The deadline of a test run of x8.
///
/// A regression of the concurrent output hangs the process, so the test has
/// to fail instead of waiting forever.
pub const TEST_DEADLINE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub struct Fixture {
    pub address: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
    /// the moment the peer closed the connection of a hanging request
    pub closed: Arc<Mutex<Option<std::time::Instant>>>,
    /// the amount of the accepted connections
    pub connections: Arc<Mutex<usize>>,
}

impl Fixture {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
        let address = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let closed = Arc::new(Mutex::new(None));
        let closed_by_peer = Arc::clone(&closed);
        let connections = Arc::new(Mutex::new(0usize));
        let accepted = Arc::clone(&connections);

        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    continue;
                };
                *accepted.lock().unwrap() += 1;
                let recorded = Arc::clone(&recorded);
                let closed = Arc::clone(&closed_by_peer);
                thread::spawn(move || {
                    let _ = handle(stream, recorded, closed);
                });
            }
        });

        Self {
            address,
            requests,
            closed,
            connections,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.address, path)
    }

    /// The port of the fixture.
    pub fn port(&self) -> u16 {
        self.address
            .rsplit(':')
            .next()
            .and_then(|port| port.parse().ok())
            .expect("the port of the fixture")
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// The amount of the accepted connections.
    pub fn connections(&self) -> usize {
        *self.connections.lock().unwrap()
    }
}

/// A plain HTTP forward proxy that records the requests it receives.
pub struct ProxyFixture {
    pub address: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl ProxyFixture {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy fixture");
        let address = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);

        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    continue;
                };
                let recorded = Arc::clone(&recorded);
                thread::spawn(move || {
                    let _ = handle_proxy(stream, recorded);
                });
            }
        });

        Self { address, requests }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

/// A TLS forward proxy with a self signed certificate.
///
/// The proxy establishes a tunnel for the `CONNECT` requests, so the origin
/// can be reached through it.
pub struct TlsProxyFixture {
    pub address: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl TlsProxyFixture {
    pub fn start() -> Self {
        Self::build(false)
    }

    /// A proxy that rejects the `CONNECT` requests with a redirect.
    pub fn start_rejecting() -> Self {
        Self::build(true)
    }

    fn build(reject: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls proxy fixture");
        let address = listener.local_addr().unwrap().to_string();
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);

        let acceptor = tls_acceptor();

        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the runtime of the tls proxy fixture");

            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)
                    .expect("the listener of the tls proxy fixture");

                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        continue;
                    };
                    let recorded = Arc::clone(&recorded);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = handle_tls_proxy(stream, acceptor, recorded, reject).await;
                    });
                }
            });
        });

        Self { address, requests }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.address)
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

/// A TLS origin that answers with a forbidden response.
pub struct TlsOriginFixture {
    pub address: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl TlsOriginFixture {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls origin fixture");
        let address = listener.local_addr().unwrap().to_string();
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);

        let acceptor = tls_acceptor();

        thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the runtime of the tls origin fixture");

            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)
                    .expect("the listener of the tls origin fixture");

                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        continue;
                    };
                    let recorded = Arc::clone(&recorded);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = handle_tls_origin(stream, acceptor, recorded).await;
                    });
                }
            });
        });

        Self { address, requests }
    }

    pub fn url(&self, path: &str) -> String {
        format!("https://{}{}", self.address, path)
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

/// The self signed certificate of the TLS proxy fixture.
const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----
MIIDBjCCAe6gAwIBAgIUKe6ZTC7MihfxoiWI796htVKgniMwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMCAXDTI2MTIwMjIwMTc1NFoYDzIxMjYx
MTA4MjAxNzU0WjAUMRIwEAYDVQQDDAkxMjcuMC4wLjEwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQDa9AIXLBaIa45LrEafzaveHuwEUmwIi5MPM4Hukhd9
+QCol9kvtI6e2RNBB9e1MOK2UhpVjZVxJYUWfBs1XCvdf4mZfm2dYCbEKQDeZ/eU
U0a3ZqKpvZkvENZ2CWMoRHTV/5YJmskdKav46lzlpNrimxPAeYxVujROnURZaiMD
Tj43ZWtuZjE0NVLbxAQbxfC0nWFgOdnq/Nj9RsAPVAmoKQ7+kEcgpwWhAnVGEWIU
hy+JnUEOecFbHEBmhMa98nY19ofvgl8ZK73H/Ka4gx7cEzOYLOCFZxmBJpzNFYN9
NOhcDKfs2hihTpgosuL9EAF5AdL4+27YSu0ubXIZ0NEfAgMBAAGjTjBMMB0GA1Ud
DgQWBBTcRIc4PvqcpdN7eHYtpw/CFiROVzAPBgNVHRMBAf8EBTADAQH/MBoGA1Ud
EQQTMBGHBH8AAAGCCWxvY2FsaG9zdDANBgkqhkiG9w0BAQsFAAOCAQEAoBbWNMof
8r0mJAoj2K6UUyPelCJyypuElMMxUzKbolxjhQcykvjukxFtPCpgsO0CXEqmpRiX
+7rqoHPce8OvVsfw4dPsIy9mlUXBN4m77HEec8jE9PNP7UrTxlaZzrt3ch8x4v8M
z0m2MjnwYaVYcZFkT3M0oQv1cciPYQeAPL113Qhv1OwzicQKFDtZdgGPZXUtigxN
KfC92jzr1Pp3HnIUrl4Pa/jhfpSJIarQxvdboaSGuRLk8UG32vU829bMmiMrezR0
D9vWe3tLRVOS0YKPkJGwtLRTIdobcT1idTJFeRFozBRTBRvXOdvsLGInSj5d0RoT
CMLh/lhIhsgRlQ==
-----END CERTIFICATE-----";

/// The private key of the TLS proxy fixture.
const PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDa9AIXLBaIa45L
rEafzaveHuwEUmwIi5MPM4Hukhd9+QCol9kvtI6e2RNBB9e1MOK2UhpVjZVxJYUW
fBs1XCvdf4mZfm2dYCbEKQDeZ/eUU0a3ZqKpvZkvENZ2CWMoRHTV/5YJmskdKav4
6lzlpNrimxPAeYxVujROnURZaiMDTj43ZWtuZjE0NVLbxAQbxfC0nWFgOdnq/Nj9
RsAPVAmoKQ7+kEcgpwWhAnVGEWIUhy+JnUEOecFbHEBmhMa98nY19ofvgl8ZK73H
/Ka4gx7cEzOYLOCFZxmBJpzNFYN9NOhcDKfs2hihTpgosuL9EAF5AdL4+27YSu0u
bXIZ0NEfAgMBAAECggEATc9NNuLqFwzyAp50crHqlAM1KMwJrHe9iTdqw1eTlab5
vvBHtJZb4MOP/hpFZBS9XMGMrj6kjxMgWr88BBh/VjXOtoeheL4EyM0xi9gyublm
diK5R80jNQCs1kG7xUGeq7YqobsqIXz/qnPPE6UkTEeEG3CWmJiVoiJtecEoNDHf
xshRx7HBV7OqAMiNmOL17IF15FVyluCdL3KT7/pGwjgD+qjfmUSrmwOaaYELuGC0
hNJdZfVRNpPSk/zKPlQ20jlhJfAcLDki2UsD73ZMoWZphgTvUca2MZgkibGrLR3A
tMDW9VVMRt9nw2/AtgomjEchLti34QEF77iZfkTcoQKBgQDxzzNSBP5IIiNEeLBc
3zvJpDqw1iNAD9snadQ7RFZW2L7ZK+rPH+EH0yQIyJg50Dk2ZeiSUITXAUlR/zog
Q1G6pRFQ8E2IDjeQwvo2i5ubaaThcWPT/jvG9qYnERELWq2VD3R42QSfPAs+KgN4
URKciN5J870MsQ9Pzfi4osPbNwKBgQDnzW30ZBzppev2MzZRPhKHzE8NxkPPsMF+
C6gfKABqlp9dV5KEF61tEStqvcJv++K6GHDAJkiM699F/RLJh9tk/UtyI/ilwG/M
4VTdDisn/4hiJqBdScpaTEMlXSfU2npVwXyY+JJAnB2qHbtDpzAarCWV7NfHD7ju
8zaQMS69WQKBgQCsbsL8BA+IRL+9fgrVz2KFIhWwMKOmdSgkbPUo5kxjVeCSYRzq
YqNHvyr9EH5tC60gu38jh0OTRpmQXV6HzzmizT8R5qqDERBSrJdc+iUWqDkpgoBb
lfnuochOJ39uB1Ws6/50ht0i5+BkjfU3gSiyc2+AcM0pFcIDeK+aiob79QKBgDlq
Z+bV+VdiUr0L2FNtRZe/YoFt75P9GyBGcOEuvlOodVbgfxka6EkQrKlm0Ud9o54m
uZ7OnL/TGN20HrguX4h3OP3PrSIZNVgRJD0Q6l2g7L4rBSO2SFnvc95IYbpWV2Dw
aRVW1JsOUEa30I+kVMT2iOTG4nebDFqbgZNbq1EZAoGAPt6AnKG8D4y+svChsNRT
3bVH9P9rLDzTF9XduLgx5cKjoUoIWdS4zJ6yRDbt23CrekEcXSPwUFelMm4EPGmr
X8ovRP/PqVLteg4ywBZc9MeEWKZr4f4NULcFFNJyuMXu9uerjvSIu7vUcTHtkejJ
zm/xkYHFooSrHcMszzRUaqk=
-----END PRIVATE KEY-----";

/// Builds a TLS acceptor with the self signed certificate of the fixture.
fn tls_acceptor() -> tokio_rustls::TlsAcceptor {
    let certificates = rustls_pemfile::certs(&mut CERTIFICATE.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("the certificate of the fixture");
    let key = rustls_pemfile::private_key(&mut PRIVATE_KEY.as_bytes())
        .expect("the key of the fixture")
        .expect("the key of the fixture");

    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the versions of the fixture")
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .expect("the config of the fixture");

    tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
}

/// Reads a request from a stream.
fn read_request(stream: &mut impl Read) -> std::io::Result<RecordedRequest> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    if line.is_empty() {
        return Err(std::io::Error::other("no request"));
    }

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        if header == "\r\n" || header == "\n" || header.is_empty() {
            break;
        }
        if let Some((key, value)) = header.split_once(':') {
            let value = value.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0);
            }
            headers.push((key.to_string(), value));
        }
    }

    let mut body = vec![0; content_length];
    reader.read_exact(&mut body)?;

    Ok(RecordedRequest {
        line,
        headers,
        body,
    })
}

/// The path of a request, without the query.
fn request_path(target: &str) -> &str {
    target
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|index| &rest[index..]))
        .unwrap_or(target)
        .split('?')
        .next()
        .unwrap_or("/")
}

fn handle(
    stream: TcpStream,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    closed: Arc<Mutex<Option<std::time::Instant>>>,
) -> std::io::Result<()> {
    let mut stream = stream.try_clone()?;
    let request = read_request(&mut stream)?;

    let target = request
        .line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();

    recorded.lock().unwrap().push(RecordedRequest {
        line: request.line.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
    });

    let path = request_path(&target).to_string();

    // a request that never gets an answer: the peer waits for the close
    if path == "/hang" {
        let mut buffer = [0u8; 64];
        loop {
            let read = stream.read(&mut buffer)?;
            if read == 0 {
                *closed.lock().unwrap() = Some(std::time::Instant::now());
                return Ok(());
            }
        }
    }

    let mut response_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let mut status = "200 OK";
    let mut response_body =
        format!("{{\"ok\":true,\"target\":\"{}\"}}", target.escape_default()).into_bytes();
    let mut raw: Option<Vec<u8>> = None;

    match path.as_str() {
        "/redirect" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/final".to_string()));
            response_body = b"redirecting".to_vec();
        }
        "/loop" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/loop".to_string()));
            response_body = b"redirecting".to_vec();
        }
        "/redirect-file" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "file:///etc/hostname".to_string()));
            response_body = b"redirecting".to_vec();
        }
        "/final" => {
            response_body = b"final page".to_vec();
        }
        "/vary" => {
            response_body = if target.contains("magic") {
                b"changed! page".to_vec()
            } else {
                b"baseline page".to_vec()
            };
        }
        "/setcookie" => {
            response_headers.push((
                "Set-Cookie".to_string(),
                "session=abc123; Path=/".to_string(),
            ));
        }
        "/gzip" => {
            use flate2::{Compression, write::GzEncoder};
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(b"{\"gzipped\":true}")?;
            response_body = encoder.finish()?;
            response_headers.push(("Content-Encoding".to_string(), "gzip".to_string()));
        }
        "/gzip-uppercase" => {
            use flate2::{Compression, write::GzEncoder};
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(b"{\"gzipped\":true}")?;
            response_body = encoder.finish()?;
            response_headers.push(("Content-Encoding".to_string(), "GZIP".to_string()));
        }
        "/duplicate-headers" => {
            response_headers.push(("X-Dup".to_string(), "one".to_string()));
            response_headers.push(("X-Dup".to_string(), "two".to_string()));
        }
        "/binary" => {
            response_headers[0] = ("Content-Type".to_string(), "image/png".to_string());
            response_body = vec![0x89, b'P', b'N', b'G', 0, 1, 2, 3];
        }
        "/old-http" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.0 200 OK\r\n");
            for (key, value) in &response_headers {
                response.extend_from_slice(format!("{key}: {value}\r\n").as_bytes());
            }
            response.extend_from_slice(
                format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    response_body.len()
                )
                .as_bytes(),
            );
            response.extend_from_slice(&response_body);
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a redirect with a body that arrives much later
        "/slow-redirect" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/final".to_string()));
            response_body = b"redirecting".to_vec();
            let mut response = Vec::new();
            response.extend_from_slice(format!("HTTP/1.1 {status}\r\n").as_bytes());
            for (key, value) in &response_headers {
                response.extend_from_slice(format!("{key}: {value}\r\n").as_bytes());
            }
            response.extend_from_slice(
                format!("Content-Length: {}\r\n\r\n", response_body.len()).as_bytes(),
            );
            stream.try_clone()?.write_all(&response)?;
            stream.try_clone()?.flush()?;
            thread::sleep(Duration::from_millis(1450));
            stream.try_clone()?.write_all(&response_body)?;
            return Ok(());
        }
        // a redirect that exceeds the timeout of the attempt
        "/slow-redirect-chain" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/slow-final".to_string()));
            response_body = b"redirecting".to_vec();
            thread::sleep(Duration::from_millis(720));
        }
        // the final response of the slow chain
        "/slow-final" => {
            thread::sleep(Duration::from_millis(720));
        }
        // a redirect with a raw path
        "/raw-redirect" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/raw/a/.././b/%2e/%2f".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // a redirect with a location that is not a valid utf-8 string
        "/invalid-location" => {
            response_body = b"redirecting".to_vec();
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 302 Found\r\n");
            response.extend_from_slice(b"Content-Type: application/json\r\n");
            response.extend_from_slice(b"Location: /\xff\xfe\r\n");
            response.extend_from_slice(b"Content-Length: 10\r\n\r\n");
            stream.try_clone()?.write_all(&response)?;
            stream.try_clone()?.write_all(&response_body)?;
            return Ok(());
        }
        // a response that applies gzip as a transfer coding
        "/gzip-transfer" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: application/json\r\n");
            response.extend_from_slice(b"Transfer-Encoding: gzip, chunked\r\n\r\n");
            response.extend_from_slice(b"5\r\nhello\r\n0\r\n\r\n");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a response without a status line
        "/http09" => {
            raw = Some(b"just a body".to_vec());
        }
        // two content types: the first one wins
        "/two-content-types" => {
            response_headers.push(("Content-Type".to_string(), "image/png".to_string()));
            response_body = b"a plain text body".to_vec();
        }
        // a chunked response with a trailer
        "/trailers" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            response.extend_from_slice(b"5\r\nhello\r\n0\r\nX-Trailer: value\r\n\r\n");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a header with a value that is not a visible ascii one
        "/non-ascii" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice("X-Caf: caf\u{e9}\r\n".as_bytes());
            response.extend_from_slice(b"Content-Length: 2\r\n\r\n");
            response.extend_from_slice(b"ok");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a header that is folded over two lines
        "/folded" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"X-Folded: one\r\n two\r\n");
            response.extend_from_slice(b"Content-Length: 2\r\n\r\n");
            response.extend_from_slice(b"ok");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // an interim response before the final one
        "/early-hints" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
            response.extend_from_slice(b"Link: </style.css>; rel=preload\r\n");
            response.extend_from_slice(b"\r\n");
            response.extend_from_slice(b"HTTP/1.1 403 Forbidden\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Content-Length: 9\r\n\r\n");
            response.extend_from_slice(b"forbidden");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a continue response before the final one
        "/continue" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Content-Length: 2\r\n\r\n");
            response.extend_from_slice(b"ok");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // the response of a HEAD request: the length is announced, but the
        // body is not sent
        "/head-keepalive" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Content-Length: 2\r\n");
            response.extend_from_slice(b"Connection: keep-alive\r\n\r\n");

            let mut stream = stream.try_clone()?;
            stream.write_all(&response)?;
            stream.flush()?;

            // the connection stays open and answers the next requests, so a
            // client that reuses it is visible
            loop {
                let Ok(request) = read_request(&mut stream) else {
                    return Ok(());
                };

                recorded.lock().unwrap().push(RecordedRequest {
                    line: request.line,
                    headers: request.headers,
                    body: request.body,
                });

                stream.write_all(&response)?;
                stream.flush()?;
            }
        }
        // a cookie that is scoped to a raw path
        "/a/%2e%2e/special/start" => {
            response_headers.push((
                "Set-Cookie".to_string(),
                "session=abc123; Path=/a/%2e%2e/special".to_string(),
            ));
        }
        // a cookie of a domain that does not match the origin
        "/setcookie-other-domain" => {
            response_headers.push((
                "Set-Cookie".to_string(),
                "session=other; Domain=localhost".to_string(),
            ));
        }
        // a cookie with a value that is not a visible ascii one
        "/setcookie-non-ascii" => {
            response_headers.push(("Set-Cookie".to_string(), "session=caf\u{e9}".to_string()));
        }
        // a cookie with an invalid path attribute
        "/setcookie-invalid-path" => {
            response_headers.push((
                "Set-Cookie".to_string(),
                "session=abc123; Path=bogus".to_string(),
            ));
        }
        // a cookie that is deleted right away
        "/setcookie-delete" => {
            let count = recorded.lock().unwrap().len();
            if count == 1 {
                response_headers.push((
                    "Set-Cookie".to_string(),
                    "session=abc123; Path=/".to_string(),
                ));
            } else {
                response_headers.push((
                    "Set-Cookie".to_string(),
                    "session=; Max-Age=0; Path=/".to_string(),
                ));
            }
        }
        // a response with a location that is not a redirect
        "/location-ok" => {
            response_headers.push(("Location".to_string(), "/final".to_string()));
            response_body = b"the original body".to_vec();
        }
        // a redirect with a location that is not a valid url
        "/invalid-url-location" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "http://[invalid".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // an explicit cookie that the server replaces
        "/cookie-explicit" => {
            status = "302 Found";
            response_headers.push(("Set-Cookie".to_string(), "session=new; Path=/".to_string()));
            response_headers.push(("Location".to_string(), "/cookie-explicit-final".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // the last hop of the chain: it needs the learned cookie
        "/cookie-explicit-final" => {
            let learned = request.headers.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("cookie") && value.contains("session=new")
            });

            if learned {
                response_body = b"learned".to_vec();
            } else {
                status = "403 Forbidden";
                response_body = b"forbidden".to_vec();
            }
        }
        // an empty gzip response
        "/empty-gzip" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: application/json\r\n");
            response.extend_from_slice(b"Content-Encoding: gzip\r\n");
            response.extend_from_slice(b"Content-Length: 0\r\n\r\n");
            let mut stream = stream.try_clone()?;
            stream.write_all(&response)?;
            stream.flush()?;
            return Ok(());
        }
        // a response whose headers arrive and whose body never does
        "/stall" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Set-Cookie: session=abc123; Path=/\r\n");
            response.extend_from_slice(b"Content-Length: 100\r\n\r\n");
            let mut stream = stream.try_clone()?;
            stream.write_all(&response)?;
            stream.flush()?;
            // the body never arrives
            thread::sleep(Duration::from_secs(30));
            return Ok(());
        }
        // a redirect without a reason phrase
        "/reasonless" => {
            status = "302";
            response_headers.push(("Location".to_string(), "/final".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // an interim response without a reason phrase
        "/reasonless-early" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 103\r\n");
            response.extend_from_slice(b"Link: </style.css>; rel=preload\r\n");
            response.extend_from_slice(b"\r\n");
            response.extend_from_slice(b"HTTP/1.1 403 Forbidden\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Content-Length: 9\r\n\r\n");
            response.extend_from_slice(b"forbidden");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a protocol switch: the traffic that follows is not a response
        "/upgrade" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
            response.extend_from_slice(b"Upgrade: websocket\r\n");
            response.extend_from_slice(b"Connection: Upgrade\r\n\r\n");
            stream.try_clone()?.write_all(&response)?;
            return Ok(());
        }
        // a response with a tab in the location
        "/location-tab" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/final\t".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // a cookie that is scoped to a path, with a redirect out of it
        "/scope/start" => {
            status = "302 Found";
            response_headers.push((
                "Set-Cookie".to_string(),
                "session=abc123; Path=/scope".to_string(),
            ));
            response_headers.push(("Location".to_string(), "/scope/second".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // the last hop of the chain that leaves the scope of the cookie
        "/scope/second" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/outside".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // a response with a truncated body
        "/truncated" => {
            let mut response = Vec::new();
            response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
            response.extend_from_slice(b"Content-Type: text/plain\r\n");
            response.extend_from_slice(b"Set-Cookie: session=abc123; Path=/\r\n");
            response.extend_from_slice(b"Content-Length: 100\r\n\r\n");
            response.extend_from_slice(b"short");
            let mut stream = stream.try_clone()?;
            stream.write_all(&response)?;
            stream.flush()?;
            // the connection is closed in the middle of the body
            return Ok(());
        }
        // a redirect with a same scheme reference
        "/dir/start" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "http:next".to_string()));
            response_body = b"redirecting".to_vec();
        }
        // a redirect to the given host and path
        "/redirect-to" => {
            status = "302 Found";
            let location = target
                .split_once("to=")
                .map(|(_, rest)| rest.split('&').next().unwrap_or_default())
                .filter(|location| !location.is_empty())
                .unwrap_or("127.0.0.1/final")
                .to_string();
            response_headers.push(("Location".to_string(), format!("http://{location}")));
            response_body = b"redirecting".to_vec();
        }
        // a redirect with a fragment in the location
        "/redirect-fragment" => {
            status = "302 Found";
            response_headers.push(("Location".to_string(), "/final#section".to_string()));
            response_body = b"redirecting".to_vec();
        }
        _ => {}
    }

    // a chain of redirects
    if let Some(number) = path.strip_prefix("/chain") {
        let number: usize = number.parse().unwrap_or(0);
        if number < 20 {
            status = "302 Found";
            response_headers.push(("Location".to_string(), format!("/chain{}", number + 1)));
            response_body = b"redirecting".to_vec();
        }
    }

    let mut response = Vec::new();
    response.extend_from_slice(format!("HTTP/1.1 {status}\r\n").as_bytes());
    for (key, value) in &response_headers {
        response.extend_from_slice(format!("{key}: {value}\r\n").as_bytes());
    }
    response.extend_from_slice(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            response_body.len()
        )
        .as_bytes(),
    );
    response.extend_from_slice(&response_body);

    if let Some(raw) = raw {
        stream.try_clone()?.write_all(&raw)?;
        return Ok(());
    }

    stream.try_clone()?.write_all(&response)?;
    stream.flush()
}

/// A request of a socks proxy.
#[derive(Debug, Clone)]
pub struct SocksRequest {
    /// 1 - an ipv4 address, 3 - a domain name, 4 - an ipv6 address
    pub address_type: u8,
    pub address: String,
    pub port: u16,
}

/// A minimal socks5 proxy that tunnels the requests.
pub struct SocksFixture {
    pub address: String,
    pub requests: Arc<Mutex<Vec<SocksRequest>>>,
}

impl SocksFixture {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks fixture");
        let address = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);

        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    continue;
                };
                let recorded = Arc::clone(&recorded);
                thread::spawn(move || {
                    let _ = handle_socks(stream, recorded);
                });
            }
        });

        Self { address, requests }
    }

    pub fn url(&self) -> String {
        format!("socks5://{}", self.address)
    }

    pub fn requests(&self) -> Vec<SocksRequest> {
        self.requests.lock().unwrap().clone()
    }
}

/// The address of the target of a socks request.
enum TargetAddress {
    Socket(IpAddr),
    Name(String),
}

/// Handles a request of a socks5 proxy.
fn handle_socks(stream: TcpStream, recorded: Arc<Mutex<Vec<SocksRequest>>>) -> std::io::Result<()> {
    let mut stream = stream.try_clone()?;

    // the greeting: the version and the methods
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting)?;
    if greeting[0] != 5 {
        return Err(std::io::Error::other("unsupported socks version"));
    }

    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods)?;

    // no authentication is required
    stream.write_all(&[5, 0])?;
    stream.flush()?;

    // the request
    let mut header = [0u8; 4];
    stream.read_exact(&mut header)?;
    if header[0] != 5 {
        return Err(std::io::Error::other("unsupported socks version"));
    }

    let address_type = header[3];
    let (address, target_address) = match address_type {
        1 => {
            let mut buffer = [0u8; 4];
            stream.read_exact(&mut buffer)?;
            let address = Ipv4Addr::new(buffer[0], buffer[1], buffer[2], buffer[3]);
            (address.to_string(), TargetAddress::Socket(address.into()))
        }
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length)?;
            let mut buffer = vec![0u8; length[0] as usize];
            stream.read_exact(&mut buffer)?;
            let address = String::from_utf8_lossy(&buffer).to_string();
            (address.clone(), TargetAddress::Name(address))
        }
        4 => {
            let mut buffer = [0u8; 16];
            stream.read_exact(&mut buffer)?;
            let address = Ipv6Addr::from(buffer);
            (address.to_string(), TargetAddress::Socket(address.into()))
        }
        _ => return Err(std::io::Error::other("unsupported socks address type")),
    };

    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);

    recorded.lock().unwrap().push(SocksRequest {
        address_type,
        address: address.clone(),
        port,
    });

    let target = match target_address {
        TargetAddress::Socket(address) => TcpStream::connect(SocketAddr::new(address, port))?,
        TargetAddress::Name(address) => TcpStream::connect((address.as_str(), port))?,
    };

    // the reply: the connection is established
    stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    stream.flush()?;

    // the tunnel
    let mut client = stream.try_clone()?;
    let mut target_reader = target.try_clone()?;
    let mut target_writer = target;

    let sender = thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        loop {
            match client.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if target_writer.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut buffer = [0u8; 4096];
    loop {
        match target_reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if stream.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
        }
    }

    sender.join().ok();
    Ok(())
}

/// Handles a request of a forward proxy.
fn handle_proxy(
    stream: TcpStream,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) -> std::io::Result<()> {
    let mut stream = stream.try_clone()?;
    let request = read_request(&mut stream)?;

    recorded.lock().unwrap().push(RecordedRequest {
        line: request.line.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
    });

    let body = b"{\"proxied\":true}".to_vec();
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    response.extend_from_slice(b"Content-Type: application/json\r\n");
    response.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    response.extend_from_slice(&body);

    stream.try_clone()?.write_all(&response)?;
    stream.flush()
}

/// Handles a request of a TLS forward proxy.
async fn handle_tls_proxy(
    stream: tokio::net::TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    reject: bool,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut tls = acceptor.accept(stream).await.map_err(|err| {
        std::io::Error::other(format!("unable to accept the tls connection: {err}"))
    })?;

    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = tls.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }

    let text = String::from_utf8_lossy(&request).to_string();
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default().to_string();

    let mut headers = Vec::new();
    for header in lines {
        if header.is_empty() {
            break;
        }
        if let Some((key, value)) = header.split_once(':') {
            headers.push((key.to_string(), value.trim().to_string()));
        }
    }

    recorded.lock().unwrap().push(RecordedRequest {
        line: line.clone(),
        headers,
        body: Vec::new(),
    });

    // the tunnel of a proxy: the target of the CONNECT request is reached
    // through the proxy
    if let Some(target) = line
        .split_whitespace()
        .nth(1)
        .filter(|_| line.starts_with("CONNECT "))
    {
        if reject {
            let response = b"HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\n\r\n";
            tls.write_all(response).await?;
            tls.flush().await?;
            let _ = tls.shutdown().await;
            return Ok(());
        }

        let target_stream = match tokio::net::TcpStream::connect(target).await {
            Ok(stream) => stream,
            Err(err) => {
                let response = format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\n\r\n{err}",
                    err.to_string().len()
                );
                tls.write_all(response.as_bytes()).await?;
                tls.flush().await?;
                let _ = tls.shutdown().await;
                return Ok(());
            }
        };

        tls.write_all(b"HTTP/1.1 200 Connection established\r\nX-Proxy: marker\r\n\r\n")
            .await?;
        tls.flush().await?;

        let (mut target_reader, mut target_writer) = tokio::io::split(target_stream);
        let (mut tls_reader, mut tls_writer) = tokio::io::split(tls);

        // the tunnel: the bytes are relayed in both directions
        let to_target = tokio::spawn(async move {
            let mut buffer = vec![0u8; 8192];
            loop {
                let read = tls_reader.read(&mut buffer).await?;
                if read == 0 {
                    break;
                }
                target_writer.write_all(&buffer[..read]).await?;
            }
            Ok::<_, std::io::Error>(())
        });

        let to_client = tokio::spawn(async move {
            let mut buffer = vec![0u8; 8192];
            loop {
                let read = target_reader.read(&mut buffer).await?;
                if read == 0 {
                    break;
                }
                tls_writer.write_all(&buffer[..read]).await?;
            }
            Ok::<_, std::io::Error>(())
        });

        let _ = tokio::join!(to_target, to_client);
        return Ok(());
    }

    let body = b"{\"proxied\":true}".to_vec();
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    response.extend_from_slice(b"Content-Type: application/json\r\n");
    response.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    response.extend_from_slice(&body);

    tls.write_all(&response).await?;
    tls.flush().await?;
    // the tls connection is closed the proper way
    let _ = tls.shutdown().await;
    Ok(())
}

/// Handles a request of a TLS origin.
async fn handle_tls_origin(
    stream: tokio::net::TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut tls = acceptor.accept(stream).await.map_err(|err| {
        std::io::Error::other(format!("unable to accept the tls connection: {err}"))
    })?;

    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = tls.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }

    let text = String::from_utf8_lossy(&request).to_string();
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default().to_string();

    let mut headers = Vec::new();
    for header in lines {
        if header.is_empty() {
            break;
        }
        if let Some((key, value)) = header.split_once(':') {
            headers.push((key.to_string(), value.trim().to_string()));
        }
    }

    recorded.lock().unwrap().push(RecordedRequest {
        line: line.clone(),
        headers,
        body: Vec::new(),
    });

    // a redirect to the given host and path
    if let Some(target) = line.split_once(" to=").map(|(_, rest)| rest) {
        let location = target.split_whitespace().next().unwrap_or("/");
        let mut response = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 302 Found\r\n");
        response.extend_from_slice(format!("Location: {location}\r\n").as_bytes());
        response.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        tls.write_all(&response).await?;
        tls.flush().await?;
        let _ = tls.shutdown().await;
        return Ok(());
    }

    // a response with a body that is cut in the middle
    if line.contains("/truncated") {
        let mut response = Vec::new();
        response.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        response.extend_from_slice(b"Content-Type: text/plain\r\n");
        response.extend_from_slice(b"Content-Length: 100\r\n\r\n");
        response.extend_from_slice(b"short");
        tls.write_all(&response).await?;
        tls.flush().await?;
        // the connection is closed without a tls close notification
        return Ok(());
    }

    let body = b"forbidden".to_vec();
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 403 Forbidden\r\n");
    response.extend_from_slice(b"Content-Type: text/plain\r\n");
    response.extend_from_slice(b"X-Origin: marker\r\n");
    response.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    response.extend_from_slice(&body);

    tls.write_all(&response).await?;
    tls.flush().await?;

    if line.contains("/abrupt") {
        // the connection is closed without a tls close notification
        return Ok(());
    }

    let _ = tls.shutdown().await;
    Ok(())
}

pub fn run_x8(arguments: &[&str]) -> Output {
    run_x8_with_env(arguments, &[])
}

/// Runs x8 with the given environment variables.
pub fn run_x8_with_env(arguments: &[&str], environment: &[(&str, &str)]) -> Output {
    let executable = env!("CARGO_BIN_EXE_x8");
    let mut command = Command::new(executable);
    command.args(arguments);
    for variable in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "REQUEST_METHOD",
    ] {
        command.env_remove(variable);
    }
    for (name, value) in environment {
        command.env(name, value);
    }

    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run x8");

    let mut stdout = child.stdout.take().expect("the stdout of x8");
    let mut stderr = child.stderr.take().expect("the stderr of x8");

    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        stdout.read_to_end(&mut buffer).ok();
        buffer
    });
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        stderr.read_to_end(&mut buffer).ok();
        buffer
    });

    // the process is watched: a hang has to fail the test
    let deadline = Instant::now() + TEST_DEADLINE;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    panic!("x8 did not finish within the deadline of the test");
                }

                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("unable to wait for x8: {err}"),
        }
    };

    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();

    Output {
        status,
        stdout,
        stderr,
    }
}
