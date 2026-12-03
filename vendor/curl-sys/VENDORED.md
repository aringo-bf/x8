# Vendored curl-sys

This directory holds a copy of the `curl-sys` 0.4.91 crate, the one that
bundles libcurl 8.22.0, with three changes:

- the upstream fix for **CVE-2026-92392** is applied to the bundled C
  source,
- the rustls backend delivers the plaintext that was received before an
  abrupt close of the connection,
- an upload keeps its method when the "no body" flag is set, so a request
  that carries a body can expect a response without one.

## Why

### The security advisory

libcurl 8.12.0 to 8.22.0 are affected by an HTTP/2 upload use-after-free: an
`RST_STREAM` with the reason `HTTP_1_1_REQUIRED` or `REFUSED_STREAM` that is
received during an upload leads to a use-after-free of the `Curl_easy`
object. The upstream fix is in curl 8.23.0
(https://curl.se/docs/CVE-2026-92392.html).

The registry still serves `curl-sys 0.4.91+curl-8.22.0` as the latest
release, so there is no package with a fixed libcurl yet. The workspace
therefore builds the vendored copy through the `[patch.crates-io]` section of
`Cargo.toml`.

### The abrupt close of a tls connection

A peer that closes the TCP connection without a TLS close notification makes
rustls report an unexpected end of file. The backend of curl reported that
as an error and dropped the plaintext that had been received already, so a
complete response was lost. The backend now delivers the plaintext and
reports the end of the stream: a response that was really truncated is
detected by the protocol layer, which reports the missing bytes.

### The head upload

A request that carries a body expects a response without one when the "no
body" flag is set. The flag used to switch the request method to `HEAD`, so
the body of the request was dropped. The upload keeps its method now, so the
body is sent and the response is not awaited. The connection is reused, the
way it is for any other request.

## The changes

| patch | files |
| --- | --- |
| `patches/CVE-2026-92392.patch` | `curl/lib/multi.c` |
| `patches/rustls-unexpected-eof.patch` | `curl/lib/vtls/rustls.c` |
| `patches/head-upload-without-a-body.patch` | `curl/lib/setopt.c`, `curl/lib/url.c` |

The first one is the upstream commit
`8b0744af5b1b631da5b938ca31c` ("multi: adjust the cleanup order in
multi_done"), adapted to the code of the 8.22.0 tree: the connection filters
are told that the transfer is done after the request has been finalized and
before the connection is detached and returned to the pool, and the pending
handles are scheduled at the very end of the cleanup.

## The release caveat

A `[patch.crates-io]` entry only applies to the workspace it is written in.
The crate that `cargo package` produces depends on the published `curl-sys`,
so an installation from the registry links the vulnerable libcurl 8.22.0
unless the release is built with the same patch.

Before a release is published from the registry, either:

- the patches are applied to the packaged source of `curl-sys`, or
- the release waits for a `curl-sys` release that bundles libcurl 8.23.0 or
  later, and the `[patch.crates-io]` entry is removed.

The Docker images of this repository are built from the workspace, so they
carry the fixed native library.

## The contents

The crate is copied from the registry
(`curl-sys-0.4.91+curl-8.22.0`). Only the files that the build script needs
are kept: `curl/lib`, `curl/include` and `curl/libcurl.pc.in`. The build
script of the crate compiles the library from `curl/lib` and copies the
public headers from `curl/include`.

The licence of the bundled library is kept next to its source:
`curl/COPYING` is the copyright and permission notice of curl and
`curl/LICENSES` holds the notices of the parts of it. A distribution of
the binaries or of the images carries them as well.
