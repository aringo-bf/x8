- [User Interface](#user-interface)
- [Command line arguments](#command-line-arguments)
    - [http request from file](#http-request-from-file)
    - [http request from command-line arguments](#http-request-from-command-line-arguments-conflicts-with---request)
    - [Parameters](#parameters)
    - [Behavior](#behavior)
    - [Concurrency](#concurrency)
    - [Output](#output)


## User Interface

Usually, the tool's output looks like this:

![img](https://sh1yo.art/images/si9kh81QRe4PF9JF7g-4D0jGJ0ZAeDAW)

## Command line arguments

### http request from file

```
-r --request <filename>
```

This option specifies the file containing the raw HTTP request.

When using a request file, the tool adds the `Accept: */*` and the `Accept-Encoding: gzip` default headers, but it does not add a default `User-Agent`. The `Accept-Encoding` header is not added when the request already has a `Range` header.

At present, the URL is created directly from the Host header, so it is not possible to set an arbitrary Host header from within a request file. If you want to set a different Host header, see the `-H` option in the [HTTP Request from Command Line Arguments](#http-request-from-command-line-arguments) category.

```
--proto <http/https>
```

This argument is additional and required when using the `--request` option.

Specify either `http` or `https`.

```
--split-by <value>
```

This option specifies how to split the request file. By default, the `.lines()` method is used, which treats `\r`, `\n`, and `\r\n` as line separators.

For example, to split only by `\n`, use `--split-by '\n'`.

### http request from command-line arguments [conflicts with -\-request]

```
-u --url <values>
```

This option specifies the target URL. Multiple URLs can be provided using `-u https://example.com https://4rt.one`, or by using a filename: `-u targets.txt`.

To specify an injection point, use `%s`. For example, `-u https://4rt.one?a=b` is equivalent to `-u https://4rt.one/?a=b&%s`.

Supported variables include {{random}}. For instance, `-u https://4rt.one/?something={{random}}` will cause the something parameter to take on new values for every request.

```
-X --method <values>
```

This option specifies the request method.

An example with multiple values: `-X GET POST`

```
-b --body <value>
```

This option specifies the request body.

To specify an injection point, use `%s`. For example, `-b '{"some":"value"}'` is equivalent to `-b '{"some":"value", %s}'`.

Supported variables include `{{random}}`.

```
-H <values>
```

This option specifies the request headers.

For example, `-H "User-Agent: Mozilla" "X-Something: awesome"`.

You can overwrite the default Host header as well.

**NOTE**: Overwriting the `Host` header works properly only with `HTTP/1.1` because there is no `Host` header for `HTTP/2`. Instead, for `HTTP/2`, there is a special `:authority` header, but the tool currently cannot change special `HTTP/2` headers.

**NOTE**: For `HTTP/1.1`, request header names are lowercased and the first letter of each hyphen-separated part is uppercased, matching the previous transport. For `HTTP/2`, every header name is lowercased as required by the protocol.

```
--http <1.1/2>
```

This option forces the use of a specific HTTP version. You can specify either `1.1` or `2`.

For example, `--http 1.1` will force the use of `HTTP/1.1`, while `--http 2` will force the use of `HTTP/2`.

**NOTE**: `--http 2` uses prior knowledge (h2c) on cleartext connections. An HTTP forward proxy speaks `HTTP/1.1` only, so the tool reports an error instead of silently sending a different protocol. A socks proxy establishes a tunnel, so the h2c request is sent through it.

### Parameters

The tool's primary purpose is to handle a wide range of situations. To accomplish this, several options have been added that provide precise control over how and where parameters are inserted.

To insert parameters into specific locations, use the `%s` variable.

```
-P --param-template <value>
```

Here, `%k` represents the key, and `%v` represents the value.

For standard GET requests, the parameter template is typically `%k=%v`.

Default values are `%k=%v` for URL-encoded data, `"%k":%v` for JSON, and `%k=%v` for header values.

Examples:

- To search for specific object fields: `-P user[%k]=%v`
- To search for json array values: `-P "%k"`, with `--body '{"arr":[%s]}' --joiner ', '`


```
-j --joiner <value>
```

This argument determines how to join parameters together. For ordinary GET requests, it's `&`.

Default values: for urlencoded `&`, for JSON `,`, for header values `; `

- Custom made XML discovery format: `--body "<root>%s</root>" --joiner "\n" --param-template "<%k>%v</%k>"`


```
-t --data-type <json/urlencoded>
```

Sometimes you need to tell the tool the data type.

For example, when the body isn't provided with the `POST` method. By default, **urlencoded** format will be used. You can change this behavior with `-t json`

```
--encode
```
In some contexts, you may need to encode special characters. `&` becomes `%26`

List of characters to encode: **["`<>&#;/=%]**

For example, when you find an app that forwards a specific parameter to the backend: `-u 'https://4rt.one/v?uid=00000%26%s' --encode`

`https://4rt.one/v?uid=<value>%26param%3dvalue` -> makes request to -> `http://internal/secret?uid=<value>&param=value`

```
--custom-parameters <values> --custom-values <values>
```

Some parameters can often have non-random values like `debug=1`. The tool automatically checks for these cases, but you can overwrite the default values.

Default values:

`--custom-parameters admin bot captcha debug disable encryption env show sso test waf`

`--custom-values 1 0 false off null true yes no`

*Usually, adding an additional custom parameter is free, while adding a custom value costs 1 request per value.*

```
--disable-custom-parameters
```

Disables checking for custom parameters by default.

```
-m --max <uint>
```

Determines how many parameters to send in every request.

By default: for query parameters, it starts with 128 and tries to increase up to 256. With v4.2.0, the logic was improved and the value may even be less than 128. For headers and header values, the default is 64. For the body, the default is 512.

### Behavior

```
--headers
```

Search for headers. By default, the tool sends 64 headers per requests, but this can be configured with the `-m` option.

The parameters are injected into the header names by default. When a header value holds the `%s` variable, for example `-H "X-Example: prefix %s"`, the parameters are injected into that header value instead, and the `-P` template applies to it.

**Note**: You may encounter all the limitations described in `-H` from [HTTP Request From Command-Line Arguments](#http-request-from-command-line-arguments) section.

```
--invert
```

Sometimes you may need to send parameters via the body with the `GET` method or via query with the `POST` method. By default, parameters are sent within the request body only with the `PUT` and `POST` methods, but it can be overwritten with the `--invert` option.

```
--recursion-depth <uint> [default: 1]
```

Checks the same list of parameters over and over, adding found parameters every run.

*Only parameters that don't change the page's code are added to the next run.*

```
--reflected-only
```

Search only for reflected parameters to reduce the amount of sent requests.

```
--strict
```

Do not report parameters that change the same part of the page. This helps to get rid of mass false positives, such as when all the parameters containing `admin` cause page differences. Note that this can lead to a few false negatives as well. In the future, this option will be replaced with a bit better logic.

### Concurrency

Implemented using async/awaits.

```
-W --workers <uint> [default: 1]
```

This specifies the number of concurrent URL checks.

`-W 0` -- checks all URLs in parallel.

```
--one-worker-per-host
```

This option only checks URLs with different hosts in parallel.

**Note**: This option does not increase the number of workers if there are fewer workers than hosts. You can use `-W 0` for one **worker** per **host**.

```
-c --concurrency <uint> [default: 1]
```

This specifies the number of concurrent jobs for each worker.

### Output

```
-v --verbose <0/1/2> [default: 1]
```

This option determines how much information to print to the console.

The output also depends on the number of parallel URL checks.

- 0 --- prints only the initial configuration, URL configuration, and their found parameters. The progress bar remains but can be disabled with `--disable-progress-bar`.
- 1 --- 0 + prints every discovered parameter's kind if only one URL is being checked in parallel.
- 2 --- 0 + prints every discovered parameter's kind always.

```
-o --output <filename>
```

This option specifies the file where the final output is written.

By default, the file overwrites unless `--append` is provided.

The file is dynamically populated unless the JSON output is used.

```
-O --output-format <standart/json/url/request>
```

This option specifies the output format for the final message about found parameters.

If `--output` is defined, the same message is printed to the file.

**standart**: `<METHOD> <URL> % <PARAMETERS devided by ', '>`

**json**:
```json
[
  {
    "method": "<method>",
    "url": "<url>",
    "status": <status code>,
    "size": <initial page size>,
    "found_params": [
      {
        "name": "<parameter name>",
        "value": "<null or parameter value>",
        "diffs": "<empty or diffs>",
        "status": <status code with this parameter>,
        "size": <page size with this parameter>,
        "reason_kind": "<explained below>"
      }
    ],
    "injection_place": "<where the injection point is -- Path, Body, Headers, HeaderValue>"
  }
]
```

reason_kind can take on 4 values:

- Code --- the parameter changes the page's code.
- Text --- the parameter changes the page's body or headers.
- Reflected --- the parameter reflects on the page different amount of times (compared to non-existing parameters).
- NotReflected --- the parameter causes other parameters to reflect different amount of times.

**url**: `<url>?<parameters devided by '&' with random or specific values>`

**request**: The http request with parameters. Parameter values can be either random or specific like 'true'.

```
--remove-empty
```

This option excludes entries without found parameters from the output file.

## Transport notes

- The request target is sent verbatim for direct connections and in absolute form through a plain HTTP forward proxy. Dot segments, duplicate slashes, percent-escape case, and literal spaces are preserved; URL fragments are never sent.
- A user issued `CONNECT` request uses the authority form (`host:port`), as the previous transport did.
- The proxy of a request is decided once: an explicitly given proxy (`-x`, `-B`, the replayed proxy) always wins, the environment is used otherwise. The environment rules of the previous transport are kept: the `no_proxy`/`NO_PROXY` list matches host names, address literals and networks (`127.0.0.0/8`), and the uppercase `HTTP_PROXY` is ignored in a CGI environment (`REQUEST_METHOD` is set). The uppercase names have the priority over the lowercase ones, and a value that cannot be used as a proxy is discarded, so the next candidate is used. Only the `http`, `https` and `socks` schemes are usable, the value is trimmed and its authority has to be a host. The bypass list matches the effective port of the request, so `NO_PROXY=localhost:80` excludes `http://localhost:80` as well. The decision is the only one that counts: the transport does not apply the environment's bypass list on its own, so the proxy and the request target always agree.
- The certificate of a proxy is not verified, the same way the certificate of the origin is not verified. A proxy with a self signed certificate is accepted.
- Redirects are followed only to HTTP and HTTPS. A location that is not a valid utf-8 string is not followed. The tenth redirect response is the last one that is accepted.
- Every attempt of a request shares one deadline, so a chain of redirects cannot grant a new timeout to every hop. The body of an accepted redirect is not needed: it is terminated as soon as the headers are received, and the next hop starts right away.
- The raw path of the request is preserved: the redirect resolution, the cookie scope and the default cookie path use the very same bytes that are sent to the server. The tabs, the newlines and the backslashes of the special schemes are normalized the way the standard url parser does it, the dot segments and the escapes are not.
- The credentials (`Authorization`, `Cookie`) are kept only within the same origin. The scheme and the effective port are a part of the origin, so a redirect from `https://host` to `http://host` drops them.
- A redirect is followed only when the response is a redirect (`301`, `302`, `303`, `307`, `308`) and its location is a valid http or https url. The body of a response that is not followed is not terminated.
- The interim responses (`100 Continue`, `103 Early Hints`) and the headers of a proxy's `CONNECT` response are not a part of the response of the origin.
- The default is HTTP/1.1 on cleartext and HTTP/2 negotiation over TLS. `--http 1.1` and `--http 2` force the corresponding version. `--http 2` uses prior knowledge (h2c) on cleartext connections and is refused when an HTTP forward proxy is used.
- A `HEAD` request that carries a body sends it and expects no response body. The connection is reused, the way it is for any other request.
- A response that ends with an abrupt close of the TLS connection is kept when it was complete. A truncated response is still reported as an error.
- The status line of a response does not need a reason phrase: `HTTP/1.1 302` is a valid one.
- For request-file scans, the implicit `Accept-Encoding: gzip` default is omitted when the request already has a `Range` header.
- `--disable-trustdns` remains accepted for compatibility. The bundled transport uses the platform resolver, so the flag has no effect.
- Gzip response bodies are decoded. Only the exact `gzip` value of the `Content-Encoding` header is decoded, the same way the previous transport did it, and the `Content-Encoding` and `Content-Length` headers are removed from the displayed/stored response headers when the decoding happens.
- A response that applies gzip as a transfer coding (`Transfer-Encoding: gzip`) is not supported by the bundled transport and is reported as an unsupported encoding.
- A response without a status line is an HTTP/0.9 one: it is reported as `HTTP/0.9 200`. The trailers of a chunked response are not a part of the response headers. A header value that is not a visible ascii one is not printed. An obsolete folded response header is accepted, while the previous transport rejected the whole response.
- The bundled libcurl/rustls stack does not reproduce the previous fork's edited cipher list, so the TLS ClientHello and fingerprint differ.
- The native library is the vendored one of `vendor/curl-sys`, which carries the fix of CVE-2026-92392 (an HTTP/2 upload use-after-free). A crate that is installed from the registry links the published `curl-sys` instead, so it needs the same fix: see `vendor/curl-sys/VENDORED.md`.
- The `x8` library changed its public types (`CurlClient`, `TransferPlan`, `RawResponse`), so the release that ships this transport is a major one.
- The cookies of a response are stored only when their domain matches the origin of the response: a response of `127.0.0.1` cannot change a cookie of `localhost`. The address literals are matched exactly, and the subdomains of a domain name are matched at the label boundary. The domain of a cookie is canonicalized with the same rules as the host, so an internationalized domain matches its punycode form.
- The cookies of a complete response header block are recorded as soon as the headers of the origin arrive, so they are kept even when the body of the response could not be read and the attempt timed out. Every hop of a redirect builds its own cookie from its own scope, and the learned cookie replaces the explicit one on the redirect hops.
