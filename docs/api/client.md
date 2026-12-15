# Client API

The `httpx.zig` client provides a high-level HTTP client for making requests over HTTP/1.0, HTTP/1.1, HTTP/2, and HTTP/3. Plain HTTPS/1.1 uses `std.crypto.tls` for TLS 1.2/1.3. Explicit HTTP/2 requests and mutual TLS use the native TLS 1.3 client built on `std.crypto` primitives (AES-GCM, ChaCha20-Poly1305, X25519, HKDF, SHA-256/384/512), including ALPN negotiation. HTTP/3 runs over QUIC with its own TLS 1.3 handshake.

## Protocol Support

| Protocol | Status | Transport | Notes |
|----------|--------|-----------|-------|
| HTTP/1.0 | Full | TCP | Legacy support |
| HTTP/1.1 | Full | TCP/TLS | Default protocol |
| HTTP/2 | Client Runtime + Primitives | TCP/TLS | High-level client request execution path plus full framing/HPACK/stream primitives |
| HTTP/3 | Reliable paths | QUIC/UDP | High-level client runtime over QUIC/TLS 1.3 with ALPN `h3`, QPACK dynamic tables, loss recovery, NewReno congestion control, 0-RTT resumption, Retry/version negotiation, key updates, and concurrent multiplexing via `Client.batch` |

HTTP/3 runtime mode performs a QUIC TLS 1.3 handshake and verifies the server certificate. Loopback integration is covered, including dynamic QPACK and response trailers. QUIC loss recovery, NewReno congestion control, Retry/version negotiation, key updates, and concurrent multiplexing via `Client.batch` are active; `Client.request` pools connections for sequential reuse.

The protocol module provides HTTP/2 and HTTP/3 building blocks (HPACK/QPACK, framing, and transport primitives). See [Protocol API](protocol.md) for details.

## Proxy Modes

`httpx.zig` supports HTTP CONNECT and the SOCKS4/SOCKS5 proxy families:

| Kind | Behavior | DNS resolution |
|------|----------|----------------|
| `http` | HTTP CONNECT tunnel | Proxy resolves the target host |
| `socks5` | SOCKS5 | Client resolves the target host |
| `socks5h` | SOCKS5 with remote host resolution | Proxy resolves the hostname |
| `socks4` | SOCKS4, IPv4 destinations only | Client resolves the target host |
| `socks4a` | SOCKS4a with hostnames forwarded unresolved | Proxy resolves the hostname |

Use `socks5h` when you want to avoid local DNS lookups or when the proxy has access to names that are not visible on the client network. `https://` proxy URLs are rejected, and HTTP/3 requests cannot use a proxy (`Http3ProxyUnsupported`).

## Client

The `Client` struct is the main entry point for making requests. It manages connection pooling, DNS caching, and retries.

### Initialization

```zig
const std = @import("std");
const httpx = @import("httpx");

var gpa: std.heap.DebugAllocator(.{}) = .init;
defer _ = gpa.deinit();
const allocator = gpa.allocator();
const io = std.Io.Threaded.global_single_threaded.io();

// Initialize with default configuration (returns Client by value)
var client = httpx.Client.init(allocator, io, .{});
defer client.deinit();

// Initialize with custom configuration instead
var custom_client = httpx.Client.init(allocator, io, .{
    .httpVersion = .auto, // or .http10, .http11, .http2, .http3
    .timeoutMs = 10_000,
    .followRedirects = true,
});
defer custom_client.deinit();

// Requests use the initialized client and its allocator/I/O context.
var response = try custom_client.get("https://api.example.com/users", .{});
defer response.deinit();

var post_res = try custom_client.post("https://api.example.com/users", .{
    .json = .{ .name = "Alice", .role = "developer" },
});
defer post_res.deinit();
```

The client configuration is an inline `.{}` literal passed to `Client.init`.
There is no exported configuration type to import; every field is documented
below and omitted fields use production-safe defaults:

```zig
const io = std.Io.Threaded.global_single_threaded.io();
var client = httpx.Client.init(allocator, io, .{
    .timeoutMs = 10_000,
    .followRedirects = true,
    .maxRedirects = 5,
    .maxRetries = 3,
    .retryMs = 500,
    .retryStatusCodes = &.{ 502, 503, 504 },
    .httpVersion = .http2,
    .pool = .{ .maxConnections = 64, .maxPerHost = 16 },
    .proxy = null,
});
defer client.deinit();

// Explicit client environment configuration using httpx.env utils:
// Applications selectively read terminal/process variables or .env files and pass them into .{}
var client_with_env = httpx.Client.init(allocator, io, .{
    .proxy = httpx.env.get("HTTPS_PROXY") orelse httpx.env.get("HTTP_PROXY"),
    .timeoutMs = httpx.env.getInt(u64, "REQUEST_TIMEOUT_MS") orelse 10_000,
    .maxRetries = httpx.env.getInt(u32, "MAX_RETRIES") orelse 3,
});
defer client_with_env.deinit();

// Explicit .env file loading:
var envStore = try httpx.env.loadFile(allocator, ".env");
defer envStore.deinit();
const apiKey = envStore.get("MY_API_KEY");
```

### Configuration Fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `timeoutMs` | `?u64` | `null` | Default request timeout in milliseconds. |
| `followRedirects` | `bool` | `true` | Whether to automatically follow redirects. |
| `maxRedirects` | `u8` | `10` | Maximum redirects to follow per request. |
| `maxRetries` | `u32` | `0` | Retry attempts for failed requests (`0` = disabled; maximum `100`). |
| `retryMs` | `u64` | `1000` | Initial exponential-backoff delay in milliseconds; each scheduled delay is capped at 60 seconds. |
| `retryStatusCodes` | `[]const u16` | `&.{ 502, 503, 504 }` | Status codes that trigger a retry. |
| `retryUnsafeMethods` | `bool` | `false` | Also retry POST, PATCH, and CONNECT; leave false unless the server deduplicates. |
| `earlyData` | `EarlyDataOptions` | `{}` | Default 0-RTT early-data settings. |
| `httpVersion` | `?HttpVersion` | `null` | Preferred HTTP version (`.auto`, `.http10`, `.http11`, `.http2`, `.http3`). |
| `http10` | `bool` | `true` | Fast toggle to enable HTTP/1.0 protocol. |
| `http11` | `bool` | `true` | Fast toggle to enable HTTP/1.1 protocol. |
| `http2` | `bool` | `false` | Fast toggle to use HTTP/2 as default protocol. |
| `http3` | `bool` | `false` | Fast toggle to use HTTP/3 as default protocol. |
| `protocols` | `Protocols` | `{}` | Protocol engine tuning. `protocols.http3.quic` exposes QUIC idle timeout, flow-control windows, stream limits, UDP payload, version, Retry, and role. |
| `pool` | `PoolConfig` | `{}` | Connection pool limits (`maxConnections`, `maxPerHost`, `idleMs`, `maxParkedMs`). |
| `dnsCache` | `DnsCacheOptions` | `{}` | DNS cache settings (`enable`, `ttlMs`, `negativeTtlMs`, `maxEntries`). |
| `tls` | `?TlsOptions` | `null` | Default TLS overrides for `https://`; null uses system trust verification. |
| `proxy` | `?[]const u8` | `null` | Default proxy URL (`http://`, `socks5://`, `socks5h://`, `socks4://`, `socks4a://`). |
| `maxResponseSize` | `?usize` | `null` | Default maximum response body size. |
| `allowLfLineEndings` | `bool` | `false` | Accept bare LF line endings from non-compliant peers. |
| `eventCallback` | `?ClientEventCallback` | `null` | Application callback for client events (silent by default). |

If you do not set a field, the implicit default value is used. `.{}` is the safe default.

Retries are limited to connection, DNS, timeout, read, and write failures and
the configured response statuses. Invalid URLs, certificate failures, and
protocol errors are returned immediately. Delays grow exponentially from
`retryMs`, up to 60 seconds, and are checked for cancellation every 25 ms.
For retryable responses, valid `Retry-After` delta-seconds and HTTP-date
values take precedence over the exponential delay, subject to the same cap.
HTTP-date parsing accepts IMF-fixdate, obsolete RFC 850 dates, and asctime
dates. RFC 850 two-digit years use the HTTP 50-year interpretation rule.
Retries are restricted to idempotent methods unless `retryUnsafeMethods` is
enabled. A streamed `BodySource` is replayed only when it supplies a working
reset callback; otherwise the first response or transport error is returned
without retrying. This applies even when retrying an unsafe method is enabled.

The same retry settings can be overridden for one buffered or streaming
request. Omitted fields and typed `null` values inherit the client setting;
request values replace the corresponding setting:

```zig
var res = try client.get(url, .{
    .maxRetries = 2,
    .retryMs = 250,
    .retryStatusCodes = &.{ 502, 503 },
});
defer res.deinit();
```

Per-request `maxRetries` is limited to 100. Streaming requests retry only
before returning the response stream; failures while the caller reads an
already returned stream cannot be replayed.
Values above the retry limit fail with `error.InvalidRequestOptions` before
opening a connection.

HTTPS requests verify the server certificate against system trust roots by
default, including when `tls` is omitted or null. TLS truncation is rejected
unless explicitly enabled with `TlsOptions.allowTruncation`; set
`verify = .none` only for controlled testing or development.

### Timeouts

The client uses a single uniform timeout model. The client configuration's
`timeoutMs` sets the default deadline applied to requests; per-request
`timeoutMs` overrides it for that request.

```zig
const io = std.Io.Threaded.global_single_threaded.io();
var client = httpx.Client.init(allocator, io, .{
    .timeoutMs = 10_000,
});
defer client.deinit();

var res = try client.get("https://example.com/slow", .{ .timeoutMs = 2_000 });
defer res.deinit();
```

### Client Initialization

| Function | Description |
|----------|-------------|
| `Client.init(allocator, io, config)` | Initialize client with allocator, io, and configuration (or `.{}` for defaults). |

### Operation Options

Every operation takes the URL first and an operation-options struct second. Use
`.{}` for defaults. The same options work across methods:

```zig
// Simple GET
var res = try client.get("https://api.example.com/data", .{});
defer res.deinit();

// POST with strongly typed Zig struct (automatically serialized via std.json)
const CreateUser = struct { name: []const u8, email: []const u8 };
const User = struct { id: u64, name: []const u8, email: []const u8 };

var res2 = try client.post("https://api.example.com/users", .{
    .headers = &.{.{ .name = "Authorization", .value = "Bearer secret_token" }},
    .json = .{ .name = "Example User", .email = "user@example.com" },
});
defer res2.deinit();

// Strongly typed response deserialization:
const user = try res2.json(User);
std.debug.print("User created: id={d} name={s}\n", .{ user.id, user.name });

// Managed lifecycle deserialization with explicit allocator:
const parsed = try res2.jsonAlloc(User, allocator);
defer parsed.deinit();
```

### Response Methods

| Method | Description |
|--------|-------------|
| `json(comptime T: type) !T` | Parses response body as JSON into type `T` using the response's allocator. |
| `jsonAlloc(comptime T: type, allocator: Allocator) !std.json.Parsed(T)` | Parses response body as JSON with explicit allocator and managed lifecycle. |
| `bytes() []const u8` | Returns response body as a raw byte slice. |
| `text() []const u8` | Returns response body as a UTF-8 text string. |
| `writeTo(writer: anytype) !void` | Writes the buffered body bytes to any writer (file, stdout, buffer). |
| `header(name: []const u8) ?[]const u8` | Case-insensitive header lookup. |
| `status u16` | Returns HTTP status code integer. |
| `isSuccess() bool` | Returns true if status code is in 200..299 range. |
| `isRedirect() bool` | Returns true if status code is in 300..399 range. |
| `isInformational() bool` | Returns true if status code is in 100..199 range. |

### Methods

All methods are URL-first (`url`, then options):

| Method | Description |
|--------|-------------|
| `get(url, options)` | HTTP GET request |
| `post(url, options)` | HTTP POST request (accepts `.body`, `.json`, `.form`) |
| `put(url, options)` | HTTP PUT request |
| `delete(url, options)` | HTTP DELETE request |
| `patch(url, options)` | HTTP PATCH request |
| `head(url, options)` | HTTP HEAD request |
| `options(url, options)` | HTTP OPTIONS request |
| `request(url, options)` | Generic request (method set via `options.method`) |
| `requestStream(url, options)` | Streaming request returning `ResponseStream` (incremental on HTTP/1.1) |
| `batch(requests, options)` | Execute multiple requests, multiplexing same-origin HTTP/2 or HTTP/3 when no retry attempts are enabled |
| `builder(method, url)` | Start a fluent `RequestBuilder` for chained request construction |
| `download(url, options)` | Streaming file download with resume/verify (destination via `options.path`) |
| `lookupFileInfo(url, options)` | Remote metadata without body download |
| `updateFile(url, options)` | Atomic file update with rollback (target via `options.path`) |
| `graphql(url, query, variables, options)` | GraphQL request |
| `client.document.fetch(url, options)` | Fetch and auto-detect a document |
| `client.html.fetch(url, options)` | Fetch and parse an HTML document |
| `client.xml.fetch(url, options)` | Fetch and parse an XML document |
| `client.feed.fetch(url, options)` | Fetch and parse an RSS, Atom, or JSON feed |
| `client.robots.fetch(url, options)` | Fetch and parse a `Robots` document |
| `client.sitemap.fetch(url, options)` | Fetch and parse a `Sitemap` document |
| `resolve(host, options)` / `resolveUrl(url, options)` | DNS resolution (port via `options.port`) |
| `isOnline(options)` | Boolean TCP reachability check; reuses the client's `io` |
| `checkConnectivity(options)` | Detailed `ConnectivityResult` for the documented default endpoints |
| `checkHosts(hosts, options)` | Detailed check for textual IP endpoints such as `"10.0.0.5:443"` |
| `close()` | Purge the connection pool |
| `reset()` | Close + clear DNS cache |

Request option names are checked at compile time; misspelled top-level options
are compile errors. Put custom names in `.headers` or `.query` maps.
`graphql` forwards supported transport, cancellation, redirect, response-size,
and retry options while retaining its generated JSON body and default JSON
headers unless caller headers replace them. The fluent builder exposes
`maxRetries`, `retryMs`, `retryStatusCodes`, and `retryUnsafeMethods` setters;
omitted builder retry values inherit the client configuration.

`Client.batch` accepts protocol selection (`httpVersion`, `http10`, `http11`,
`http2`, or `http3`), TLS settings, and the four retry policy options. Each
`BatchRequest` contains its method, URL, optional body, headers, and optional
per-request TLS settings. Batch-level TLS fields override only the specified
client defaults; omitted or null fields inherit. A per-request TLS value
selects that request's TLS policy. Requests with a TLS policy that differs
from the batch policy use the regular request path; compatible same-origin
HTTP/2 or HTTP/3 requests can be multiplexed when retries are disabled. Batches
with retries enabled use the regular per-request path so each result honors
the retry and replay rules.

### Cookie Jar API

The standalone `httpx.client.jar` keeps cookies across requests
(domain-filtered per RFC 6265). Per-request cookies use the `cookie` option.

| Method | Description |
|--------|-------------|
| `jar.init(allocator, io, .{})` / `deinit()` | Lifecycle |
| `setFromHeader(setCookie, host)` | Store a `Set-Cookie` value |
| `cookieHeader(host, path, secure, buf)` | Render the `Cookie` header (`secure` gates `Secure` cookies) |
| `purgeExpired()` | Drop expired cookies |

### Quick Examples

```zig
const std = @import("std");
const httpx = @import("httpx");

const io = std.Io.Threaded.global_single_threaded.io();
var client = httpx.Client.init(allocator, io, .{});
defer client.deinit();

// Simple GET
var response = try client.get("https://api.example.com/users", .{});
defer response.deinit();
std.debug.print("Status: {d}\n", .{response.status});
std.debug.print("Body: {s}\n", .{response.text()});

// POST with JSON
var json_response = try client.post("https://api.example.com/users", .{
    .json = "{\"name\": \"John\", \"email\": \"john@example.com\"}",
});
defer json_response.deinit();

// POST with typed struct
const User = struct { name: []const u8, role: []const u8 };
var typed_res = try client.post("https://api.example.com/users", .{
    .json = User{ .name = "John", .role = "engineer" },
});
defer typed_res.deinit();

// Custom headers
var auth_response = try client.get("https://api.example.com/protected", .{
    .headers = &.{
        .{ .name = "Authorization", .value = "Bearer token123" },
        .{ .name = "X-Custom-Header", .value = "value" },
    },
});
defer auth_response.deinit();

// Built-in auth helpers
var bearer_response = try client.get("https://api.example.com/protected", .{
    .bearerAuth = "token123",
});
defer bearer_response.deinit();

// With timeout
var timeout_response = try client.get("https://slow-api.com/data", .{
    .timeoutMs = 30000, // 30 seconds
});
defer timeout_response.deinit();
```

### Client Usage Recipes

For complete copy/paste demos, see these example pages:

- [Simple Get](/examples/simple-get)
- [Simple Get Deserialize](/examples/simple-get-deserialize)
- [JSON API](/examples/json-api-example) - typed `.json` bodies, `Response.json(r)`, server `ctx.json(r)` + `ctx.json(value)`
- [Post JSON](/examples/post-json)
- [Custom Headers](/examples/custom-headers)
- [Concurrent Requests](/examples/concurrent-demo)
- [Connection Pool](/examples/connection-pool)
- [Cookies](/examples/cookie-server)
- [HTTP Auth Helpers](/examples/http-auth-helpers)
- [Simplified API Aliases](/examples/simplified-api-aliases)

### Per-request options

Per-request overrides are passed as fields of the options literal on each
client operation. Zig infers the literal's type from the method. Unset
optional fields fall back to client-level defaults.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `method` | `?Method` | `null` | Explicit method for generic `request` (verb helpers supply their own). |
| `headers` | `[]const Header` | `&.{}` | Additional headers (`{ .name, .value }` pairs). |
| `query` | `[]const Header` | `&.{}` | Percent-encoded query params appended to the URL. |
| `body` | `[]const u8` or `httpx.BodySource` | `null` | Raw request body, or a streaming body source. |
| `json` | any serializable value | `null` | JSON body (sets Content-Type); field names are the exact Zig names. |
| `form` | `?[]const u8` | `null` | Pre-encoded `application/x-www-form-urlencoded` body. |
| `text` | `?[]const u8` | `null` | Plain-text body. |
| `contentType` | `?[]const u8` | `null` | Explicit Content-Type override. |
| `multipart` | inline `.{}` | `null` | `multipart/form-data` body (`.fields`/`.files`/`.file`/`.parts`). |
| `basicAuth` | `?[]const u8` | `null` | `"user:pass"` encoded as `Authorization: Basic ...`. |
| `bearerAuth` | `?[]const u8` | `null` | Sets `Authorization: Bearer <token>`. |
| `cookie` | `?[]const u8` | `null` | Cookie header value for this request. |
| `timeoutMs` | `?u64` | `null` | Request-specific timeout override. |
| `maxResponseSize` | `?usize` | `null` | Request-specific max response body size. |
| `followRedirects` | `?bool` | `null` | Override client redirect setting. |
| `maxRedirects` | `?u8` | `null` | Override client max-redirect limit. |
| `allowLfLineEndings` | `?bool` | `null` | Accept bare LF line endings in the response. |
| `httpVersion` | `?HttpVersion` | `null` | Force a request over a specific protocol runtime. |
| `http10` / `http11` / `http2` / `http3` | `?bool` | `null` | Per-request protocol toggles. |
| `tls` | `?TlsOptions` | `null` | Per-request TLS overrides; null inherits the client default or system trust. |
| `proxy` | `?[]const u8` | `null` | Per-request proxy URL override. |
| `earlyData` | inline `.{}` | `{}` | Per-request 0-RTT early-data settings (`.enabled`, `.allowUnsafeMethods`). |
| `cancel` | `*const std.atomic.Value(bool)` | `null` | Cooperative cancellation flag. |

For protocol aliases, a non-null per-request flag overrides that flag in the
client configuration. Setting a flag to `false` disables that protocol for
the request and lets the remaining client protocol preferences apply; if no
version is selected, the request uses `.auto`. A non-null `httpVersion` takes
precedence over the aliases, while `null` inherits the client defaults.

Pass request fields directly to the operation:

```zig
var res = try client.get("/users", .{
    .headers = &.{.{ .name = "Accept", .value = "application/json" }},
    .query = &.{.{ .name = "page", .value = "1" }},
    .timeoutMs = 10_000,
    .httpVersion = .http2,
    .followRedirects = true,
});
defer res.deinit();
```

`headers` and `query` take `Header` pairs (`{ .name, .value }`). As a
convenience, a struct literal of named fields is also accepted and its
field names are used verbatim as the header/query names
(`.headers = .{ .acceptEncoding = "gzip" }`).

### Multipart File Uploads

Use the `multipart` option to send `multipart/form-data` bodies.
The client assembles the body and sets the `Content-Type` header
(see `examples/multipart.zig`).

```zig
var resp = try client.post("https://example.com/upload", .{
    .multipart = .{
        .fields = .{
            .{ .name = "description", .value = "upload" },
        },
        .files = .{
            .{
                .name = "upload",
                .filename = "data.bin",
                .contentType = "application/octet-stream",
                .data = chunk_slice,
            },
        },
    },
});
defer resp.deinit();
```

> **Windows - buffer limit (issue #26)**
>
> On Windows the Winsock kernel send buffer is typically 8-64 KB. When sending
> large multipart data as a single body, `winsock.send()` may stall.
>
> The client caps individual socket writes, but it currently assembles the full
> multipart body in memory before sending it. Large uploads therefore use memory
> proportional to the encoded body. If an application splits a file across
> requests, it must define the matching server-side reassembly protocol.


## Response

The `Response` struct contains the server's response
(`src/client/requestBuilder.zig`).

```zig
pub const Response = struct {
    allocator: Allocator,
    status: u16,
    version: HttpVersion,
    headers: []Header,
    body: []u8,

    pub fn deinit(self: *Response) void
    pub fn header(self: *const Response, name: []const u8) ?[]const u8
    pub fn text(self: *const Response) []const u8
    pub fn bytes(self: *const Response) []const u8
    pub fn writeTo(self: *const Response, writer: anytype) !void
    pub fn contentType(self: *const Response) []const u8
    pub fn json(self: *const Response, comptime T: type) !T
    pub fn jsonAlloc(self: *const Response, comptime T: type, allocator: Allocator) !std.json.Parsed(T)
    pub fn isInformational(self: *const Response) bool
    pub fn isSuccess(self: *const Response) bool
    pub fn isRedirect(self: *const Response) bool
};
```

### Response Methods

| Method | Description |
|--------|-------------|
| `deinit()` | Free response resources |
| `header(name)` | Get header value by name (case-insensitive) |
| `text()` / `bytes()` | Get response body bytes |
| `writeTo(writer)` | Write the buffered body bytes to any writer |
| `contentType()` | Response Content-Type value |
| `json(T)` | Parse body as JSON into `T` (ignores unknown fields) |
| `jsonAlloc(T, allocator)` | Parse body as JSON, returning `std.json.Parsed(T)` |
| `isInformational()` | Status 100-199 |
| `isSuccess()` | Status 200-299 |
| `isRedirect()` | Status 300-399 |

## Middleware

HTTPX has no client interceptor registry. Cross-cutting request/response
behavior belongs in server middleware (`httpx.middleware.*`) or in small
wrappers around the URL-first client calls. The
`examples/interceptorExample.zig` demo exercises a plain server route plus
a client GET against it.

## Error Handling

```zig
const response = client.get("https://example.com", .{}) catch |err| switch (err) {
    error.ConnectionRefused => {
        std.debug.print("Server not available\n", .{});
        return;
    },
    error.Timeout => {
        std.debug.print("Request timed out\n", .{});
        return;
    },
    error.TlsError => {
        std.debug.print("TLS handshake failed\n", .{});
        return;
    },
    else => return err,
};
```

## Request Methods

Use request methods on an initialized client:

```zig
var a = try client.get("https://example.com", .{});
defer a.deinit();

var b = try client.post("https://example.com/items", .{ .json = "{\"name\":\"demo\"}",
});
defer b.deinit();

var c = try client.delete("https://example.com/items/42", .{});
defer c.deinit();

var d = try client.put("https://example.com/items", .{ .json = "{\"name\":\"updated\"}",
});
defer d.deinit();

var e = try client.patch("https://example.com/items", .{ .json = "{\"name\":\"patched\"}",
});
defer e.deinit();

var f = try client.head("https://example.com/items", .{});
defer f.deinit();

var g = try client.options("https://example.com/items", .{});
defer g.deinit();

var h = try client.request("https://example.com/health", .{
    .method = .GET,
});
defer h.deinit();
```

Client request methods (all URL-first):

| Function | Description |
|----------|-------------|
| `client.get(url, opts)` | HTTP GET |
| `client.post(url, opts)` | HTTP POST |
| `client.put(url, opts)` | HTTP PUT |
| `client.patch(url, opts)` | HTTP PATCH |
| `client.delete(url, opts)` | HTTP DELETE |
| `client.head(url, opts)` | HTTP HEAD |
| `client.options(url, opts)` | HTTP OPTIONS |
| `client.fetch(url, opts)` | Fetch-style convenience operation using the same native request transport |
| `client.request(url, opts)` | General HTTP request (any method via `.method`) |

Use `client.request(url, .{ .method = .TRACE })` or `.CONNECT` for less common
methods; the core verb conveniences cover ordinary request operations.

## See Also

- [Protocol API](protocol.md) - HTTP/2, HTTP/3, HPACK, QPACK
- [Connection Pool](pool.md) - Connection pooling
- [Concurrency](concurrency.md) - Parallel requests
- [Client Guide](/guide/client-basics) - Usage guide
