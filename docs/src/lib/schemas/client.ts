/**
 * Verified client configuration, request options, response API, pooling,
 * DNS resolution, cookies, cache, and connectivity schemas derived from
 * src/client/http/core.zig, src/client/http/request.zig,
 * src/client/pool.zig, src/client/cookies.zig,
 * src/client/cache.zig, and src/net/connectivity.zig.
 */

export interface ClientInitConfig {
  /**
   * Default timeout in milliseconds per request when not overridden by request options.
   * @defaultValue null
   * @remarks `?u64`
   * @fumadocsType `?u64`
   */
  timeoutMs?: number | null;
  /**
   * Maximum number of HTTP 3xx redirect hops followed automatically.
   * @defaultValue 10
   * @remarks `u8`
   * @fumadocsType `u8 (0..255)`
   */
  maxRedirects?: number;
  /**
   * Follow HTTP 3xx responses carrying a `Location` header.
   * @defaultValue true
   * @remarks `bool`
   */
  followRedirects?: boolean;
  /**
   * Accept bare LF line endings in peer HTTP/1.x status and header lines.
   * @defaultValue false
   * @remarks `bool`
   */
  allowLfLineEndings?: boolean;
  /**
   * Maximum buffered response body size in bytes; `null` uses the transport limit (64 MiB default).
   * @defaultValue null
   * @remarks `?usize`
   */
  maxResponseSize?: number | null;
  /**
   * Retry attempts for transient transport failures and configured `retryStatusCodes`. Valid range is `0..100`.
   * @defaultValue 0
   * @remarks `u32`
   * @fumadocsType `u32 (0..100)`
   */
  maxRetries?: number;
  /**
   * Base delay in milliseconds before the first retry; grows exponentially up to `60_000` ms.
   * @defaultValue 1000
   * @remarks `u64`
   */
  retryMs?: number;
  /**
   * Response HTTP status codes that trigger automatic retries when `maxRetries > 0`.
   * @defaultValue &.{ 502, 503, 504 }
   * @remarks `[]const u16`
   */
  retryStatusCodes?: number[];
  /**
   * Allow retries on non-idempotent methods (`POST`, `PATCH`, `CONNECT`) when body is replayable.
   * @defaultValue false
   * @remarks `bool`
   */
  retryUnsafeMethods?: boolean;
  /**
   * Explicit HTTP version override. Pass `.auto`, `.http10`, `.http11`, `.http2`, or `.http3`.
   * @defaultValue null
   * @remarks `?HttpVersion`
   * @fumadocsType `?.auto | .http10 | .http11 | .http2 | .http3`
   */
  httpVersion?: 'auto' | 'http10' | 'http11' | 'http2' | 'http3' | null;
  /**
   * Enable HTTP/1.0 negotiation.
   * @defaultValue true
   * @remarks `bool`
   */
  http10?: boolean;
  /**
   * Enable HTTP/1.1 negotiation.
   * @defaultValue true
   * @remarks `bool`
   */
  http11?: boolean;
  /**
   * Enable HTTP/2 (`h2` ALPN over TLS or `h2c` prior knowledge over TCP).
   * @defaultValue false
   * @remarks `bool`
   */
  http2?: boolean;
  /**
   * Enable HTTP/3 over QUIC/UDP.
   * @defaultValue false
   * @remarks `bool`
   */
  http3?: boolean;
  /**
   * Client-wide default TLS verification and identity options for `https://` requests.
   * @defaultValue null
   * @remarks `?TlsOptions`
   * @fumadocsHref #type-table-client.ts-ClientTlsOptions
   */
  tls?: ClientTlsOptions | null;
  /**
   * Default proxy URL (`http://`, `socks4://`, `socks4a://`, `socks5://`, or `socks5h://`).
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  proxy?: string | null;
  /**
   * TLS 1.3 and QUIC 0-RTT early-data replay policy.
   * @defaultValue .{ .enabled = false, .allowUnsafeMethods = false }
   * @remarks `EarlyDataOptions`
   * @fumadocsHref #type-table-client.ts-EarlyDataOptions
   */
  earlyData?: EarlyDataOptions;
  /**
   * Connection pool capacity and eviction bounds.
   * @defaultValue .{ .maxConnections = 256, .maxPerHost = 16, .idleMs = 30_000, .maxParkedMs = 300_000 }
   * @remarks `PoolConfig`
   * @fumadocsHref #type-table-client.ts-PoolConfig
   */
  pool?: PoolConfig;
  /**
   * Positive and negative DNS cache controls.
   * @defaultValue .{ .enable = true, .ttlMs = 60_000, .negativeTtlMs = 5_000, .maxEntries = 1024 }
   * @remarks `DnsCacheOptions`
   * @fumadocsHref #type-table-client.ts-DnsCacheOptions
   */
  dnsCache?: DnsCacheOptions;
  /**
   * Automatic RFC 6265 cookie jar policy and capacity.
   * @defaultValue .{ .enabled = true, .maxCookies = 4096, .domainPolicy = null }
   * @remarks `CookieOptions`
   * @fumadocsHref #type-table-client.ts-CookieOptions
   */
  cookies?: CookieOptions;
  /**
   * RFC 9111 HTTP response caching policy and memory bounds.
   * @defaultValue .{ .enabled = false, .maxEntries = 256, .maxBytes = 16 * 1024 * 1024, .maxBodyBytes = 2 * 1024 * 1024, .shared = false }
   * @remarks `CacheConfig`
   * @fumadocsHref #type-table-client.ts-CacheConfig
   */
  cache?: CacheConfig;
  /**
   * Nested protocol-engine settings (currently `protocols.http3.quic`).
   * @defaultValue .{ .http3 = .{ .quic = .{} } }
   * @remarks `ProtocolsConfig`
   */
  protocols?: { http3?: { quic?: Record<string, unknown> } };
  /**
   * Structured client lifecycle callback invoked synchronously on transport events.
   * @defaultValue null
   * @remarks `?ClientEventCallback`
   */
  eventCallback?: unknown | null;
}

export interface PoolConfig {
  /**
   * Maximum parked idle connections across TCP (HTTP/1.x), HTTP/2, and HTTP/3 combined. `0` disables pooling.
   * @defaultValue 256
   * @remarks `u32`
   */
  maxConnections?: number;
  /**
   * Maximum parked idle connections kept per `(host, port, scheme)` origin.
   * @defaultValue 16
   * @remarks `u16`
   */
  maxPerHost?: number;
  /**
   * Maximum time in milliseconds a connection stays idle in the pool before eviction.
   * @defaultValue 30_000
   * @remarks `i64`
   */
  idleMs?: number;
  /**
   * Maximum total lifetime in milliseconds since creation or first parking before closing.
   * @defaultValue 300_000
   * @remarks `i64`
   */
  maxParkedMs?: number;
}

export interface DnsCacheOptions {
  /**
   * Enable cached hostname lookups with single-flight coalescing.
   * @defaultValue true
   * @remarks `bool`
   */
  enable?: boolean;
  /**
   * Time in milliseconds successful lookups stay valid in the cache.
   * @defaultValue 60_000
   * @remarks `i64`
   */
  ttlMs?: number;
  /**
   * Time in milliseconds failed lookups are cached before re-querying.
   * @defaultValue 5_000
   * @remarks `i64`
   */
  negativeTtlMs?: number;
  /**
   * Maximum cached host entries retained in memory (must be `>= 1`).
   * @defaultValue 1024
   * @remarks `u32`
   */
  maxEntries?: number;
}

export interface CookieOptions {
  /**
   * Enable automatic `Set-Cookie` ingestion and `Cookie` header injection across requests and redirects.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Maximum number of stored cookies in the jar (must be `>= 1`).
   * @defaultValue 4096
   * @remarks `usize`
   */
  maxCookies?: number;
  /**
   * Optional Public Suffix List policy callback validating `Domain` attributes (`?*const fn (requestHost: []const u8, cookieDomain: []const u8) bool`).
   * @defaultValue null
   * @remarks `?*const fn ([]const u8, []const u8) bool`
   */
  domainPolicy?: unknown | null;
}

export interface CacheConfig {
  /**
   * Enable RFC 9111 HTTP response caching for `GET` and `HEAD` requests.
   * @defaultValue false
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Maximum cached responses retained before LRU eviction (must be `>= 1`).
   * @defaultValue 256
   * @remarks `usize`
   */
  maxEntries?: number;
  /**
   * Maximum total memory budget in bytes across cached headers, keys, and bodies.
   * @defaultValue 16 * 1024 * 1024
   * @remarks `usize`
   */
  maxBytes?: number;
  /**
   * Maximum single response body size eligible for caching.
   * @defaultValue 2 * 1024 * 1024
   * @remarks `usize`
   */
  maxBodyBytes?: number;
  /**
   * Treat the cache as a shared cache (disables storing `private` and unvalidated `Authorization` responses; honors `s-maxage`).
   * @defaultValue false
   * @remarks `bool`
   */
  shared?: boolean;
}

export interface ClientTlsOptions {
  /**
   * Certificate verification mode: `.caBundle` (system/custom trust), `.none` (disable checks), or `.customBundle`.
   * @defaultValue .caBundle
   * @remarks `VerifyMode`
   * @fumadocsType `.caBundle | .none | .customBundle`
   */
  verify?: 'caBundle' | 'none' | 'customBundle';
  /**
   * Caller-owned pre-loaded X.509 certificate bundle pointer when `.verify = .customBundle`.
   * @defaultValue null
   * @remarks `?*std.crypto.Certificate.Bundle`
   */
  caBundle?: unknown | null;
  /**
   * Custom PEM-encoded CA certificate chain string used to verify the server.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  caPem?: string | null;
  /**
   * Client certificate PEM chain for mutual TLS (`mTLS`); routes the request through the native TLS client.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  clientCertPem?: string | null;
  /**
   * Matching private key PEM for `clientCertPem` (must accompany `clientCertPem` for mTLS).
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  clientKeyPem?: string | null;
  /**
   * Allow peers that close the TCP stream without sending a TLS `close_notify` alert.
   * @defaultValue false
   * @remarks `bool`
   */
  allowTruncation?: boolean;
  /**
   * Minimum TLS protocol version accepted. Defaults to TLS 1.3. TLS 1.2 supports ECDHE-ECDSA and ECDHE-RSA suites.
   * @defaultValue .tls13
   * @remarks `Version`
   * @fumadocsType `.tls12 | .tls13`
   */
  minVersion?: 'tls12' | 'tls13';
  /**
   * Maximum TLS protocol version accepted. Defaults to TLS 1.3.
   * @defaultValue .tls13
   * @remarks `Version`
   * @fumadocsType `.tls12 | .tls13`
   */
  maxVersion?: 'tls12' | 'tls13';
}

export interface EarlyDataOptions {
  /**
   * Enable TLS 1.3 / QUIC 0-RTT early data on resumed connections when a session ticket is cached.
   * @defaultValue false
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Allow 0-RTT early data on non-idempotent methods (disabled by default to guard against replay).
   * @defaultValue false
   * @remarks `bool`
   */
  allowUnsafeMethods?: boolean;
}

export interface ClientRequestOptions {
  /**
   * HTTP method for `request()`, `fetch()`, and `requestStream()`. Defaults to `.GET`.
   * @defaultValue .GET
   * @remarks `?Method`
   * @fumadocsType `.GET | .POST | .PUT | .PATCH | .DELETE | .HEAD | .OPTIONS | .TRACE | .CONNECT`
   */
  method?: string;
  /**
   * Extra request headers as an anonymous struct literal (`.{ .authorization = "...", .xCustom = "..." }`) or `[]const Header`.
   * @defaultValue null
   * @remarks `headers struct / []const Header`
   */
  headers?: Record<string, string>;
  /**
   * URL query parameters appended to the request target and percent-encoded automatically.
   * @defaultValue null
   * @remarks `query struct / []const Header`
   */
  query?: Record<string, string>;
  /**
   * Explicit payload bytes (`[]const u8`), slice, or streaming `BodySource`.
   * @defaultValue null
   * @remarks `[]const u8 | BodySource`
   */
  body?: unknown;
  /**
   * Any Zig struct or value serialized as JSON; sets `Content-Type: application/json`. Mutually exclusive with `body`, `text`, `form`, `multipart`.
   * @defaultValue null
   * @remarks `anytype`
   */
  json?: unknown;
  /**
   * Raw UTF-8 text payload. Mutually exclusive with `body`, `json`, `form`, `multipart`.
   * @defaultValue null
   * @remarks `[]const u8`
   */
  text?: string;
  /**
   * URL-encoded form key-value struct or header pairs; sets `application/x-www-form-urlencoded`.
   * @defaultValue null
   * @remarks `form struct / []const Header`
   */
  form?: Record<string, string>;
  /**
   * Multipart form payload (`fields`, `files`, `parts`, `subtype`, `boundary`).
   * @defaultValue null
   * @remarks `MultipartOptions`
   * @fumadocsHref #type-table-client.ts-MultipartOptions
   */
  multipart?: MultipartOptions;
  /**
   * Explicit `Content-Type` header override for raw `body` or `text`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  contentType?: string;
  /**
   * Override client `followRedirects` for this single request.
   * @defaultValue client default
   * @remarks `?bool`
   */
  followRedirects?: boolean;
  /**
   * Override maximum redirect hops for this single request.
   * @defaultValue client default
   * @remarks `?u8`
   */
  maxRedirects?: number;
  /**
   * Accept bare LF line endings in responses for this request.
   * @defaultValue client default
   * @remarks `?bool`
   */
  allowLfLineEndings?: boolean;
  /**
   * Force HTTP protocol version: `.auto`, `.http10`, `.http11`, `.http2`, or `.http3`.
   * @defaultValue client default
   * @remarks `?HttpVersion`
   */
  httpVersion?: 'auto' | 'http10' | 'http11' | 'http2' | 'http3';
  /**
   * Allow HTTP/1.0 for this request.
   * @defaultValue client default
   * @remarks `?bool`
   */
  http10?: boolean;
  /**
   * Allow HTTP/1.1 for this request.
   * @defaultValue client default
   * @remarks `?bool`
   */
  http11?: boolean;
  /**
   * Prefer HTTP/2 for this request (`h2` over TLS ALPN or `h2c`).
   * @defaultValue client default
   * @remarks `?bool`
   */
  http2?: boolean;
  /**
   * Use HTTP/3 over QUIC for this request.
   * @defaultValue client default
   * @remarks `?bool`
   */
  http3?: boolean;
  /**
   * Per-request TLS overrides (`verify`, `caPem`, `caBundle`, `clientCertPem`, `clientKeyPem`, `allowTruncation`).
   * @defaultValue client default
   * @remarks `?TlsOptions`
   */
  tls?: ClientTlsOptions;
  /**
   * Raw `Cookie` request header value (for example `"session=abc; theme=dark"`). Overrides the automatic cookie jar when set.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  cookie?: string;
  /**
   * Override whether the client HTTP response cache is consulted and updated for this request.
   * @defaultValue true
   * @remarks `?bool`
   */
  cache?: boolean;
  /**
   * Basic authentication string `"username:password"`, base64-encoded into `Authorization: Basic ...`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  basicAuth?: string;
  /**
   * Bearer token sent verbatim in `Authorization: Bearer <token>`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  bearerAuth?: string;
  /**
   * Total connect and read timeout in milliseconds for this request.
   * @defaultValue client default
   * @remarks `?u64`
   */
  timeoutMs?: number;
  /**
   * Maximum buffered response size in bytes before failing with `error.ResponseTooLarge`.
   * @defaultValue client default
   * @remarks `?usize`
   */
  maxResponseSize?: number;
  /**
   * Override retry count (`0..100`) for this request.
   * @defaultValue client default
   * @remarks `?u32`
   */
  maxRetries?: number;
  /**
   * Override base retry delay in milliseconds.
   * @defaultValue client default
   * @remarks `?u64`
   */
  retryMs?: number;
  /**
   * Override status codes that trigger retries.
   * @defaultValue client default
   * @remarks `?[]const u16`
   */
  retryStatusCodes?: number[];
  /**
   * Allow retrying non-idempotent methods for this request.
   * @defaultValue client default
   * @remarks `?bool`
   */
  retryUnsafeMethods?: boolean;
  /**
   * Override proxy URL (`http://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://`).
   * @defaultValue client default
   * @remarks `?[]const u8`
   */
  proxy?: string;
  /**
   * Per-request 0-RTT early-data settings.
   * @defaultValue client default
   * @remarks `?EarlyDataOptions`
   */
  earlyData?: EarlyDataOptions;
  /**
   * Cooperative cancellation atomic boolean flag checked during connect, write, read, and streaming.
   * @defaultValue null
   * @remarks `?*const std.atomic.Value(bool)`
   */
  cancel?: unknown;
}

export interface MultipartOptions {
  /**
   * Multipart media subtype (`.formData`, `.mixed`, `.related`, etc.).
   * @defaultValue .formData
   * @remarks `?Subtype`
   */
  subtype?: string;
  /**
   * Explicit multipart boundary string; generated automatically from OS randomness if omitted.
   * @defaultValue generated
   * @remarks `?[]const u8`
   */
  boundary?: string;
  /**
   * Full array of mixed text and file parts (`httpx.multipart.Part`).
   * @defaultValue null
   * @remarks `?[]const Part`
   */
  parts?: unknown[];
  /**
   * Text form fields `.{ .{ .name = "k", .value = "v" } }`.
   * @defaultValue null
   * @remarks `?[]const FieldValue`
   */
  fields?: Array<{ name: string; value: string }>;
  /**
   * File upload parts `.{ .{ .name = "upload", .filename = "a.txt", .contentType = "text/plain", .data = "..." } }`.
   * @defaultValue null
   * @remarks `?[]const File`
   */
  files?: Array<{ name: string; filename: string; contentType: string; data: string }>;
  /**
   * Single file part shorthand (`httpx.multipart.File`).
   * @defaultValue null
   * @remarks `?File`
   */
  file?: unknown;
  /**
   * Single-part field name shorthand when uploading one part directly.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  name?: string;
  /**
   * Single-part filename shorthand.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  filename?: string;
  /**
   * Single-part `Content-Type` shorthand.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  contentType?: string;
  /**
   * Single-part binary/file data shorthand.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  data?: string;
  /**
   * Single-part text value shorthand.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  value?: string;
}

export interface BatchRequestItem {
  /**
   * HTTP method for this item inside `client.batch`.
   * @defaultValue .GET
   * @remarks `Method`
   */
  method?: string;
  /**
   * Request target URL. Same-origin requests use multiplexed HTTP/2 (`h2`/`h2c`) or HTTP/3 (`h3`) when configured.
   * @remarks `[]const u8`
   */
  url: string;
  /**
   * Optional request body bytes.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  body?: string | null;
  /**
   * Extra per-item request headers.
   * @defaultValue &.{}
   * @remarks `[]const Header`
   */
  headers?: Array<{ name: string; value: string }>;
  /**
   * Per-item TLS overrides.
   * @defaultValue null
   * @remarks `?TlsOptions`
   */
  tls?: ClientTlsOptions | null;
}

export interface BatchOptions {
  /**
   * Protocol version applied across the batch (`.http2` and `.http3` enable same-origin multiplexing).
   * @defaultValue null
   * @remarks `?HttpVersion`
   */
  httpVersion?: 'auto' | 'http10' | 'http11' | 'http2' | 'http3';
  /**
   * Allow HTTP/1.0 fallback.
   * @defaultValue null
   * @remarks `?bool`
   */
  http10?: boolean;
  /**
   * Allow HTTP/1.1.
   * @defaultValue null
   * @remarks `?bool`
   */
  http11?: boolean;
  /**
   * Prefer HTTP/2 multiplexing for same-origin items.
   * @defaultValue null
   * @remarks `?bool`
   */
  http2?: boolean;
  /**
   * Enable HTTP/3 over QUIC multiplexing.
   * @defaultValue null
   * @remarks `?bool`
   */
  http3?: boolean;
  /**
   * Shared TLS options for HTTPS items in the batch.
   * @defaultValue null
   * @remarks `?TlsOptions`
   */
  tls?: ClientTlsOptions;
  /**
   * Maximum retry attempts (`0..100`) when batch items fall back to `Client.request`.
   * @defaultValue null
   * @remarks `?u32`
   */
  maxRetries?: number;
  /**
   * Base retry backoff in milliseconds.
   * @defaultValue null
   * @remarks `?u64`
   */
  retryMs?: number;
  /**
   * HTTP status codes eligible for retry.
   * @defaultValue null
   * @remarks `?[]const u16`
   */
  retryStatusCodes?: number[];
  /**
   * Allow retrying non-idempotent batch requests.
   * @defaultValue null
   * @remarks `?bool`
   */
  retryUnsafeMethods?: boolean;
}

export interface ResolveOptions {
  /**
   * Address family filter: `.any` (dual-stack), `.ipv4`, or `.ipv6`.
   * @defaultValue .any
   * @remarks `AddressFamilyPreference`
   * @fumadocsType `.any | .ipv4 | .ipv6`
   */
  family?: 'any' | 'ipv4' | 'ipv6';
  /**
   * Consult the client's positive/negative `dnsCache` before calling the system resolver.
   * @defaultValue true
   * @remarks `bool`
   */
  useCache?: boolean;
  /**
   * Optional lookup timeout in milliseconds.
   * @defaultValue null
   * @remarks `?u64`
   */
  timeoutMs?: number | null;
  /**
   * Destination port attached to every returned `Address`.
   * @defaultValue 443
   * @remarks `u16`
   */
  port?: number;
}

export interface ConnectivityOptions {
  /**
   * Connect timeout in milliseconds per endpoint (`0` immediately returns offline; max `60_000`).
   * @defaultValue 3000
   * @remarks `u32`
   */
  timeoutMs?: number;
  /**
   * Maximum endpoints attempted sequentially until the first TCP handshake succeeds (max `16`).
   * @defaultValue 4
   * @remarks `u8`
   */
  maxProbes?: number;
}

export interface ConnectivityResultFields {
  /**
   * True when at least one endpoint completed a TCP handshake. Call `result.isOnline()`.
   * @remarks `bool`
   */
  reachable: boolean;
  /**
   * Address family of the endpoint that connected (`.ip4` or `.ip6`), or `null` when offline.
   * @remarks `?address.Family`
   */
  family: 'ip4' | 'ip6' | null;
  /**
   * Measured TCP handshake time in milliseconds for the winning endpoint.
   * @remarks `?u32`
   */
  latencyMs: number | null;
  /**
   * Fixed 46-byte buffer storing the winning endpoint IP literal; call `result.endpointStr()`.
   * @remarks `[46]u8`
   */
  endpoint: string;
}

export interface CookieJarConfig {
  /**
   * Maximum number of cookies retained in the thread-safe jar (minimum `1`).
   * @defaultValue 4096
   * @remarks `usize`
   */
  maxCookies?: number;
  /**
   * Custom domain acceptance callback for cookies specifying a `Domain` attribute (no built-in PSL).
   * @defaultValue null
   * @remarks `?*const fn (requestHost: []const u8, cookieDomain: []const u8) bool`
   */
  domainPolicy?: unknown | null;
}

export interface CookieFields {
  /**
   * Cookie identifier (non-empty).
   * @remarks `[]const u8`
   */
  name: string;
  /**
   * Raw cookie value.
   * @remarks `[]const u8`
   */
  value: string;
  /**
   * Optional domain attribute; rejected unless `domainPolicy` approves it or host-only is used.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  domain?: string | null;
  /**
   * Cookie path scope; matches exact prefix per RFC 6265.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  path?: string | null;
  /**
   * Expiration timestamp in epoch milliseconds (`null` means session cookie).
   * @defaultValue null
   * @remarks `?i64`
   */
  expiresMs?: number | null;
  /**
   * Transmit cookie only over HTTPS/TLS connections.
   * @defaultValue false
   * @remarks `bool`
   */
  secure?: boolean;
  /**
   * Mark cookie inaccessible to client scripts.
   * @defaultValue false
   * @remarks `bool`
   */
  httpOnly?: boolean;
  /**
   * Cross-site policy: `.strict`, `.lax`, or `.none`.
   * @defaultValue .lax
   * @remarks `SameSite`
   * @fumadocsType `.strict | .lax | .none`
   */
  sameSite?: 'strict' | 'lax' | 'none';
}

export interface ClientMethods {
  /**
   * Initialize client with explicit `allocator`, `io`, and anonymous `.{}` config. Always `defer client.deinit()`.
   * @remarks `(allocator, io, config) -> Client`
   */
  init: string;
  /**
   * Release DNS cache, connection pool, and TLS session cache.
   * @remarks `(*Client) -> void`
   */
  deinit: string;
  /**
   * Send GET request with optional `.{}` per-request overrides. Returns owned `Response`.
   * @remarks `(url, opts) -> Error!Response`
   */
  get: string;
  /**
   * Send HEAD request (headers without response body).
   * @remarks `(url, opts) -> Error!Response`
   */
  head: string;
  /**
   * Send POST request with `.json`, `.form`, `.text`, `.body`, or `.multipart`.
   * @remarks `(url, opts) -> Error!Response`
   */
  post: string;
  /**
   * Send PUT request.
   * @remarks `(url, opts) -> Error!Response`
   */
  put: string;
  /**
   * Send PATCH request.
   * @remarks `(url, opts) -> Error!Response`
   */
  patch: string;
  /**
   * Send DELETE request.
   * @remarks `(url, opts) -> Error!Response`
   */
  delete: string;
  /**
   * Send OPTIONS request.
   * @remarks `(url, opts) -> Error!Response`
   */
  options: string;
  /**
   * Generic HTTP request (`method` defaults to `.GET`). `fetch` is an alias forwarding here.
   * @remarks `(url, opts) -> Error!Response`
   */
  request: string;
  /**
   * Send request returning incremental unbuffered `ResponseStream`. Call `defer stream.deinit()`.
   * @remarks `(url, opts) -> Error!ResponseStream`
   */
  requestStream: string;
  /**
   * Execute multiple `BatchRequest` items concurrently over HTTP/2 or HTTP/3 when same-origin.
   * @remarks `(requests, opts) -> Error![]BatchResult`
   */
  batch: string;
  /**
   * Create a fluent `RequestBuilder` for step-by-step header, query, body, and retry configuration.
   * @remarks `(method, url) -> RequestBuilder`
   */
  builder: string;
  /**
   * Stream a remote HTTP/FTP resource to disk with verification, resume, and progress tracking.
   * @remarks `(url, opts) -> DownloadError!DownloadResult`
   */
  download: string;
  /**
   * Atomically replace an existing local asset with optional `.bak` backup creation.
   * @remarks `(url, opts) -> DownloadError!DownloadResult`
   */
  updateFile: string;
  /**
   * Probe remote file headers (size, `Accept-Ranges`, `ETag`, `Last-Modified`) without transferring body bytes.
   * @remarks `(url, opts) -> DownloadError!RemoteFileInfo`
   */
  lookupFileInfo: string;
  /**
   * Execute a GraphQL query/mutation with optional `variables` struct and `.operationName`.
   * @remarks `(url, query, variables, opts) -> !Response`
   */
  graphql: string;
  /**
   * Resolve hostname addresses respecting `dnsCache` and `.family` filters. Caller calls `addrs.deinit()`.
   * @remarks `(host, opts) -> Error!ResolvedAddresses`
   */
  resolve: string;
  /**
   * Extract host/port from URL and resolve matching addresses. Caller calls `addrs.deinit()`.
   * @remarks `(url, opts) -> Error!ResolvedAddresses`
   */
  resolveUrl: string;
  /**
   * Check whether default DNS endpoints (Cloudflare/Google TCP/53) are reachable.
   * @remarks `(opts) -> bool`
   */
  isOnline: string;
  /**
   * Return `ConnectivityResult` with latency, family, and winning endpoint IP.
   * @remarks `(opts) -> ConnectivityResult`
   */
  checkConnectivity: string;
  /**
   * Check reachability against caller-supplied textual `"ip:port"` host strings.
   * @remarks `(hosts, opts) -> ConnectivityResult`
   */
  checkHosts: string;
  /**
   * Fetch and parse HTML, XML, feeds, robots.txt, or sitemaps in one call via `client.html.fetch`, `client.xml.fetch`, `client.feed.fetch`, `client.robots.fetch`, `client.sitemap.fetch`, or `client.document.fetch`.
   * @remarks `client.{html,xml,feed,robots,sitemap,document}.fetch(...)`
   */
  parsingApis: string;
}

export interface ResponseApiMethods {
  /**
   * HTTP status code (`100..599`).
   * @remarks `u16`
   */
  status: number;
  /**
   * Negotiated HTTP protocol version (`.http10`, `.http11`, `.http2`, `.http3`).
   * @remarks `HttpVersion`
   */
  version: string;
  /**
   * Raw borrowed response headers slice; freed by `deinit()`.
   * @remarks `[]Header`
   */
  headers: unknown[];
  /**
   * Buffered response payload bytes; call `bytes()` or `text()` and release with `deinit()`.
   * @remarks `[]u8`
   */
  body: string;
  /**
   * Free headers, body, and internal JSON arena owned by this response.
   * @remarks `(*Response) -> void`
   */
  deinit: string;
  /**
   * Case-insensitive header lookup returning the first matching value or `null`.
   * @remarks `(name) -> ?[]const u8`
   */
  header: string;
  /**
   * Return response `Content-Type` header or empty string when absent.
   * @remarks `() -> []const u8`
   */
  contentType: string;
  /**
   * Deserialize JSON body into Zig type `T`; arena-allocated strings live until `res.deinit()`.
   * @remarks `(comptime T) -> !T`
   */
  json: string;
  /**
   * Return dynamically parsed `httpx.json.Value`.
   * @remarks `() -> !json.Value`
   */
  jsonValue: string;
  /**
   * Deserialize JSON body using a caller-supplied `Allocator` (`std.json.Parsed(T)`).
   * @remarks `(comptime T, allocator) -> !std.json.Parsed(T)`
   */
  jsonAlloc: string;
  /**
   * Borrow response body as UTF-8 text or raw byte slice (`text()` / `bytes()`).
   * @remarks `() -> []const u8`
   */
  bytes: string;
  /**
   * Return a `std.Io.Reader` over the buffered response body for streaming readers/parsers.
   * @remarks `() -> std.Io.Reader`
   */
  reader: string;
  /**
   * Status category predicates: `isInformational()`, `isSuccess()`, `isRedirect()`, `isClientError()`, `isServerError()`.
   * @remarks `() -> bool`
   */
  statusHelpers: string;
}
