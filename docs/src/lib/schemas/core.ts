/**
 * Verified core architecture, allocator/std.Io layers, networking, concurrency,
 * parsing, compression, observability, testing, and compatibility schemas derived from
 * src/httpx.zig, src/utils/errors.zig, src/parsing/*.zig, src/compression/codec.zig,
 * src/net/*.zig, src/concurrency/worker.zig, src/observability/metrics/snapshot.zig,
 * src/testing/server.zig, and build.zig.zon.
 */

export interface ArchitectureLayerMap {
  /**
   * `src/common/`: errors, status codes, HTTP methods, headers, URI parser, media types, JSON helpers, BodySource, structured logging.
   * @remarks `httpx.common, errors, status, headers, uri, method`
   */
  common: string;
  /**
   * `src/sockets/`: Cross-platform TCP listener/connection and UDP socket wrappers over `std.Io` (`WSAEWOULDBLOCK`, `MSG_NOSIGNAL`).
   * @remarks `httpx.tcp, httpx.udp, httpx.sys`
   */
  sockets: string;
  /**
   * `src/net/`: IPv4/IPv6 address types, OS resolver, TTL `dnsCache` with inflight coalescing, connectivity checks, HTTP CONNECT, SOCKS4/4a, SOCKS5/5h.
   * @remarks `httpx.net.*`
   */
  net: string;
  /**
   * `src/protocols/`: Wire engines for HTTP/1.x, HTTP/2 + HPACK, HTTP/3 + QPACK, QUIC transport, and native TLS 1.3 / 1.2 + mTLS/PSK.
   * @remarks `httpx.http1, http2, http3, quic, tls`
   */
  protocols: string;
  /**
   * `src/compression/`: Content negotiation (`Accept-Encoding`) and codecs for gzip, deflate, Zstd (`0.0.6`), and Brotli (`0.0.8`).
   * @remarks `httpx.compression`
   */
  compression: string;
  /**
   * `src/parsing/`: Zero-leak arena HTML5/XML DOM, CSS selectors, RSS/Atom/JSON feeds, `robots.txt` (RFC 9309), and XML sitemaps.
   * @remarks `httpx.parsing.*`
   */
  parsing: string;
  /**
   * `src/web/`: Pattern router, typed REST + OpenAPI 3.1, offline Swagger/ReDoc/Scalar/GraphiQL, GraphQL, templates, static/SPA, CORS/Helmet/CSRF/rate limiter, WebSocket, SSE, metrics, multipart, watcher, site host.
   * @remarks `httpx.router, rest, docs, graphql, websocket, sse, static`
   */
  web: string;
  /**
   * `src/server/`: Multi-protocol HTTP and FTP servers (`http/`, `ftp/`), worker pool, request context lifecycle, live reload, and graceful signal handling.
   * @remarks `httpx.Server, httpx.server, httpx.server.ftp`
   */
  server: string;
  /**
   * `src/client/`: Connection-pooled HTTP client, fluent `RequestBuilder`, FTP/FTPS client (`ftp/`), RFC 9111 cache (`cache/`), RFC 6265 cookie jar (`cookies/`), and streaming downloads (`downloads/`).
   * @remarks `httpx.Client, httpx.client.*`
   */
  client: string;
  /**
   * `src/concurrency/`, `src/signals/`, `src/testing/`: Bounded queues/worker pools, cross-platform process signal hooks, and loopback `httpx.testing.Server`.
   * @remarks `httpx.concurrency, signals, testing`
   */
  runtimeAndTesting: string;
}

export interface ParserConfig {
  /**
   * Bounding limits guarding against deeply nested or oversized hostile HTML/XML inputs (`maxInputSize`, `maxNodes`, `maxDepth`, `maxAttrs`, `maxAttrValue`, `maxTextBlock`).
   * @defaultValue .{}
   * @remarks `html.Limits`
   * @fumadocsHref #type-table-core.ts-ParserLimits
   */
  limits?: ParserLimits;
  /**
   * Detect content kind automatically (`html`, `xml`, `rss`, `atom`, `jsonFeed`, `robots`, `sitemap`) for `parse()` dispatch.
   * @defaultValue true
   * @remarks `bool`
   */
  detectContentType?: boolean;
}

export interface ParserLimits {
  /**
   * Maximum input source size in bytes accepted by HTML/XML parser.
   * @defaultValue 64 * 1024 * 1024
   * @remarks `usize`
   */
  maxInputSize?: number;
  /**
   * Maximum DOM nodes allocated inside a single `Document`.
   * @defaultValue 1_000_000
   * @remarks `u32`
   */
  maxNodes?: number;
  /**
   * Maximum nested element depth permitted before returning `error.TooDeep`.
   * @defaultValue 512
   * @remarks `u32`
   */
  maxDepth?: number;
  /**
   * Maximum attributes on a single element (`256`), max attribute value length (`8192`), and max contiguous text block (`4 MiB`).
   * @defaultValue 256
   * @remarks `u32`
   */
  maxAttrs?: number;
}

export interface DocumentMethods {
  /**
   * Extract `<title>` text slice borrowed from the document arena.
   * @remarks `() -> ![]const u8`
   */
  title: string;
  /**
   * Extract structured SEO/OpenGraph `Metadata` (`title`, `description`, `ogTitle`, `ogImage`, `canonical`, `language`, `keywords`, etc.).
   * @remarks `() -> !extract.Metadata`
   */
  metadata: string;
  /**
   * Extract all hyperlinks (`href`, `text`), images (`src`, `alt`), forms (`action`, `method`, `fields`), stylesheets, or scripts.
   * @remarks `links() / images() / forms() / stylesheets() / scripts()`
   */
  extractors: string;
  /**
   * Evaluate CSS selector across DOM (`tag`, `.class`, `#id`, `*`, `[attr]`, `[a=v]`, `[a^=v]`, `[a$=v]`, `[a*=v]`, combinators ` `, `>`, `+`, `~`, `:first-child`, `:last-child`, `:nth-child`, `:not`). Caller must `defer nodes.deinit()`.
   * @remarks `(cssSelector) -> !NodeList`
   */
  select: string;
  /**
   * Return the first matching `NodeHandle` (`selectFirst`) or `#id` match (`getElementById`).
   * @remarks `(cssSelector) -> !?NodeHandle`
   */
  selectFirst: string;
  /**
   * Extract normalized plain text (`text()`), canonical serialized HTML (`serialize()`), or run regex searches (`findTextRegex(pattern)`, `extractLinksMatching(pattern)`).
   * @remarks `text / serialize / regex`
   */
  textAndRegex: string;
  /**
   * Compute token diffs (`computeEdit`) or incrementally update the DOM (`incrementalUpdate(newSource) -> !usize` changed ranges). Note: prior handles invalidate after `incrementalUpdate`.
   * @remarks `(newSource) -> !usize`
   */
  incrementalUpdate: string;
  /**
   * Release the document's `ArenaAllocator` and all borrowed slices/handles.
   * @remarks `(*Document) -> void`
   */
  deinit: string;
}

export interface CompressionConfig {
  /**
   * Zstandard compression level (`1..22`, negative values select fast modes).
   * @defaultValue zstd.CLEVEL_DEFAULT
   * @remarks `i32`
   */
  zstdLevel?: number;
  /**
   * Brotli quality level (`0..11`; `5` balances latency vs ratio for interactive HTTP bodies; clamped if out of range).
   * @defaultValue 5
   * @remarks `u32`
   */
  brotliQuality?: number;
  /**
   * Brotli sliding LZ77 window bits (`10..24`).
   * @defaultValue brotli.defaultWindow
   * @remarks `u32`
   */
  brotliWindowBits?: number;
  /**
   * Fall back to `.identity` (uncompressed bytes) whenever compressed output is not smaller than the original input.
   * @defaultValue true
   * @remarks `bool`
   */
  preferSmaller?: boolean;
}

export interface WorkerPoolConfig {
  /**
   * Fixed worker thread count; `0` auto-detects CPU count clamped to `1..16`.
   * @defaultValue 0
   * @remarks `u16`
   */
  workers?: number;
  /**
   * Bounded pending task queue capacity (minimum `1`).
   * @defaultValue 1024
   * @remarks `u32`
   */
  queueCapacity?: number;
  /**
   * Spawn worker threads immediately inside `Pool.init` when `true`.
   * @defaultValue true
   * @remarks `bool`
   */
  autoStart?: boolean;
}

export interface ProxyUrlStrategy {
  /**
   * Proxy scheme protocol: `http://` (CONNECT + `Proxy-Authorization`), `socks4://` (IPv4 only), `socks4a://` (remote DNS), `socks5://` (local DNS), `socks5h://` (remote DNS).
   * @remarks `ProxyKind`
   * @fumadocsType `.direct | .httpConnect | .socks5 | .socks4`
   */
  kind: 'direct' | 'httpConnect' | 'socks5' | 'socks4';
  /**
   * Proxy server hostname or IP address parsed from URL.
   * @remarks `[]const u8`
   */
  host: string;
  /**
   * Proxy TCP port number.
   * @remarks `u16`
   */
  port: number;
  /**
   * Optional Basic/SOCKS5 username parsed from `[user:pass@]`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  username?: string | null;
  /**
   * Optional password parsed from `[user:pass@]`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  password?: string | null;
  /**
   * True for `socks5h://` and `socks4a://`; caller forwards unresolved destination hostname to proxy instead of running local DNS.
   * @defaultValue false
   * @remarks `bool`
   */
  remoteDns?: boolean;
}

export interface ServerMetricsSnapshot {
  /**
   * Elapsed server uptime in milliseconds since initialization.
   * @remarks `u64`
   */
  uptimeMs: number;
  /**
   * Total HTTP requests completed (`requestsTotal`), `activeConnections`, `bytesSent`, `bytesReceived`, `errorsTotal`.
   * @remarks `u64 counters`
   */
  trafficCounters: number;
  /**
   * Status class breakdown (`status2xx`, `status3xx`, `status4xx`, `status5xx`). Compute error rate with `httpx.metrics.serverErrorRate(snap)`.
   * @remarks `u64 status counts`
   */
  statusBreakdown: number;
  /**
   * Route histogram exposed in Prometheus text exposition format via `server.metrics("/metrics")`.
   * @remarks `[]const u8 exposition`
   */
  prometheusEndpoint: string;
}

export interface CompatibilityMatrix {
  /**
   * Required Zig compiler version (`build.zig.zon` sets `.minimum_zig_version = "0.17.0"`, CI tests `0.17.1`). Older versions lack `std.Io`.
   * @defaultValue "0.17.0+"
   * @remarks `Zig toolchain`
   */
  zigVersion: string;
  /**
   * Linux targets tested via native and QEMU: `x86_64-linux-gnu`, `aarch64-linux-musl`, `x86-linux-musl`, `arm-linux-musleabihf`, `thumb-linux-musleabihf`, `riscv32-linux-musl`.
   * @remarks `Tier-1 / CI tested`
   */
  linux: string;
  /**
   * Windows targets tested in CI: `x86_64-windows` and `x86-windows` (`ws2_32` and `mswsock` linked via `build.zig`). `aarch64-windows` build-checked.
   * @remarks `CI tested`
   */
  windows: string;
  /**
   * macOS targets tested in CI: `aarch64-macos` (Apple Silicon) and `x86_64-macos` (Intel). `x86-macos` (32-bit) is unsupported in Zig 0.17 `std`.
   * @remarks `CI tested`
   */
  macos: string;
  /**
   * Freestanding cross-compilation build check: `x86-freestanding` builds in CI; OS sockets/resolver/signals require a host OS backend.
   * @remarks `Build check`
   */
  freestanding: string;
}

export interface TraceContext {
  /**
   * W3C Trace Context version byte (`0x00` for Level 1; `0xff` is rejected with `error.UnsupportedVersion`).
   * @defaultValue 0
   * @remarks `u8`
   */
  version?: number;
  /**
   * 16-byte trace identifier (must not be all zeros; `error.InvalidTraceId` otherwise).
   * @remarks `[16]u8`
   */
  traceId: string;
  /**
   * 8-byte parent/span identifier (must not be all zeros; `error.InvalidParentId` otherwise).
   * @remarks `[8]u8`
   */
  parentId: string;
  /**
   * Trace flags bitfield. Bit `0x01` indicates sampled (`ctx.isSampled()`).
   * @defaultValue 0x01
   * @remarks `u8`
   */
  flags?: number;
}

export interface MockStub {
  /**
   * HTTP method matched against `MockTransport.dispatch()`.
   * @remarks `Method`
   */
  method: string;
  /**
   * Exact URL string matched against `MockTransport.dispatch()`. Owned copy freed on `deinit()`.
   * @remarks `[]u8`
   */
  url: string;
  /**
   * HTTP response status code returned when matched.
   * @defaultValue 200
   * @remarks `u16`
   */
  status?: number;
  /**
   * Response body bytes returned to the caller. Owned copy freed on `deinit()`.
   * @remarks `[]u8`
   */
  body: string;
  /**
   * Response `Content-Type` header value. Owned copy freed on `deinit()`.
   * @remarks `[]u8`
   */
  contentType: string;
}

export interface MockReply {
  /**
   * HTTP status code of the matched stub or replayed entry.
   * @remarks `u16`
   */
  status: number;
  /**
   * Borrowed view of the response body owned by `MockTransport`. Valid until `deinit()`.
   * @remarks `[]const u8`
   */
  body: string;
  /**
   * Borrowed view of the response `Content-Type` owned by `MockTransport`. Valid until `deinit()`.
   * @remarks `[]const u8`
   */
  contentType: string;
}

export interface WebhookApi {
  /**
   * Signature header prefix emitted by `sign()` and accepted case-insensitively by `verify()`.
   * @defaultValue "sha256="
   * @remarks `[]const u8`
   */
  prefix?: string;
  /**
   * Length of lowercase hex HMAC-SHA256 digest (`HmacSha256.mac_length * 2`).
   * @defaultValue 64
   * @remarks `comptime_int`
   */
  hexLen?: number;
  /**
   * Fixed buffer length required by `sign(out, secret, payload)` (`prefix.len + hexLen`).
   * @defaultValue 71
   * @remarks `comptime_int`
   */
  headerLen?: number;
}
