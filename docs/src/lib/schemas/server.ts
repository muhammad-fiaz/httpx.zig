/**
 * Verified server configuration, limits, timeouts, logging, HTTP/3 options,
 * signals, router configuration, request context, and response types derived from
 * src/server/http.zig, src/server/ftp.zig, src/web/http/router/core.zig, and src/testing/server.zig.
 */

export interface ServerConfig {
  /**
   * Bind address for TCP listener (`"0.0.0.0"` on `Server.init`, `"127.0.0.1"` on `testing.Server`).
   * @defaultValue "0.0.0.0"
   * @remarks `[]const u8`
   */
  host?: string;
  /**
   * Listening port (`8080` default on `Server.init`; `0` requests an ephemeral OS-assigned port, inspect with `server.localPort()`).
   * @defaultValue 8080
   * @remarks `u16`
   */
  port?: number;
  /**
   * Behavior when `port` is already in use: `.incremental` (increment up to `maxPortAttempts`), `.strict` (return error), or `.exit`.
   * @defaultValue .incremental
   * @remarks `PortStrategy`
   * @fumadocsType `.incremental | .strict | .exit`
   */
  portStrategy?: 'incremental' | 'strict' | 'exit';
  /**
   * Maximum ports attempted when `portStrategy = .incremental`.
   * @defaultValue 50
   * @remarks `u16`
   */
  maxPortAttempts?: number;
  /**
   * Maximum incoming request body size in bytes before returning `413 Payload Too Large`.
   * @defaultValue 8 * 1024 * 1024
   * @remarks `usize`
   */
  maxBody?: number;
  /**
   * Worker threads, total connection caps, and accept queue limits.
   * @defaultValue .{}
   * @remarks `ConnectionLimits`
   * @fumadocsHref #type-table-server.ts-ConnectionLimits
   */
  limits?: ConnectionLimits;
  /**
   * Initial request, header read, body read, write, and keep-alive idle timeouts in milliseconds.
   * @defaultValue .{}
   * @remarks `Timeouts`
   * @fumadocsHref #type-table-server.ts-ServerTimeouts
   */
  timeouts?: ServerTimeouts;
  /**
   * Event-driven structured logging callback (`null` suppresses all logging output; never prints automatically).
   * @defaultValue .{ .callback = null, .level = .info }
   * @remarks `LoggingOptions`
   * @fumadocsHref #type-table-server.ts-ServerLoggingOptions
   */
  logging?: ServerLoggingOptions;
  /**
   * Enable HTTP/1.1 persistent keep-alive connections across requests.
   * @defaultValue false
   * @remarks `bool`
   */
  keepAlive?: boolean;
  /**
   * Maximum requests handled on a single persistent connection before closing.
   * @defaultValue 1000
   * @remarks `usize`
   */
  maxRequestsPerConn?: number;
  /**
   * Tolerate bare LF line endings in incoming HTTP/1.x requests.
   * @defaultValue false
   * @remarks `bool`
   */
  allowLfLineEndings?: boolean;
  /**
   * Honor `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` only when connected through trusted proxies.
   * @defaultValue false
   * @remarks `bool`
   */
  trustForwardedHeaders?: boolean;
  /**
   * Allowed proxy IPs or CIDR blocks whose forwarded headers are stripped/trusted.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  trustedProxies?: string[];
  /**
   * Enabled server HTTP versions (`preferred`, `http10`, `http11`, `http2`, `http3`).
   * @defaultValue .{}
   * @remarks `Protocols`
   * @fumadocsHref #type-table-server.ts-ServerProtocols
   */
  protocols?: ServerProtocols;
  /**
   * QUIC and HTTP/3 transport parameters advertised to clients when `protocols.http3 = true`.
   * @defaultValue .{}
   * @remarks `Http3Options`
   * @fumadocsHref #type-table-server.ts-ServerHttp3Options
   */
  http3Options?: ServerHttp3Options;
  /**
   * SSE live-reload script injection and file watcher integration.
   * @defaultValue .{}
   * @remarks `LiveReload`
   * @fumadocsHref #type-table-server.ts-LiveReloadConfig
   */
  liveReload?: LiveReloadConfig;
  /**
   * OS signal (`SIGINT`, `SIGTERM`, console close) interception and graceful drain settings.
   * @defaultValue .{}
   * @remarks `Signals`
   * @fumadocsHref #type-table-server.ts-ServerSignalsConfig
   */
  signals?: ServerSignalsConfig;
  /**
   * Optional Jinja template engine configuration (`httpx.templates.Config`) mounted on `server`.
   * @defaultValue null
   * @remarks `?templates.Config`
   */
  templates?: unknown | null;
  /**
   * Optional file-based static/template site host configuration mounted automatically.
   * @defaultValue null
   * @remarks `?site.Config`
   */
  site?: unknown | null;
  /**
   * Optional native TLS 1.3 server certificate, private key, SNI selector, mTLS, and 0-RTT settings.
   * @defaultValue null
   * @remarks `?tls.Server.Config`
   * @fumadocsHref #type-table-protocols.ts-TlsServerConfig
   */
  tls?: unknown | null;
  /**
   * Response compression settings (`zstdLevel`, `brotliQuality`, `brotliWindowBits`, `preferSmaller`).
   * @defaultValue .{}
   * @remarks `compression.Config`
   */
  compression?: unknown;
  /**
   * Maximum response payload byte length eligible for automatic response compression (`0` skips cap check).
   * @defaultValue 128 * 1024
   * @remarks `usize`
   */
  maxCompressionInput?: number;
}

export interface ConnectionLimits {
  /**
   * Total connections accepted before server exits automatically (`0` means unlimited).
   * @defaultValue 0
   * @remarks `usize`
   */
  maxConnections?: number;
  /**
   * Maximum active simultaneous connections served in parallel.
   * @defaultValue 128
   * @remarks `usize`
   */
  maxActive?: number;
  /**
   * Maximum accepted connections waiting in the backlog queue.
   * @defaultValue 128
   * @remarks `usize`
   */
  maxQueued?: number;
  /**
   * Worker thread count (`0` lets the server choose automatically).
   * @defaultValue 0
   * @remarks `u16`
   */
  workers?: number;
}

export interface ServerTimeouts {
  /**
   * Deadline in ms for initial request activity after connect (`0` disables timeout).
   * @defaultValue 5_000
   * @remarks `u32`
   */
  initialRequest?: number;
  /**
   * Deadline in ms to finish reading request headers.
   * @defaultValue 10_000
   * @remarks `u32`
   */
  headerRead?: number;
  /**
   * Deadline in ms to finish reading request body.
   * @defaultValue 30_000
   * @remarks `u32`
   */
  requestBody?: number;
  /**
   * Deadline in ms to flush response bytes to socket.
   * @defaultValue 30_000
   * @remarks `u32`
   */
  write?: number;
  /**
   * Idle timeout in ms between requests on keep-alive connections.
   * @defaultValue 30_000
   * @remarks `u32`
   */
  keepAliveIdle?: number;
}

export interface ServerLoggingOptions {
  /**
   * Enables the built-in default stderr logger (honors TTY and `NO_COLOR`) when no custom `handler` or `callback` is configured.
   * @defaultValue false
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * ANSI color mode for the built-in default logger (`.auto` checks TTY and `NO_COLOR`).
   * @defaultValue .auto
   * @remarks `logging.ColorMode`
   * @fumadocsType `.auto | .always | .never`
   */
  color?: 'auto' | 'always' | 'never';
  /**
   * Context-carrying server event handler (replaces the built-in default with no duplicate output).
   * @defaultValue null
   * @remarks `?ServerEventHandler`
   */
  handler?: unknown | null;
  /**
   * Structured callback receiving `httpx.logging.ServerEvent` notifications (replaces the built-in default with no duplicate output).
   * @defaultValue null
   * @remarks `?ServerEventCallback`
   */
  callback?: unknown | null;
  /**
   * Minimum severity filter (`Level`: `.trace`, `.debug`, `.info`, `.warn`, `.err`, `.fatal`).
   * @defaultValue .info
   * @remarks `logging.Level`
   * @fumadocsType `.trace | .debug | .info | .warn | .err | .fatal`
   */
  level?: 'trace' | 'debug' | 'info' | 'warn' | 'err' | 'fatal';
}

export interface ServerProtocols {
  /**
   * Preferred protocol reported during ALPN/dispatch when multiple versions are enabled.
   * @defaultValue null
   * @remarks `?HttpVersion`
   */
  preferred?: 'auto' | 'http10' | 'http11' | 'http2' | 'http3' | null;
  /**
   * Accept HTTP/1.0 requests.
   * @defaultValue true
   * @remarks `bool`
   */
  http10?: boolean;
  /**
   * Accept HTTP/1.1 requests.
   * @defaultValue true
   * @remarks `bool`
   */
  http11?: boolean;
  /**
   * Enable HTTP/2 (`h2` over TLS ALPN and `h2c` prior knowledge).
   * @defaultValue true
   * @remarks `bool`
   */
  http2?: boolean;
  /**
   * Start UDP QUIC endpoint for HTTP/3 (`requires .tls` certificate + key).
   * @defaultValue false
   * @remarks `bool`
   */
  http3?: boolean;
}

export interface ServerHttp3Options {
  /**
   * Enable QUIC Retry packets with stateless address-validation tokens.
   * @defaultValue false
   * @remarks `bool`
   */
  retry?: boolean;
  /**
   * 32-byte key protecting Retry integrity/validation tokens.
   * @defaultValue null
   * @remarks `?[32]u8`
   */
  retryKey?: unknown | null;
  /**
   * QUIC idle timeout in milliseconds.
   * @defaultValue 30_000
   * @remarks `u64`
   */
  maxIdleMs?: number;
  /**
   * Connection-level flow-control window advertised to clients (`MAX_DATA`).
   * @defaultValue 1 << 20
   * @remarks `u64`
   */
  initialMaxData?: number;
  /**
   * Flow-control window per locally initiated bidirectional stream.
   * @defaultValue 65_535
   * @remarks `u64`
   */
  initialMaxStreamDataBidiLocal?: number;
  /**
   * Flow-control window per client-initiated bidirectional stream.
   * @defaultValue 65_535
   * @remarks `u64`
   */
  initialMaxStreamDataBidiRemote?: number;
  /**
   * Flow-control window per unidirectional stream (QPACK/control).
   * @defaultValue 65_535
   * @remarks `u64`
   */
  initialMaxStreamDataUni?: number;
  /**
   * Concurrent bidirectional streams limit per QUIC connection.
   * @defaultValue 128
   * @remarks `u64`
   */
  maxStreamsBidi?: number;
  /**
   * Concurrent unidirectional streams limit per QUIC connection.
   * @defaultValue 128
   * @remarks `u64`
   */
  maxStreamsUni?: number;
  /**
   * Maximum UDP datagram payload size (`1200..65527`).
   * @defaultValue 1472
   * @remarks `usize`
   */
  maxUdpPayload?: number;
}

export interface LiveReloadConfig {
  /**
   * Start a background `httpx.Watcher` to monitor file modifications.
   * @defaultValue false
   * @remarks `bool`
   */
  watch?: boolean;
  /**
   * Directory watched when `.watch = true`.
   * @defaultValue "."
   * @remarks `[]const u8`
   */
  watchDir?: string;
  /**
   * Inject live-reload SSE client script into served HTML responses.
   * @defaultValue false
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * SSE endpoint route used by the injected browser reload client.
   * @defaultValue "/__httpx_liveReload"
   * @remarks `[]const u8`
   */
  path?: string;
}

export interface ServerSignalsConfig {
  /**
   * Subscribe server to process shutdown signals (`.false` disables signal registration).
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Catch `SIGINT` / Ctrl+C.
   * @defaultValue true
   * @remarks `bool`
   */
  interrupt?: boolean;
  /**
   * Catch `SIGTERM`.
   * @defaultValue true
   * @remarks `bool`
   */
  terminate?: boolean;
  /**
   * Catch console/window close notifications.
   * @defaultValue true
   * @remarks `bool`
   */
  close?: boolean;
  /**
   * Catch user logoff events on Windows.
   * @defaultValue false
   * @remarks `bool`
   */
  logoff?: boolean;
  /**
   * Trigger graceful server shutdown when caught.
   * @defaultValue true
   * @remarks `bool`
   */
  shutdown?: boolean;
  /**
   * Drain deadline in milliseconds before active handlers are closed forcefully.
   * @defaultValue 10_000
   * @remarks `u32`
   */
  drainMs?: number;
  /**
   * Optional user signal callback `(event, context) void` delivered on normal execution context.
   * @defaultValue null
   * @remarks `?SignalCallback`
   */
  onSignal?: unknown | null;
  /**
   * Opaque context pointer passed to `onSignal`.
   * @defaultValue null
   * @remarks `?*anyopaque`
   */
  ctx?: unknown | null;
}

export interface RouterConfig {
  /**
   * Trailing slash handling strategy: `.serveBoth`, `.redirectSlash`, `.redirectNoSlash`, or `.strict`.
   * @defaultValue .serveBoth
   * @remarks `TrailingSlash`
   * @fumadocsType `.serveBoth | .redirectSlash | .redirectNoSlash | .strict`
   */
  trailingSlash?: 'serveBoth' | 'redirectSlash' | 'redirectNoSlash' | 'strict';
}

export interface RouteOptions {
  /**
   * OpenAPI route metadata (`summary`, `description`, `tags`, `deprecated`, `params`, `responses`).
   * @defaultValue .{}
   * @remarks `Metadata`
   */
  meta?: Record<string, unknown>;
  /**
   * Route identifier used with `router.urlFor("name", ...)` for reverse URL generation.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  name?: string | null;
  /**
   * Route-specific middleware slice executed after router/group middleware and before the handler.
   * @defaultValue &.{}
   * @remarks `[]const MiddlewareFn`
   */
  middleware?: unknown[];
  /**
   * Opaque pointer attached to `ctx.userData` for zero-global state injection.
   * @defaultValue null
   * @remarks `?*anyopaque`
   */
  userData?: unknown | null;
  /**
   * Cleanup callback invoked with `userData` when `router.deinit()` runs.
   * @defaultValue null
   * @remarks `?*const fn (?*anyopaque) void`
   */
  deinitData?: unknown | null;
}

export interface GroupOptions {
  /**
   * Middleware applied to every route registered inside `server.group(prefix, opts)` or `mount(prefix, other, opts)`.
   * @defaultValue &.{}
   * @remarks `[]const MiddlewareFn`
   */
  middleware?: unknown[];
}

export interface ServerMethods {
  /**
   * Initialize server, validate config schema, bind TCP socket, and prepare TLS/HTTP3 if configured.
   * @remarks `(allocator, io, cfg) -> !Server`
   */
  init: string;
  /**
   * Close listener, drain workers, release router and subsystems.
   * @remarks `(*Server) -> void`
   */
  deinit: string;
  /**
   * Start serving in a background thread (`start() -> !std.Thread`), or run synchronously (`run()` / `serve()`).
   * @remarks `(*Server) -> !std.Thread`
   */
  start: string;
  /**
   * Signal graceful shutdown and wake accept loops. Follow with `thread.join()`.
   * @remarks `(*Server) -> void`
   */
  requestShutdown: string;
  /**
   * Force immediate stop (`stop()`), or query OS-assigned port (`localPort()`).
   * @remarks `localPort() -> u16`
   */
  localPort: string;
  /**
   * Register typed REST or raw route on HTTP verb: `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `add`.
   * @remarks `(path, handlerOrOptions) -> !void`
   */
  routingHelpers: string;
  /**
   * Attach router middleware (`use(mw)`), route group (`group(prefix, opts)`), or mounted sub-router (`mount(prefix, &r, opts)`).
   * @remarks `use / group / mount`
   */
  middlewareAndGroups: string;
  /**
   * Mount static files (`server.static(cfg)`), SPA fallback (`server.spa(cfg)`), GraphQL (`server.graphql(cfg)`), or Prometheus metrics (`server.metrics("/metrics")`).
   * @remarks `feature mounts`
   */
  featureMounts: string;
  /**
   * Inspect atomic server counters without allocating (`snapshot() -> ServerSnapshot`, `metricsSnapshot() -> MetricsSnapshot`).
   * @remarks `(*const Server) -> ServerSnapshot`
   */
  snapshot: string;
}

export interface RouterContextApi {
  /**
   * Per-request arena allocator freed automatically after the response is written; `baseAllocator` lives as long as the server.
   * @remarks `std.mem.Allocator`
   */
  allocator: string;
  /**
    * Incoming HTTP method (`httpx.Method`), target `path`, raw `query`, initial `headers`, body bytes, trailer fields, and `peerAddress`. Trailers remain separate and are available for HTTP/1 chunked, HTTP/2, and HTTP/3 requests.
   * @remarks `request fields`
   */
  requestFields: string;
  /**
   * Read path parameter (`param(name)`, `paramInt(name)`, `paramUint(name)`), query param (`queryParam(name)`), header (`header(name)`), or cookie (`cookie(name)`).
   * @remarks `accessors`
   */
  paramAndHeaderHelpers: string;
  /**
   * Decode JSON body (`ctx.json(MyStruct)` / `ctx.jsonValue()`), form body (`ctx.form(T)` / `ctx.formValue(k)`), or multipart upload (`ctx.multipart(.{})`).
   * @remarks `body decoders`
   */
  bodyDecoders: string;
  /**
   * Extract `Bearer` token (`bearerToken()`) or `Basic` credentials (`basicAuth()`).
   * @remarks `auth helpers`
   */
  authHelpers: string;
  /**
   * Build response via `ctx.json(value)`, `ctx.html(body)`, `ctx.text(body)`, or `httpx.router.Result(T)`.
   * @remarks `response builders`
   */
  responseBuilders: string;
  /**
   * Advance middleware pipeline (`try ctx.next()`) or transfer raw stream ownership (`ctx.takeOver(upgrade)`).
   * @remarks `flow control`
   */
  nextAndTakeOver: string;
}
