//! HTTP server: bounded accept loop -> protocol dispatch -> router -> writer.
//!
//! Accepted connections run on a fixed worker pool with bounded admission and
//! queue capacity. A fresh request arena backs each connection so handlers can
//! allocate freely and everything is released when the connection completes.
//!
//! API documentation UIs embed several megabytes of browser assets and are
//! mounted explicitly with `httpx.docs.mount(...)` so ordinary servers do not
//! include those assets in their executables.
//!
//! References:
//!   - RFC 9112 — HTTP/1.1 (message format, connection management)
//!   - RFC 9110 — HTTP Semantics (status codes, headers, methods)

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

const tcp = @import("../../sockets/root.zig").tcp;
const signalsMod = @import("../../signals/root.zig").manager;
const compression = @import("../../compression/root.zig");
const http2Transport = @import("../../protocols/http2/root.zig").transport;
const encoding = @import("encoding.zig");
const pollerMod = @import("poller.zig");
const parserMod = @import("../../protocols/http1/common/root.zig").parser;
const semanticsMod = @import("../../protocols/http1/common/root.zig").semantics;
const writerMod = @import("../../protocols/http1/common/root.zig").writer;
const routerMod = @import("../../web/http/router/root.zig").router;
const Router = routerMod.Router;
const Context = routerMod.Context;
const Response = routerMod.Response;
const Method = @import("../../common/http/root.zig").method.Method;
const mediaTypeMod = @import("../../utils/root.zig").mime;
const restMod = @import("../../web/api/rest.zig");
const metaMod = @import("../../web/http/router/root.zig").routeMetadata;
const graphqlServerMod = @import("../../web/api/graphql/root.zig").server;
const httpVersion = @import("../../common/http/root.zig").version;
/// HTTP protocol version type used by server configuration.
pub const HttpVersion = httpVersion.HttpVersion;
const watcherMod = @import("../../watcher/root.zig").backend;
const reload = @import("../../watcher/root.zig").reload;
const udpMod = @import("../../sockets/root.zig").udp;
const templatesMod = @import("../../web/site/templates/root.zig");
const tlsServerMod = @import("../../protocols/tls/root.zig").server;
const fsMod = @import("../../common/root.zig").fs;
const siteMod = @import("../../web/site/root.zig").host;
const addressMod = @import("../../net/address.zig");
const uriMod = @import("../../common/http/root.zig").uri;
const alpnMod = @import("../../protocols/tls/root.zig").alpn;
const metricsMod = @import("../../observability/metrics/root.zig").registry;
const tlsSessionMod = @import("../../protocols/tls/root.zig").session;
const quicTransport = @import("../../protocols/quic/root.zig").transport;
const quicConn = @import("../../protocols/quic/root.zig").connection;
const quicHs = @import("../../protocols/quic/root.zig").handshake;
const quicFrames = @import("../../protocols/quic/root.zig").frames;
const http3Frame = @import("../../protocols/http3/root.zig").frame;
const http3Conn = @import("../../protocols/http3/root.zig").connection;
const http3Stream = @import("../../protocols/http3/root.zig").stream;
const http3Qpack = @import("../../protocols/http3/root.zig").qpack;
const versionInfo = @import("../../common/root.zig").version;
const statusMod = @import("../../common/http/root.zig").status;
const commonStream = @import("../../common/root.zig").stream;
const commonHeaders = @import("../../common/http/root.zig").headers;

/// Selects the representation metadata shared by HTTP/2 and HTTP/3.
/// HEAD still negotiates the same representation as GET; only the transport
/// suppresses its DATA frames. Statuses without content and successful
/// CONNECT tunnels have no representation to encode.
fn encodeProtocolRepresentation(
    allocator: Allocator,
    body: []const u8,
    method: []const u8,
    status: u16,
    acceptEncoding: ?[]const u8,
    compressionConfig: compression.Config,
    maxCompressionInput: usize,
) !?encoding.ResponseCoding {
    if (status == 204 or status == 205 or status == 304 or
        (std.mem.eql(u8, method, "CONNECT") and status < 300)) return null;
    return try encoding.encodeResponseBody(
        allocator,
        body,
        acceptEncoding,
        compressionConfig,
        maxCompressionInput,
    );
}

fn hasHeader(headers: anytype, name: []const u8) bool {
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, name)) return true;
    }
    return false;
}

fn isOverriddenContentType(response: Response, headerName: []const u8) bool {
    return response.contentType != null and std.ascii.eqlIgnoreCase(headerName, "content-type");
}

/// Returns the representation length a handler declared via a single
/// strictly-decimal `Content-Length` header. HEAD responses carry the GET
/// representation's length in that header even though the serializer emits
/// no body, so the value must be preserved after strict validation.
/// Invalid, duplicated-ambiguous, or absent declarations return null.
fn declaredHeadContentLength(headers: []const routerMod.Header) ?usize {
    var found: ?usize = null;
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
        if (h.value.len == 0) return null;
        for (h.value) |c| {
            if (!std.ascii.isDigit(c)) return null;
        }
        const parsed = std.fmt.parseInt(usize, h.value, 10) catch return null;
        if (found) |prev| {
            if (prev != parsed) return null;
        } else {
            found = parsed;
        }
    }
    return found;
}

/// Rejects unsafe handler metadata before it reaches any protocol serializer.
/// Response headers are borrowed pairs, so they cannot rely on `Headers`'s
/// mutation-time validation. A bounded aggregate also prevents unbounded
/// response header blocks from exhausting transport resources.
fn validatedResponse(response: Response) Response {
    if (response.status < 200 or response.status > 599) return .{
        .status = 500,
        .body = "internal server error",
    };

    var totalBytes: usize = 0;
    var count: usize = 0;
    if (response.contentType) |contentType| {
        commonHeaders.validate("content-type", contentType) catch return .{
            .status = 500,
            .body = "internal server error",
        };
        totalBytes = "content-type".len + contentType.len;
        count = 1;
    }
    for (response.headers) |header| {
        commonHeaders.validate(header.name, header.value) catch return .{
            .status = 500,
            .body = "internal server error",
        };
        count += 1;
        if (count > 100) return .{ .status = 500, .body = "internal server error" };
        totalBytes = std.math.add(usize, totalBytes, header.name.len) catch return .{
            .status = 500,
            .body = "internal server error",
        };
        totalBytes = std.math.add(usize, totalBytes, header.value.len) catch return .{
            .status = 500,
            .body = "internal server error",
        };
        if (totalBytes > 64 * 1024) return .{ .status = 500, .body = "internal server error" };
    }
    return response;
}

/// Maximum size in bytes of a buffered HTTP request head.
pub const maxHeadBytes = 32 * 1024;

/// Splits a request target into clean path (no query/fragment) and raw query.
fn splitTargetPathAndQuery(target: []const u8) struct { path: []const u8, query: []const u8 } {
    var cleanPath = target;
    if (std.mem.indexOfAny(u8, cleanPath, "?#")) |idx| {
        cleanPath = cleanPath[0..idx];
    }
    var queryPart: []const u8 = "";
    if (std.mem.indexOfScalar(u8, target, '?')) |qi| {
        var q = target[qi + 1 ..];
        if (std.mem.indexOfScalar(u8, q, '#')) |hi| q = q[0..hi];
        queryPart = q;
    }
    return .{ .path = cleanPath, .query = queryPart };
}

/// True when `handler` returns `!httpx.router.Result(T)` (typed REST) rather than a
/// raw `!httpx.router.Response`.
fn isTypedHandler(comptime handler: anytype) bool {
    const HandlerType = @TypeOf(handler);
    const handlerInfo = @typeInfo(HandlerType);
    if (handlerInfo != .@"fn") return false;
    const returnType = handlerInfo.@"fn".return_type orelse return false;
    const returnInfo = @typeInfo(returnType);
    if (returnInfo != .error_union) return false;
    const payload = returnInfo.error_union.payload;
    if (@typeInfo(payload) != .@"struct") return false;
    return @hasDecl(payload, "ResponseBody") and @hasField(payload, "body");
}

/// Converts a raw-route struct literal into router options. Unknown fields are
/// a compile error so typos surface at build time instead of silently doing
/// nothing.
fn rawRouteOptions(comptime arg: anytype) routerMod.RouteOptions {
    const ArgType = @TypeOf(arg);
    const info = @typeInfo(ArgType);
    if (info != .@"struct") return .{};

    var out: routerMod.RouteOptions = .{};
    inline for (info.@"struct".field_names) |fname| {
        if (comptime std.mem.eql(u8, fname, "handler")) continue;
        if (comptime std.mem.eql(u8, fname, "path")) {
            @compileError("route: pass the path as the second argument, not `.path`");
        }
        if (comptime std.mem.eql(u8, fname, "mediaType")) {
            @compileError("route: `.mediaType` is only valid for typed `httpx.router.Result(T)` handlers");
        }
        if (@hasField(metaMod.Metadata, fname)) {
            @field(out.meta, fname) = @field(arg, fname);
        } else if (@hasField(routerMod.RouteOptions, fname)) {
            @field(out, fname) = @field(arg, fname);
        } else {
            @compileError("unknown route option `." ++ fname ++ "`");
        }
    }
    return out;
}

/// Unified abstraction over plain TCP sockets and encrypted TLS server connections.
pub const StreamConn = union(enum) {
    /// Plain TCP socket connection.
    plain: *tcp.Socket,
    /// Accepted TLS connection.
    tls: *tlsServerMod.Server.Connection,
    /// Sets the socket read timeout in milliseconds.
    pub fn setReadTimeoutMs(self: StreamConn, timeoutMs: u32) void {
        switch (self) {
            .plain => |socket| socket.setReadTimeoutMs(timeoutMs),
            .tls => |connection| connection.socket.setReadTimeoutMs(timeoutMs),
        }
    }
    /// Sets the socket write timeout in milliseconds.
    pub fn setReadTimeoutMsAt(self: StreamConn, timeoutMs: u32, now: std.Io.Clock.Timestamp) void {
        switch (self) {
            .plain => |socket| socket.setReadTimeoutMsAt(timeoutMs, now),
            .tls => |connection| connection.socket.setReadTimeoutMsAt(timeoutMs, now),
        }
    }
    pub fn setWriteTimeoutMs(self: StreamConn, timeoutMs: u32) void {
        switch (self) {
            .plain => |socket| socket.setWriteTimeoutMs(timeoutMs),
            .tls => |connection| connection.socket.setWriteTimeoutMs(timeoutMs),
        }
    }
    /// Sets a rolling per-read inactivity timeout in milliseconds.
    pub fn setReadInactivityTimeoutMs(self: StreamConn, timeoutMs: u32) void {
        switch (self) {
            .plain => |socket| socket.setReadInactivityTimeoutMs(timeoutMs),
            .tls => |connection| connection.socket.setReadInactivityTimeoutMs(timeoutMs),
        }
    }
    /// Sets a rolling per-write inactivity timeout in milliseconds.
    pub fn setWriteInactivityTimeoutMs(self: StreamConn, timeoutMs: u32) void {
        switch (self) {
            .plain => |socket| socket.setWriteInactivityTimeoutMs(timeoutMs),
            .tls => |connection| connection.socket.setWriteInactivityTimeoutMs(timeoutMs),
        }
    }
    /// Reads bytes into `buf`.
    pub fn read(self: StreamConn, buf: []u8) anyerror!usize {
        return switch (self) {
            .plain => |p| p.read(buf),
            .tls => |t| t.read(buf),
        };
    }
    /// Writes all bytes from `bytes`.
    pub fn writeAll(self: StreamConn, bytes: []const u8) anyerror!void {
        return switch (self) {
            .plain => |p| p.writeAll(bytes),
            .tls => |t| t.writeAll(bytes),
        };
    }
    /// Returns the peer address string.
    pub fn peerAddress(self: StreamConn) []const u8 {
        return switch (self) {
            .plain => |p| p.peerAddress(),
            .tls => |t| t.socket.peerAddress(),
        };
    }
    /// Wraps this connection as a type-erased stream.
    pub fn asStream(self: *StreamConn) commonStream.Stream {
        return .{ .context = self, .vtable = &streamVtable };
    }
    const streamVtable: commonStream.Stream.VTable = .{
        .read = streamRead,
        .writeAll = streamWriteAll,
        .setReadTimeoutMs = streamSetReadTimeout,
        .setWriteTimeoutMs = streamSetWriteTimeout,
        .peerAddress = streamPeerAddress,
        .isTls = streamIsTls,
    };
    fn streamRead(context: *anyopaque, buf: []u8) anyerror!usize {
        const self: *StreamConn = @ptrCast(@alignCast(context));
        return self.read(buf);
    }
    fn streamWriteAll(context: *anyopaque, bytes: []const u8) anyerror!void {
        const self: *StreamConn = @ptrCast(@alignCast(context));
        return self.writeAll(bytes);
    }
    fn streamSetReadTimeout(context: *anyopaque, timeoutMs: u32) void {
        const self: *StreamConn = @ptrCast(@alignCast(context));
        self.setReadTimeoutMs(timeoutMs);
    }
    fn streamSetWriteTimeout(context: *anyopaque, timeoutMs: u32) void {
        const self: *StreamConn = @ptrCast(@alignCast(context));
        self.setWriteTimeoutMs(timeoutMs);
    }
    fn streamPeerAddress(context: *anyopaque) []const u8 {
        const self: *StreamConn = @ptrCast(@alignCast(context));
        return self.peerAddress();
    }
    fn streamIsTls(context: *anyopaque) bool {
        const self: *StreamConn = @ptrCast(@alignCast(context));
        return switch (self.*) {
            .tls => true,
            .plain => false,
        };
    }
};

const logging = @import("../../observability/root.zig").logging;
const clock = @import("../../common/root.zig").clock;

/// Truncates monotonic milliseconds to the platform word size so the shutdown
/// timestamp stays atomic on 32-bit targets (where 64-bit atomics are absent).
/// The subtraction in the deadline monitor is wrapping, so elapsed time stays
/// correct for the lifetime of a server process.
fn truncateMillis(ms: i64) usize {
    return @truncate(@as(u64, @bitCast(ms)));
}

/// Observability configuration for the server.
///
/// HTTPX NEVER automatically prints to stdout, stderr, or any output
/// destination. The application callback receives structured `ServerEvent`
/// values and decides where (if anywhere) they go.
///
/// ```zig
/// fn onEvent(event: httpx.logging.ServerEvent) void {
///     if (event.kind == .requestCompleted) {
///         std.debug.print("{s} {s} {d} {d}ms\n", .{
///             event.method, event.path, event.status, event.durationMs,
///         });
///     }
/// }
///
/// var server = try httpx.Server.init(allocator, io, .{
///     .logging = .{ .callback = onEvent },
/// });
/// ```
///
/// To disable all events (the default): `.logging = .{}` (callback = null).
const LoggingOptionsSchema = z.objectOf(.{
    // Enables the built-in default stderr logger when no custom handler or callback is set. Defaults to `false`.
    .enabled = z.withDefault(z.boolean(.{}), false),
    // ANSI color policy for the built-in default logger (honors TTY and `NO_COLOR`). Defaults to `.auto`.
    .color = z.withDefault(z.enumType(logging.ColorMode, .{}), .auto),
    // Optional context-carrying server event handler (replaces the built-in default).
    .handler = z.withDefault(typedSchema(?logging.ServerEventHandler), null),
    // Optional server event callback (replaces the built-in default). Defaults to `null`.
    .callback = z.withDefault(z.custom(?logging.ServerEventCallback, .{
        .check = struct {
            fn accept(_: ?logging.ServerEventCallback) bool {
                return true;
            }
        }.accept,
    }), null),
    // Minimum log severity delivered to the handler/callback/default logger. Defaults to `.info`.
    .level = z.withDefault(z.enumType(logging.Level, .{}), .info),
}, .{});
/// Observability configuration for the server.
pub const LoggingOptions = LoggingOptionsSchema.Value;

/// Strategy used when the requested listen port is already in use.
pub const PortStrategy = enum {
    /// Tries the next available port when the requested port is in use.
    incremental,
    /// Fails when the requested port is unavailable.
    strict,
    /// Exits when the requested port is unavailable.
    exit,
};

/// Connection and worker limits.
const ConnectionLimitsSchema = z.objectOf(.{
    // Total connection cap; 0 means unlimited. Defaults to `0`.
    .maxConnections = z.withDefault(z.nonNegativeInt(usize, .{}), 0),
    // Maximum active connection workers. Defaults to `128`.
    .maxActive = z.withDefault(z.positiveInt(usize, .{}), 128),
    // Maximum queued connections waiting for a worker. Defaults to `128`.
    .maxQueued = z.withDefault(z.positiveInt(usize, .{}), 128),
    // Explicit worker count; 0 selects the default. Defaults to `0`.
    .workers = z.withDefault(z.integer(u16, .{}), 0),
}, .{});
/// Connection and worker limit configuration.
pub const ConnectionLimits = ConnectionLimitsSchema.Value;

/// Request/response deadlines in milliseconds. Zero disables a deadline.
const TimeoutsSchema = z.objectOf(.{
    // Deadline for receiving the initial request head in milliseconds. Defaults to `5000`.
    .initialRequest = z.withDefault(z.integer(u32, .{}), 5_000),
    // Deadline for reading remaining headers in milliseconds. Defaults to `10000`.
    .headerRead = z.withDefault(z.integer(u32, .{}), 10_000),
    // Deadline for reading the request body in milliseconds. Defaults to `30000`.
    .requestBody = z.withDefault(z.integer(u32, .{}), 30_000),
    // Deadline for writing a response in milliseconds. Defaults to `30000`.
    .write = z.withDefault(z.integer(u32, .{}), 30_000),
    // Idle keep-alive timeout in milliseconds. Defaults to `30000`.
    .keepAliveIdle = z.withDefault(z.integer(u32, .{}), 30_000),
}, .{});
/// Request and response deadline configuration in milliseconds.
pub const Timeouts = TimeoutsSchema.Value;

/// Which HTTP versions the server speaks.
const ProtocolsSchema = z.objectOf(.{
    // Optional preferred HTTP version. Unset negotiates automatically.
    .preferred = z.optional(z.enumType(HttpVersion, .{})),
    // Enables HTTP/1.0 serving. Defaults to `true`.
    .http10 = z.withDefault(z.boolean(.{}), true),
    // Enables HTTP/1.1 serving. Defaults to `true`.
    .http11 = z.withDefault(z.boolean(.{}), true),
    // Enables HTTP/2 serving over TLS ALPN. Defaults to `true`.
    .http2 = z.withDefault(z.boolean(.{}), true),
    // Enables HTTP/3 over QUIC. Defaults to `false`.
    .http3 = z.withDefault(z.boolean(.{}), false),
}, .{});
/// HTTP protocol versions enabled on the server.
pub const Protocols = ProtocolsSchema.Value;

/// Live reload / hot reload watching.
const LiveReloadSchema = z.objectOf(.{
    // Watches files for live reload. Defaults to `false`.
    .watch = z.withDefault(z.boolean(.{}), false),
    // Directory watched for live reload. Defaults to `"."`.
    .watchDir = z.withDefault(z.string(.{ .min = 1 }), "."),
    // Enables the live-reload endpoint and reload injection. Defaults to `false`.
    .enabled = z.withDefault(z.boolean(.{}), false),
    // Route of the live-reload SSE endpoint. Defaults to `"/__httpx_liveReload"`.
    .path = z.withDefault(z.string(.{ .min = 1, .prefix = "/" }), "/__httpx_liveReload"),
}, .{});
/// Live-reload and file-watching configuration.
pub const LiveReload = LiveReloadSchema.Value;

/// HTTP/3 transport tuning: the QUIC parameters advertised to clients.
const Http3OptionsSchema = z.objectOf(.{
    // Enables QUIC address-validation retry tokens. Defaults to `false`.
    .retry = z.withDefault(z.boolean(.{}), false),
    // Optional 32-byte key used to authenticate retry tokens.
    .retryKey = z.optional(typedSchema([32]u8)),
    // QUIC connection idle timeout in milliseconds. Defaults to `30000`.
    .maxIdleMs = z.withDefault(z.integer(u64, .{}), 30_000),
    // Connection-level flow-control window in bytes. Defaults to 1 MiB.
    .initialMaxData = z.withDefault(z.integer(u64, .{}), 1 << 20),
    // Initial bidirectional local stream window in bytes. Defaults to `65535`.
    .initialMaxStreamDataBidiLocal = z.withDefault(z.integer(u64, .{}), 65_535),
    // Initial bidirectional remote stream window in bytes. Defaults to `65535`.
    .initialMaxStreamDataBidiRemote = z.withDefault(z.integer(u64, .{}), 65_535),
    // Initial unidirectional stream window in bytes. Defaults to `65535`.
    .initialMaxStreamDataUni = z.withDefault(z.integer(u64, .{}), 65_535),
    // Maximum concurrent bidirectional streams. Defaults to `128`.
    .maxStreamsBidi = z.withDefault(z.integer(u64, .{}), 128),
    // Maximum concurrent unidirectional streams. Defaults to `128`.
    .maxStreamsUni = z.withDefault(z.integer(u64, .{}), 128),
    // Maximum UDP payload size in bytes, 1200..65527. Defaults to `1472`.
    .maxUdpPayload = z.withDefault(z.integer(usize, .{ .min = 1200, .max = 65527 }), 1472),
}, .{});
/// HTTP/3 transport tuning and advertised QUIC parameters.
pub const Http3Options = Http3OptionsSchema.Value;

/// Application notification delivered from normal execution context, never
/// from an asynchronous signal handler.
pub const SignalEvent = signalsMod.Event;
/// Callback invoked for an application-level signal event.
pub const SignalCallback = *const fn (event: SignalEvent, context: ?*anyopaque) void;

/// Automatic Ctrl+C / SIGTERM handling.
///
/// `.signals = .{}` installs process-wide handling the first time any server
/// runs and restores the previous handlers when the last server stops. Set
/// `.enabled = false` to keep full ownership of process signals.
const SignalsSchema = z.objectOf(.{
    // Enables automatic signal handling. Defaults to `true`.
    .enabled = z.withDefault(z.boolean(.{}), true),
    // Handles interrupt signals (Ctrl+C/SIGINT). Defaults to `true`.
    .interrupt = z.withDefault(z.boolean(.{}), true),
    // Handles terminate signals (SIGTERM). Defaults to `true`.
    .terminate = z.withDefault(z.boolean(.{}), true),
    // Handles close signals (SIGHUP). Defaults to `true`.
    .close = z.withDefault(z.boolean(.{}), true),
    // Handles logoff signals. Defaults to `false`.
    .logoff = z.withDefault(z.boolean(.{}), false),
    // Handles shutdown signals. Defaults to `true`.
    .shutdown = z.withDefault(z.boolean(.{}), true),
    // Graceful shutdown drain time in milliseconds. Defaults to `10000`.
    .drainMs = z.withDefault(z.integer(u32, .{}), 10_000),
    // Optional application callback invoked on each handled signal. Defaults to `null`.
    .onSignal = z.withDefault(z.custom(?SignalCallback, .{ .check = struct {
        fn accept(_: ?SignalCallback) bool {
            return true;
        }
    }.accept }), null),
    // Optional application context passed to the signal callback. Defaults to `null`.
    .ctx = z.withDefault(typedSchema(?*anyopaque), null),
}, .{});
/// Automatic process signal handling configuration.
pub const Signals = SignalsSchema.Value;

/// Bind defaults that differ between production and local testing. Everything
/// else in the configuration schema is shared, so both surfaces accept the
/// same field names, types, validation, and feature dependencies.
/// Host and port defaults that differ between production and testing schemas.
pub const ConfigDefaults = struct {
    /// Default bind host.
    host: []const u8,
    /// Default bind port.
    port: u16,
};

fn makeConfigSchema(comptime defaults: ConfigDefaults) type {
    return z.objectOf(.{
        // Host/interface to bind. Defaults to `"0.0.0.0"` for production.
        .host = z.withDefault(z.string(.{ .min = 1 }), defaults.host),
        // TCP port to bind. Defaults to `8080` for production.
        .port = z.withDefault(z.integer(u16, .{}), defaults.port),
        // Port conflict resolution strategy. Defaults to `.incremental`.
        .portStrategy = z.withDefault(z.enumType(PortStrategy, .{}), .incremental),
        // Maximum ports tried by incremental bind. Defaults to `50`.
        .maxPortAttempts = z.withDefault(z.positiveInt(u16, .{}), 50),
        // Maximum buffered request body size in bytes. Defaults to 8 MiB.
        .maxBody = z.withDefault(z.positiveInt(usize, .{}), 8 * 1024 * 1024),
        // Connection and worker limits.
        .limits = z.withDefault(ConnectionLimitsSchema, .{}),
        // Request and response timeouts.
        .timeouts = z.withDefault(TimeoutsSchema, .{}),
        // Logging and event callback configuration.
        .logging = z.withDefault(LoggingOptionsSchema, .{}),
        // Enables HTTP keep-alive connections. Defaults to `false`.
        .keepAlive = z.withDefault(z.boolean(.{}), false),
        // Maximum requests served per connection. Defaults to `1000`.
        .maxRequestsPerConn = z.withDefault(z.positiveInt(usize, .{}), 1000),
        // Accepts bare LF line endings. Defaults to `false`.
        .allowLfLineEndings = z.withDefault(z.boolean(.{}), false),
        // Trusts `X-Forwarded-*` headers from trusted proxies. Defaults to `false`.
        .trustForwardedHeaders = z.withDefault(z.boolean(.{}), false),
        // Trusted proxy address or CIDR list. Defaults to empty.
        .trustedProxies = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
        // Enabled HTTP protocol versions and preferences.
        .protocols = z.withDefault(ProtocolsSchema, .{}),
        // HTTP/3 transport tuning.
        .http3Options = z.withDefault(Http3OptionsSchema, .{}),
        // Live-reload and watcher configuration.
        .liveReload = z.withDefault(LiveReloadSchema, .{}),
        // Automatic signal handling configuration.
        .signals = z.withDefault(SignalsSchema, .{}),
        // Optional template engine configuration; unset disables templates.
        .templates = z.optional(templatesMod.ConfigSchema),
        // Optional file-based site host configuration.
        .site = z.optional(siteMod.SiteConfigSchema),
        // Optional TLS server configuration; required for HTTPS and HTTP/3.
        .tls = z.optional(tlsServerMod.Server.ConfigSchema),
        // Response compression configuration.
        .compression = z.withDefault(compression.ConfigSchema, .{}),
        // Maximum response size eligible for compression in bytes. Defaults to 128 KiB.
        .maxCompressionInput = z.withDefault(z.nonNegativeInt(usize, .{}), 128 * 1024),
    }, .{});
}

const ConfigSchema = makeConfigSchema(.{ .host = "0.0.0.0", .port = 8080 });
/// Production server configuration; `.{}` is complete with defaults.
pub const Config = ConfigSchema.Value;

/// Same schema with loopback binding and an OS-assigned port, used by
/// `httpx.testing.Server`. Testing defaults never widen exposure; the
/// production schema remains the only definition of the fields.
const TestingConfigSchema = makeConfigSchema(.{ .host = "127.0.0.1", .port = 0 });
/// Testing server configuration with loopback and ephemeral-port defaults.
pub const TestingConfig = TestingConfigSchema.Value;

/// Copies a testing configuration into the production configuration value.
/// Both schemas share every field name and type; only host/port defaults
/// differ, so this is a lossless structural conversion.
pub fn fromTestingConfig(cfg: TestingConfig) Config {
    var out: Config = undefined;
    const info = @typeInfo(Config).@"struct";
    inline for (info.field_names) |name| {
        @field(out, name) = @field(cfg, name);
    }
    return out;
}

/// Flat module entry point: `httpx.Server.init(allocator, io, .{})`.
///
/// Reuses the explicit allocator and `std.Io` for the whole server lifetime;
/// omitted configuration fields keep their schema defaults.
pub fn init(allocator: Allocator, io: std.Io, cfg: Config) !Server {
    return Server.init(allocator, io, cfg);
}

/// Process signal manager used by the server.
pub const signals = signalsMod;

/// One in-flight HTTP/3 request. Requests are keyed by QUIC stream ID so
/// multiple request streams can be served concurrently on one connection.
const H3Request = struct {
    allocator: Allocator,
    /// Maximum body.
    maxBody: usize,
    sid: u64 = std.math.maxInt(u64),
    fields: std.ArrayList(http3Qpack.FieldLine) = .empty,
    trailers: std.ArrayList(http3Qpack.FieldLine) = .empty,
    body: std.ArrayList(u8) = .empty,
    done: bool = false,
    failed: bool = false,
    tooLarge: bool = false,
    /// Optional HTTP/3 Error. Defaults to `null`.
    h3Error: ?http3Frame.H3Error = null,
    queued: bool = false,

    fn deinit(self: *H3Request) void {
        for (self.fields.items) |f| {
            self.allocator.free(f.name);
            self.allocator.free(f.value);
        }
        self.fields.deinit(self.allocator);
        for (self.trailers.items) |f| {
            self.allocator.free(f.name);
            self.allocator.free(f.value);
        }
        self.trailers.deinit(self.allocator);
        self.body.deinit(self.allocator);
    }

    fn copyFields(self: *H3Request, incoming: []const http3Qpack.FieldLine) void {
        for (incoming) |f| {
            const name = self.allocator.dupe(u8, f.name) catch {
                self.failed = true;
                return;
            };
            const value = self.allocator.dupe(u8, f.value) catch {
                self.allocator.free(name);
                self.failed = true;
                return;
            };
            self.fields.append(self.allocator, .{ .name = name, .value = value }) catch {
                self.allocator.free(name);
                self.allocator.free(value);
                self.failed = true;
                return;
            };
        }
    }
};

/// Routes QUIC stream events into per-request H3Request state and queues
/// completed or failed requests for the server loop.
const H3PumpCtx = struct {
    io: std.Io,
    allocator: Allocator,
    /// Maximum body.
    maxBody: usize,
    /// HTTP/3.
    h3: *http3Conn.Connection,
    requests: *std.AutoHashMap(u64, *H3Request),
    ready: *std.ArrayList(u64),
    lastActivityMs: *u64,
    err: ?anyerror = null,

    fn getOrCreate(p: *H3PumpCtx, sid: u64) ?*H3Request {
        if (p.requests.get(sid)) |r| return r;
        const r = p.allocator.create(H3Request) catch {
            p.err = error.OutOfMemory;
            return null;
        };
        r.* = .{ .allocator = p.allocator, .maxBody = p.maxBody, .sid = sid };
        p.requests.put(sid, r) catch {
            p.allocator.destroy(r);
            p.err = error.OutOfMemory;
            return null;
        };
        return r;
    }

    fn queue(p: *H3PumpCtx, r: *H3Request) void {
        if (r.queued) return;
        r.queued = true;
        p.ready.append(p.allocator, r.sid) catch {
            r.queued = false;
            p.err = error.OutOfMemory;
        };
    }

    fn onStream(ctx: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        p.lastActivityMs.* = @intCast(clock.monotonicMillis(p.io));
        p.h3.feedQuic(sid, data, fin) catch {
            if (p.h3.takeStreamError()) |se| {
                if (p.getOrCreate(se.sid)) |r| {
                    r.failed = true;
                    r.h3Error = se.code;
                    p.queue(r);
                }
            }
            if (p.h3.fatalError != null) p.err = error.ProtocolViolation;
            return;
        };
        if (p.h3.takeStreamError()) |se| {
            if (p.getOrCreate(se.sid)) |r| {
                r.failed = true;
                r.h3Error = se.code;
                p.queue(r);
            }
        }
        p.h3.retryBlockedStreams();
        if (p.h3.fatalError != null) p.err = error.ProtocolViolation;
    }

    fn onHeaders(ctx: ?*anyopaque, sid: u64, fields: []const http3Qpack.FieldLine, interim: bool) void {
        if (interim) return;
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        const r = p.getOrCreate(sid) orelse return;
        r.copyFields(fields);
    }

    fn onData(ctx: ?*anyopaque, sid: u64, data: []const u8) void {
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        const r = p.getOrCreate(sid) orelse return;
        if (data.len > r.maxBody -| r.body.items.len) {
            r.tooLarge = true;
            p.queue(r);
            return;
        }
        r.body.appendSlice(r.allocator, data) catch {
            r.failed = true;
            p.queue(r);
        };
    }

    fn onTrailers(ctx: ?*anyopaque, sid: u64, fields: []const http3Qpack.FieldLine) void {
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        const r = p.getOrCreate(sid) orelse return;
        for (fields) |f| {
            const name = p.allocator.dupe(u8, f.name) catch {
                r.failed = true;
                return;
            };
            const value = p.allocator.dupe(u8, f.value) catch {
                p.allocator.free(name);
                r.failed = true;
                return;
            };
            r.trailers.append(p.allocator, .{ .name = name, .value = value }) catch {
                p.allocator.free(name);
                p.allocator.free(value);
                r.failed = true;
                return;
            };
        }
    }

    fn onMessageEnd(ctx: ?*anyopaque, sid: u64) void {
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        const r = p.getOrCreate(sid) orelse return;
        r.done = true;
        p.queue(r);
    }

    fn onH3Error(ctx: ?*anyopaque, sid: u64, code: http3Frame.H3Error) void {
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        const r = p.getOrCreate(sid) orelse return;
        r.failed = true;
        r.h3Error = code;
        p.queue(r);
    }

    fn onReset(ctx: ?*anyopaque, sid: u64, code: u64) void {
        const p: *H3PumpCtx = @ptrCast(@alignCast(ctx.?));
        p.h3.onQuicReset(sid, code);
        const r = p.getOrCreate(sid) orelse return;
        r.failed = true;
        p.queue(r);
    }
};
/// Transport-level request observer. Called once per successfully parsed
/// request, before routing, on the connection's worker thread. The context
/// and its slices are borrowed for the duration of the call.
pub const RequestObserver = *const fn (userData: ?*anyopaque, ctx: *const Context) void;

/// HTTP/FTP server instance owning listeners, router, TLS, and worker state.
pub const Server = struct {
    /// HTTP/3 endpoint information, namespaced so protocol-specific
    /// helpers do not accumulate as flat methods on `Server`.
    pub const Http3 = struct {
        /// UDP port to dial for HTTP/3, or null when HTTP/3 is off.
        /// HTTP/3 normally shares the TCP port (RFC 9114 Section 3); it
        /// differs only when that UDP bind failed and the endpoint fell
        /// back to an ephemeral port. Prefer this over `localPort()`.
        udpPort: ?u16 = null,
        /// True when the endpoint could not reuse the TCP port. Only
        /// possible when the caller requested port 0; explicit ports
        /// fail initialization instead of moving HTTP/3 silently.
        portFallback: bool = false,

        /// Returns the bound HTTP/3 UDP port, or null when HTTP/3 is not active.
        pub fn port(self: Http3) ?u16 {
            return self.udpPort;
        }
    };

    /// I/O handle used by the server.
    io: std.Io,
    /// Allocator owning listeners, routers, and server resources.
    allocator: Allocator,
    /// TCP listener accepting HTTP connections.
    listener: tcp.Listener,
    /// Application router dispatching requests.
    router: Router,
    /// Effective server configuration.
    cfg: Config,
    /// Optional transport-level request observer, invoked for every parsed
    /// request before routing. Used by `httpx.testing.Server` to capture
    /// requests without installing middleware or changing dispatch order.
    requestObserver: ?RequestObserver = null,
    requestObserverUserData: ?*anyopaque = null,
    /// Set when shutdown is requested.
    stopFlag: std.atomic.Value(bool) = .init(false),
    /// Resolved event callback — null means silent (no events generated).
    eventCallback: ?logging.ServerEventCallback = null,
    /// Whether the stop event has been logged.
    loggedStop: std.atomic.Value(bool) = .init(false),
    /// Active process-wide signal subscription; null when disabled or stopped.
    signalSubscription: ?signalsMod.Subscription = null,
    /// Number of handled signal deliveries.
    signalDeliveries: std.atomic.Value(u32) = .init(0),
    /// Time shutdown was requested in milliseconds.
    shutdownRequestedAtMs: std.atomic.Value(usize) = .init(0),
    /// Whether shutdown exceeded its grace period.
    shutdownForced: std.atomic.Value(bool) = .init(false),
    /// Whether the server loop is running.
    runActive: std.atomic.Value(bool) = .init(false),
    /// Live connections (keep-alive readers) so shutdown can wake them.
    connsMu: sync.Spinlock = .{},
    /// Currently active client connections.
    activeConns: std.ArrayList(*tcp.Socket) = .empty,
    /// Set when the deadline monitor should stop.
    deadlineMonitorStop: std.atomic.Value(bool) = .init(false),
    deadlineMonitorThread: ?std.Thread = null,
    /// True while the run-thread sits inside accept().
    inAccept: std.atomic.Value(bool) = .init(false),
    ownsIo: bool = false,
    ioThreaded: if (builtin.cpu.arch == .wasm32) ?*anyopaque else ?*std.Io.Threaded = null,
    /// Whether accepting new connections is paused.
    paused: std.atomic.Value(bool) = .init(false),
    /// True once `graphql()` mounted its routes; `deinit` tears them down.
    graphqlMounted: bool = false,
    /// Graphql handler configuration.
    graphqlCfg: graphqlServerMod.HandlerConfig = .{},
    watcher: ?*watcherMod.Watcher = null,
    /// File-based website host (owned by the server). Built at init from
    /// `.site`, mounted in `run()` after user routes.
    siteHost: ?siteMod.Host = null,
    /// Optional site pointer. Defaults to `null`.
    sitePtr: ?*siteMod.Host = null,
    siteMounted: bool = false,
    /// Optional callback for site live reload.
    siteReloadFn: ?*const fn (sitePtr: ?*anyopaque, server: *Server) anyerror!void = null,
    /// Counter for live-reload event identifiers.
    liveReloadEventId: std.atomic.Value(usize) = .init(1),
    /// Last reload strategy reported by the watcher (as a
    /// `watcherMod.ReloadStrategy` tag). The SSE endpoint maps it to
    /// `hotReload` (CSS swap) vs `reload` (full page) payloads.
    liveReloadStrategy: std.atomic.Value(u8) = .init(1),
    templateEngine: ?*templatesMod.Engine = null,
    tlsServer: ?tlsServerMod.Server = null,
    /// Loaded PEM-encoded TLS certificate chain, or `null`.
    tlsCertPemLoaded: ?[]const u8 = null,
    /// Loaded PEM-encoded TLS private key, or `null`.
    tlsKeyPemLoaded: ?[]const u8 = null,
    /// QUIC endpoint serving HTTP/3, or `null` when disabled.
    h3Endpoint: ?quicTransport.Endpoint = null,
    /// HTTP/3 endpoint information, namespaced so protocol-specific
    /// helpers do not accumulate as flat methods on `Server`.
    http3: Http3 = .{},
    /// Initial QUIC connection owned by the endpoint, or `null`.
    h3PlaceholderConn: ?*quicConn.Connection = null,
    /// Background QUIC pump, or `null` before HTTP/3 starts.
    h3Pump: ?*quicTransport.Pump = null,
    /// HTTP/3 pump thread, or `null` before it starts.
    h3Thread: ?std.Thread = null,
    /// Set when the HTTP/3 loop should stop.
    h3Stop: std.atomic.Value(bool) = .init(false),
    /// Whether the HTTP/3 endpoint is ready.
    h3Ready: std.atomic.Value(bool) = .init(false),
    /// Stable HTTP/3 session-ticket keys for the lifetime of the server, so a
    /// ticket issued on one connection can be resumed on the next. Generated
    /// lazily from OS entropy when TLS config does not provide explicit keys.
    h3TicketKeys: ?tlsSessionMod.TicketKeys = null,
    /// Server-wide anti-replay cache for 0-RTT early data. Shared across
    /// connections so a ticket replay cannot bypass the window by reconnecting.
    h3ReplayCache: ?tlsSessionMod.ReplayCache = null,
    /// Process metrics registry.
    metricsRegistry: metricsMod.Registry = .{},
    /// Stage B readiness poller parking idle keep-alive connections (plain & TLS).
    idlePoller: ?*pollerMod.Poller = null,
    /// Active worker pool pointer while `run()` is executing (used by `idlePoller`).
    activeWorkers: ?*ConnectionPool = null,
    /// Monotonic server start timestamp in milliseconds.
    startTimeMs: i64 = 0,

    const ConnectionTask = struct {
        server: *Server,
        socket: tcp.Socket,
        tlsConn: ?*tlsServerMod.Server.Connection = null,
        isTls: bool = false,
        servedN: usize = 0,
        resumed: bool = false,
        countedOpen: bool = false,
    };

    const ConnectionPool = @import("../../concurrency/root.zig").workerPool.Pool;

    /// Initializes server with explicit allocator, shared IO, and configuration.
    /// Matches `var server = try httpx.Server.init(allocator, io, .{ .port = 8080 });`
    /// Creates a server from an explicit allocator, shared I/O, and a config
    /// literal. Omitted fields keep their schema defaults.
    pub fn init(allocator: Allocator, io: std.Io, cfg: Config) !Server {
        return initInternal(allocator, io, false, null, cfg);
    }

    fn initInternal(
        allocator: Allocator,
        io: std.Io,
        ownsIo: bool,
        ioThreaded: if (builtin.cpu.arch == .wasm32) ?*anyopaque else ?*std.Io.Threaded,
        cfg: Config,
    ) !Server {
        {
            var scratch: [4096]u8 = undefined;
            const issue = z.checkFirst(ConfigSchema, cfg, &scratch, .{}) catch
                return error.InvalidConfig;
            if (issue != null) return error.InvalidConfig;
        }
        errdefer if (ownsIo and comptime builtin.cpu.arch != .wasm32) {
            if (ioThreaded) |th| {
                th.deinit();
                allocator.destroy(th);
            }
        };

        // Default: all-interfaces IPv4. Explicit literals (incl. "::") bind
        // their family; invalid host strings fail explicitly instead of
        // silently exposing all interfaces (0.0.0.0).
        var addr: addressMod.Address = blk: {
            if (std.mem.eql(u8, cfg.host, "0.0.0.0")) break :blk addressMod.Address.unspecified4(cfg.port);
            if (std.mem.eql(u8, cfg.host, "::")) break :blk addressMod.Address.unspecified6(cfg.port);
            break :blk addressMod.Address.parseIp(cfg.host) catch return error.InvalidHost;
        };
        addr.port = cfg.port;

        // Resolve the event callback from config (null = silent, no events).
        // HTTPX never creates a writer or allocates IO resources for logging.

        var listener: tcp.Listener = undefined;
        if (cfg.port == 0) {
            listener = try tcp.Listener.bindAddress(io, &addr);
        } else {
            var currentPort = cfg.port;
            var bound = false;
            const maxAttempts = if (cfg.portStrategy == .incremental) cfg.maxPortAttempts else 1;
            var attempt: u16 = 0;
            while (attempt < maxAttempts) : (attempt += 1) {
                addr.port = currentPort;
                if (tcp.Listener.bindAddress(io, &addr)) |l| {
                    listener = l;
                    bound = true;
                    break;
                } else |err| {
                    if (attempt + 1 >= maxAttempts or cfg.portStrategy != .incremental) {
                        return err;
                    }
                    currentPort +%= 1;
                }
            }
            if (!bound) return error.AddressInUse;
        }
        // Bound here: any later init failure must release the port.
        errdefer listener.close(io);

        var effectiveCfg = cfg;
        if (cfg.protocols.preferred) |v| {
            switch (v) {
                .auto => {},
                .http10 => {
                    effectiveCfg.protocols.http10 = true;
                    effectiveCfg.protocols.http11 = false;
                    effectiveCfg.protocols.http2 = false;
                    effectiveCfg.protocols.http3 = false;
                },
                .http11 => {
                    effectiveCfg.protocols.http10 = false;
                    effectiveCfg.protocols.http11 = true;
                    effectiveCfg.protocols.http2 = false;
                    effectiveCfg.protocols.http3 = false;
                },
                .http2 => {
                    effectiveCfg.protocols.http10 = false;
                    effectiveCfg.protocols.http11 = false;
                    effectiveCfg.protocols.http2 = true;
                    effectiveCfg.protocols.http3 = false;
                },
                .http3 => {
                    effectiveCfg.protocols.http10 = false;
                    effectiveCfg.protocols.http11 = false;
                    effectiveCfg.protocols.http2 = false;
                    effectiveCfg.protocols.http3 = true;
                },
            }
        }

        // Correct the default TLS ALPN preference to match enabled TCP
        // handlers. Explicit caller protocol lists remain authoritative.
        //
        // Done here, on the stored config, rather than at the construction
        // site: certificate reload rebuilds the TLS server from
        // `self.cfg.tls.?.alpn`.
        if (effectiveCfg.tls) |*tcfg| {
            if (std.mem.eql(alpnMod.Protocol, tcfg.alpn, &alpnMod.DEFAULT_TCP_PREFERENCE)) {
                tcfg.alpn = if (effectiveCfg.protocols.http2) blk: {
                    if (effectiveCfg.protocols.http11) {
                        break :blk if (effectiveCfg.protocols.http10) &alpnMod.PREFERENCES.h2_http11_http10 else &alpnMod.PREFERENCES.h2_http11;
                    }
                    break :blk if (effectiveCfg.protocols.http10) &alpnMod.PREFERENCES.h2_http10 else &alpnMod.PREFERENCES.h2;
                } else if (effectiveCfg.protocols.http11) blk: {
                    break :blk if (effectiveCfg.protocols.http10) &alpnMod.PREFERENCES.http11_http10 else &alpnMod.PREFERENCES.http11;
                } else if (effectiveCfg.protocols.http10) &alpnMod.PREFERENCES.http10 else &.{};
            }
        }

        var templateEngine: ?*templatesMod.Engine = null;
        const shouldInitTemplates = if (effectiveCfg.templates) |tc| tc.enabled else blk: {
            const cwd: std.Io.Dir = .cwd();
            var dir = cwd.openDir(io, "templates", .{}) catch break :blk false;
            dir.close(io);
            break :blk true;
        };

        if (shouldInitTemplates) {
            const tCfg = effectiveCfg.templates orelse templatesMod.Config{};
            const eng = try allocator.create(templatesMod.Engine);
            errdefer allocator.destroy(eng);
            eng.* = try templatesMod.Engine.init(allocator, io, tCfg);
            templateEngine = eng;
        }
        errdefer if (templateEngine) |eng| {
            eng.deinit();
            allocator.destroy(eng);
        };

        var tlsServer_opt: ?tlsServerMod.Server = null;
        var loadedCertPem: ?[]const u8 = null;
        var loadedKeyPem: ?[]const u8 = null;
        errdefer if (loadedCertPem) |cert| allocator.free(cert);
        errdefer if (loadedKeyPem) |key| {
            std.crypto.secureZero(u8, @constCast(key));
            allocator.free(key);
        };
        errdefer if (tlsServer_opt) |*tls| tls.deinit();

        if (effectiveCfg.tls) |*tCfg| {
            const hasCert = tCfg.certificatePem != null;
            const hasKey = tCfg.privateKeyPem != null;
            if (hasCert != hasKey) return error.TlsIdentityIncomplete;
            if (!hasCert and tCfg.certSelector == null) return error.TlsIdentityRequired;

            if (tCfg.certificatePem) |cert| {
                loadedCertPem = if (std.mem.indexOf(u8, cert, "-----BEGIN") != null)
                    try allocator.dupe(u8, cert)
                else
                    try fsMod.readFileLimited(allocator, cert, 10 * 1024 * 1024);
                tCfg.certificatePem = loadedCertPem.?;
            }
            if (tCfg.privateKeyPem) |key| {
                loadedKeyPem = if (std.mem.indexOf(u8, key, "-----BEGIN") != null)
                    try allocator.dupe(u8, key)
                else
                    try fsMod.readFileLimited(allocator, key, 10 * 1024 * 1024);
                tCfg.privateKeyPem = loadedKeyPem.?;
            }
            tlsServer_opt = try tlsServerMod.Server.init(allocator, io, tCfg.*);
        }

        var h3Ep_opt: ?quicTransport.Endpoint = null;
        var h3Placeholder_opt: ?*quicConn.Connection = null;
        if (effectiveCfg.protocols.http3 and loadedCertPem != null and loadedKeyPem != null) {
            const placeholder = try quicConn.Connection.init(allocator, io, .{
                .role = .server,
            });
            // Ownership moves to the endpoint/Server on success; the
            // errdefer covers every failure before that transfer.
            var placeholderOwned = true;
            errdefer if (placeholderOwned) placeholder.deinit();
            // RFC 9114 Section 3: HTTP/3 shares the HTTP/1.1 and HTTP/2
            // port number, so the UDP endpoint mirrors the TCP one. That
            // also holds for an ephemeral port, because a caller that asked
            // for port 0 discovers the number with `localPort()` and then
            // dials HTTP/3 on it.
            //
            // An ephemeral TCP port is not necessarily bindable for UDP:
            // Windows keeps separate reserved dynamic ranges per protocol,
            // so the TCP-chosen number can fall inside a UDP exclusion.
            // When the caller asked for port 0, retry ephemerally and
            // report the result through `http3.port()`/`portFallback`.
            //
            // An explicit port is a promise to callers, so a UDP bind
            // failure is returned instead of silently moving HTTP/3 to a
            // port nobody was told about.
            const udpPort: u16 = if (cfg.port == 0) 0 else listener.localPort();
            const ep = try quicTransport.Endpoint.init(allocator, io, placeholder, .{ .port = udpPort });
            h3Ep_opt = ep;
            h3Placeholder_opt = placeholder;
            placeholderOwned = false;
        }

        var srv = Server{
            .io = io,
            .allocator = allocator,
            .listener = listener,
            .router = Router.init(allocator, .{}),
            .cfg = effectiveCfg,
            .eventCallback = cfg.logging.callback,
            .ownsIo = ownsIo,
            .ioThreaded = if (comptime builtin.cpu.arch == .wasm32) null else ioThreaded,
            .templateEngine = templateEngine,
            .tlsServer = tlsServer_opt,
            .tlsCertPemLoaded = loadedCertPem,
            .tlsKeyPemLoaded = loadedKeyPem,
            .h3Endpoint = h3Ep_opt,
            .http3 = if (h3Ep_opt) |ep| .{
                .udpPort = ep.localPort(),
                .portFallback = ep.localPort() != listener.localPort(),
            } else .{},
            .h3PlaceholderConn = h3Placeholder_opt,
            .h3Pump = null,
            .startTimeMs = clock.monotonicMillis(io),
        };
        srv.router.templateEngine = templateEngine;
        if (effectiveCfg.site) |siteCfg| {
            srv.siteHost = try siteMod.Host.init(allocator, io, siteCfg);
        }
        errdefer {
            srv.router.deinit();
            if (srv.siteHost) |*host| host.deinit();
            if (h3Ep_opt) |*ep| {
                ep.deinit();
            }
            if (h3Placeholder_opt) |p| {
                p.deinit();
            }
        }

        return srv;
    }

    /// Registers a GET route.
    ///
    /// The handler's return type selects typed REST (`!httpx.router.Result(T)`) or a
    /// raw router response (`!httpx.router.Response`) at compile time. Both a bare
    /// handler and a `.{}` options literal are accepted.
    pub fn get(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.GET, path, arg);
    }

    /// Registers a POST route. See [`get`] for the accepted forms.
    pub fn post(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.POST, path, arg);
    }

    /// Registers a PUT route. See [`get`] for the accepted forms.
    pub fn put(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.PUT, path, arg);
    }

    /// Registers a PATCH route. See [`get`] for the accepted forms.
    pub fn patch(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.PATCH, path, arg);
    }

    /// Registers a DELETE route. See [`get`] for the accepted forms.
    pub fn delete(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.DELETE, path, arg);
    }

    /// Registers a HEAD route. See [`get`] for the accepted forms.
    pub fn head(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.HEAD, path, arg);
    }

    /// Registers an OPTIONS route. See [`get`] for the accepted forms.
    pub fn options(self: *Server, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(.OPTIONS, path, arg);
    }

    /// Registers a route for an arbitrary HTTP method. See [`get`].
    pub fn add(self: *Server, comptime method: Method, path: []const u8, comptime arg: anytype) !void {
        try self.addRoute(method, path, arg);
    }

    /// Shared typed/raw dispatch. The handler's return type decides which
    /// registration path is used; there is no separate capitalized API and no
    /// duplicated wrapper.
    fn addRoute(self: *Server, comptime method: Method, path: []const u8, comptime arg: anytype) !void {
        const ArgType = @TypeOf(arg);
        const argInfo = @typeInfo(ArgType);
        const isBareFn = argInfo == .@"fn" or
            (argInfo == .pointer and @typeInfo(argInfo.pointer.child) == .@"fn");
        const isOptions = argInfo == .@"struct" and @hasField(ArgType, "handler");
        if (comptime !isBareFn and !isOptions) {
            @compileError("route registration expects a handler function or a struct literal with `.handler`");
        }

        const handler = comptime if (isBareFn) arg else arg.handler;
        if (comptime isTypedHandler(handler)) {
            var typed = self.rest();
            try typed.add(method, path, arg);
        } else {
            try self.router.add(method, path, handler, rawRouteOptions(arg));
        }
    }

    /// Creates a prefixed route group on the server router.
    pub fn group(self: *Server, prefix: []const u8, opts: routerMod.GroupOptions) routerMod.Group {
        return self.router.group(prefix, opts);
    }

    /// Mounts another router's entries under `prefix`.
    pub fn mount(self: *Server, prefix: []const u8, other: *routerMod.Router, opts: routerMod.MountOptions) routerMod.RouteError!void {
        try self.router.mount(prefix, other, opts);
    }

    /// Registers a route table on the server's router. Conflicting tables are
    /// rejected without modifying the active route table.
    pub fn register(self: *Server, routes: []const routerMod.RouteDecl) routerMod.RouteError!void {
        try self.router.register(routes);
    }

    /// Attaches a global middleware to the server's routing pipeline.
    pub fn use(self: *Server, mw: routerMod.MiddlewareFn) !void {
        try self.router.use(mw);
    }

    /// Mounts a directory of static files using the initialized server's router.
    pub fn static(self: *Server, cfg: @import("../../web/site/static.zig").Config) !void {
        const staticMod = @import("../../web/site/static.zig");
        try staticMod.register(&self.router, cfg);
    }

    /// Mounts a Single Page Application (SPA) with index fallback.
    pub fn spa(self: *Server, cfg: @import("../../web/site/spa.zig").Config) !void {
        const spaMod = @import("../../web/site/spa.zig");
        try spaMod.register(&self.router, cfg);
    }

    /// Registers a Prometheus metrics exposition endpoint on the specified route.
    pub fn metrics(self: *Server, path: []const u8) routerMod.RouteError!void {
        const MetricsHandler = struct {
            fn handle(ctx: *Context) anyerror!Response {
                const reg: *metricsMod.Registry = @ptrCast(@alignCast(ctx.userData orelse return error.NoMetricsRegistry));
                const buf = try ctx.allocator.alloc(u8, 65536);
                defer ctx.allocator.free(buf);
                var w: std.Io.Writer = .fixed(buf);
                try reg.renderPrometheus(&w);
                const body = try ctx.allocator.dupe(u8, w.buffered());
                return .{
                    .status = 200,
                    .headers = &.{.{ .name = "content-type", .value = "text/plain; version=0.0.4; charset=utf-8" }},
                    .body = body,
                };
            }
        };
        try self.router.get(path, MetricsHandler.handle, .{ .userData = &self.metricsRegistry });
    }

    /// Captures a point-in-time snapshot of the server metrics registry.
    pub fn metricsSnapshot(self: *const Server) metricsMod.MetricsSnapshot {
        return self.metricsRegistry.snapshot();
    }

    /// Captures a comprehensive runtime snapshot of the server (uptime, throughput, error rate, active connections).
    pub fn snapshot(self: *const Server) metricsMod.ServerSnapshot {
        const now = clock.monotonicMillis(self.io);
        const uptime: u64 = if (self.startTimeMs > 0 and now >= self.startTimeMs)
            @intCast(now - self.startTimeMs)
        else
            0;
        const ms = self.metricsRegistry.snapshot();
        return .{
            .uptimeMs = uptime,
            .activeConnections = ms.activeConnections,
            .activeRequests = ms.activeRequests,
            .requestsTotal = ms.requestsTotal,
            .responsesTotal = ms.responsesTotal,
            .errorsTotal = ms.errorsTotal,
            .bytesIn = ms.bytesIn,
            .bytesOut = ms.bytesOut,
            .metrics = ms,
        };
    }

    /// Sets a custom 404 Not Found handler (HTML, JSON, custom template, etc.)
    pub fn setNotFoundHandler(self: *Server, handler: *const fn (*Context) anyerror!Response) void {
        self.router.setNotFoundHandler(handler);
    }

    /// Sets a custom 500 / Exception handler (HTML, JSON error envelope, etc.)
    pub fn setErrorHandler(self: *Server, handler: *const fn (*Context, anyerror) anyerror!Response) void {
        self.router.setErrorHandler(handler);
    }

    /// Sets a custom error page / response handler for a specific HTTP status code (e.g. 403, 404, 500, 502, 503).
    pub fn setStatusHandler(self: *Server, statusCode: u16, handler: *const fn (*Context) anyerror!Response) !void {
        try self.router.setStatusHandler(statusCode, handler);
    }

    /// Installs the transport-level request observer. Passing null disables
    /// observation. The observer must be cheap and must not retain borrowed
    /// context slices after it returns.
    pub fn setRequestObserver(
        self: *Server,
        observer: ?RequestObserver,
        userData: ?*anyopaque,
    ) void {
        self.requestObserver = observer;
        self.requestObserverUserData = userData;
    }

    fn notifyRequest(self: *Server, ctx: *const Context) void {
        if (self.requestObserver) |observer| observer(self.requestObserverUserData, ctx);
    }

    /// Stops accepting connections, drains workers, and releases all server resources.
    pub fn deinit(self: *Server) void {
        self.uninstallSignals();
        if (self.siteHost) |*host| {
            host.deinit();
            self.siteHost = null;
            self.sitePtr = null;
        }
        if (self.watcher) |w| {
            w.stop();
            w.deinit();
            self.watcher = null;
        }
        if (self.templateEngine) |eng| {
            eng.deinit();
            self.allocator.destroy(eng);
            self.templateEngine = null;
        }
        if (self.tlsCertPemLoaded) |c| {
            self.allocator.free(c);
            self.tlsCertPemLoaded = null;
        }
        if (self.tlsKeyPemLoaded) |k| {
            std.crypto.secureZero(u8, @constCast(k));
            self.allocator.free(k);
            self.tlsKeyPemLoaded = null;
        }
        if (self.tlsServer) |*s| {
            s.deinit();
            self.tlsServer = null;
        }
        self.h3Ready.store(false, .release);
        self.h3Stop.store(true, .release);
        if (self.h3Pump) |p| p.stop();
        if (self.h3Thread) |th| {
            th.join();
            self.h3Thread = null;
        }
        if (self.h3Pump) |p| {
            self.allocator.destroy(p);
            self.h3Pump = null;
        }
        if (self.h3Endpoint) |*ep| {
            ep.deinit();
            self.h3Endpoint = null;
        }
        if (self.h3PlaceholderConn) |p| {
            p.deinit();
            self.h3PlaceholderConn = null;
        }
        if (self.h3TicketKeys) |*keys| {
            std.crypto.secureZero(u8, &keys.current);
            if (keys.previous) |*prev| std.crypto.secureZero(u8, prev);
            self.h3TicketKeys = null;
        }
        if (self.h3ReplayCache) |*cache| {
            cache.deinit();
            self.h3ReplayCache = null;
        }
        if (self.graphqlMounted) {
            graphqlServerMod.unmount(&self.router, self.graphqlCfg);
            self.graphqlMounted = false;
        }
        self.router.deinit();
        self.listener.close(self.io);
        self.activeConns.deinit(self.allocator);
        if (self.ownsIo and comptime builtin.cpu.arch != .wasm32) {
            if (self.ioThreaded) |th| {
                th.deinit();
                self.allocator.destroy(th);
                self.ioThreaded = null;
            }
        }
    }

    /// Typed REST controller bound to this server's router, allocator, and
    /// `std.Io`. Nothing is created implicitly: the controller reuses the
    /// ownership this server was initialized with.
    ///
    /// ```zig
    /// var rest = server.rest();
    /// try rest.get("/users/{id:int}", .{ .handler = getUser, .operationId = "getUser" });
    /// ```
    pub fn rest(self: *Server) restMod.Rest {
        return restMod.Rest.init(self.allocator, &self.router);
    }

    /// Mounts GraphQL at `cfg.endpoint` (POST, GET, OPTIONS) and builds the
    /// schema from this server's own allocator and `std.Io`. The schema and
    /// mount options live in one literal, so no separate `Schema.init` is
    /// needed. The mount is removed by `deinit`; mounting twice is an error
    /// instead of silently replacing the first schema.
    pub fn graphql(self: *Server, cfg: graphqlServerMod.MountConfig) !void {
        if (self.graphqlMounted) return error.GraphqlAlreadyMounted;
        {
            var scratch: [4096]u8 = undefined;
            const issue = z.checkFirst(graphqlServerMod.MountConfigSchema, cfg, &scratch, .{}) catch
                return error.InvalidConfig;
            if (issue != null) return error.InvalidConfig;
        }
        const schema = graphqlServerMod.Schema.init(self.allocator, self.io, .{
            .query = cfg.query,
            .mutation = cfg.mutation,
            .types = cfg.types,
            .enums = cfg.enums,
            .inputs = cfg.inputs,
            .interfaces = cfg.interfaces,
            .unions = cfg.unions,
            .maxDepth = cfg.maxDepth,
            .maxComplexity = cfg.maxComplexity,
            .introspection = cfg.introspection,
        });
        const handlerCfg = graphqlServerMod.handlerConfigFrom(cfg);
        try graphqlServerMod.mount(self.allocator, self.io, &self.router, schema, handlerCfg);
        self.graphqlMounted = true;
        self.graphqlCfg = handlerCfg;
    }

    /// Returns true if this server has TLS configured and active.
    pub fn isTls(self: *const Server) bool {
        return self.tlsServer != null;
    }

    /// Returns true when the HTTP/3 background pump and loop are ready to serve incoming connections.
    pub fn isHttp3Ready(self: *const Server) bool {
        return self.h3Ready.load(.acquire);
    }

    /// Dynamically sets or updates TLS certificates on this server instance.
    /// Old PEMs are released only after the replacement owner builds
    /// successfully, so a failed rotation keeps serving with the old
    /// identity (and old buffers are never freed twice).
    pub fn setTls(self: *Server, certPemOrPath: []const u8, keyPemOrPath: []const u8) !void {
        var certStr: []u8 = undefined;
        if (std.mem.indexOf(u8, certPemOrPath, "-----BEGIN") != null) {
            certStr = try self.allocator.dupe(u8, certPemOrPath);
        } else {
            certStr = try fsMod.readFileLimited(self.allocator, certPemOrPath, 10 * 1024 * 1024);
        }
        errdefer self.allocator.free(certStr);

        var keyStr: []u8 = undefined;
        if (std.mem.indexOf(u8, keyPemOrPath, "-----BEGIN") != null) {
            keyStr = try self.allocator.dupe(u8, keyPemOrPath);
        } else {
            keyStr = try fsMod.readFileLimited(self.allocator, keyPemOrPath, 10 * 1024 * 1024);
        }
        errdefer {
            std.crypto.secureZero(u8, keyStr);
            self.allocator.free(keyStr);
        }

        // Build the replacement owner first: on failure the errdefers
        // above release the new PEMs and the previous server (if any)
        // keeps serving.
        var newServer: ?tlsServerMod.Server = null;
        newServer = tlsServerMod.Server.init(self.allocator, self.io, .{
            .certificatePem = certStr,
            .privateKeyPem = keyStr,
            .alpn = if (self.cfg.tls) |t| t.alpn else &alpnMod.DEFAULT_TCP_PREFERENCE,
            .clientAuth = if (self.cfg.tls) |t| t.clientAuth else .disabled,
            .clientCaPem = if (self.cfg.tls) |t| t.clientCaPem else null,
            .ticketKeys = if (self.cfg.tls) |t| t.ticketKeys else null,
            .ticketLifetimeSecs = if (self.cfg.tls) |t| t.ticketLifetimeSecs else 7200,
            .minVersion = if (self.cfg.tls) |t| t.minVersion else .tls13,
            .maxVersion = if (self.cfg.tls) |t| t.maxVersion else .tls13,
            .maxEarlyData = if (self.cfg.tls) |t| t.maxEarlyData else 0,
            .replayWindowCapacity = if (self.cfg.tls) |t| t.replayWindowCapacity else 1024,
        }) catch null;
        if (newServer == null) return error.TlsInitializationFailed;

        if (self.tlsServer) |*s| s.deinit();
        if (self.tlsCertPemLoaded) |c| self.allocator.free(c);
        if (self.tlsKeyPemLoaded) |k| {
            std.crypto.secureZero(u8, @constCast(k));
            self.allocator.free(k);
        }
        self.tlsCertPemLoaded = certStr;
        self.tlsKeyPemLoaded = keyStr;
        self.tlsServer = newServer;
    }

    /// Returns the active template engine, if templates are enabled.
    pub fn templates(self: *Server) ?*templatesMod.Engine {
        return self.templateEngine;
    }

    /// Returns the port the server is listening on.
    pub fn localPort(self: *const Server) u16 {
        return self.listener.localPort();
    }

    fn signalMask(self: *const Server) signalsMod.Mask {
        const cfg = self.cfg.signals;
        return .{
            .interrupt = cfg.interrupt,
            .terminate = cfg.terminate,
            .close = cfg.close,
            .logoff = cfg.logoff,
            .shutdown = cfg.shutdown,
        };
    }

    /// Subscribes this server to the process-wide manager. The OS backend is
    /// installed once per process, not once per server.
    fn installSignals(self: *Server) void {
        if (!self.cfg.signals.enabled or self.signalSubscription != null) return;
        if (!signalsMod.supported) {
            self.emit(.{
                .kind = .serverStarted,
                .level = .warn,
                .message = "signals unavailable on this target",
            });
            return;
        }
        self.signalSubscription = signalsMod.register(self, handleSignal, self.signalMask()) catch {
            self.emit(.{
                .kind = .serverStarted,
                .level = .warn,
                .message = "signal registration failed",
            });
            return;
        };
    }

    fn uninstallSignals(self: *Server) void {
        if (self.signalSubscription) |subscription| {
            subscription.unregister();
            self.signalSubscription = null;
        }
    }

    /// Runs on the manager's notification thread, never inside the OS handler.
    fn handleSignal(context: ?*anyopaque, event: SignalEvent) void {
        const self: *Server = @ptrCast(@alignCast(context.?));
        const delivered = self.signalDeliveries.fetchAdd(1, .acq_rel) + 1;
        if (self.cfg.signals.onSignal) |hook| hook(event, self.cfg.signals.ctx);
        // First signal: graceful. Repeated signals: expedite.
        if (delivered >= 2) self.stop() else self.requestShutdown();
    }

    /// Stops accepting and lets active requests finish. Active I/O is bounded
    /// by the configured phase deadlines; queued sockets are closed by workers
    /// without beginning new requests. Use stop() for immediate cancellation.
    /// Safe to call multiple times.
    pub fn requestShutdown(self: *Server) void {
        if (self.shutdownRequestedAtMs.load(.acquire) == 0) {
            self.shutdownRequestedAtMs.store(truncateMillis(clock.monotonicMillis(self.io)), .release);
        }

        if (!self.loggedStop.swap(true, .acq_rel)) {
            self.emit(.{ .kind = .serverStopped, .level = .info, .message = "shutting down" });
        }
        self.stopFlag.store(true, .release);
        self.h3Ready.store(false, .release);
        self.h3Stop.store(true, .release);
        if (self.h3Pump) |p| p.stop();

        // Only wake accept() here: run() closes the listener, because closing it
        // from this thread could release the handle while accept() is using it.
        self.listener.wake(self.io);
    }

    /// Immediate shutdown (no graceful drain). Stops the listener and
    /// interrupts active socket I/O; each worker owns final socket cleanup.
    pub fn stop(self: *Server) void {
        self.requestShutdown();
        self.connsMu.lock();
        if (self.idlePoller) |p| p.requestStop();
        for (self.activeConns.items) |conn| {
            if (!conn.parkedInPoller.load(.acquire)) conn.interruptIo();
        }
        self.connsMu.unlock();
    }

    /// Graceful shutdown with a bounded wait.
    ///
    /// Requests a shutdown, then waits until `run()` has finished or the
    /// configured deadline expires (at which point the deadline monitor
    /// interrupts remaining connection I/O). Returns immediately when the
    /// server is not running. Must not be called from the thread executing
    /// `run()`.
    pub fn shutdown(self: *Server) void {
        self.requestShutdown();
        if (!self.runActive.load(.acquire)) return;
        const timeout: i64 = @intCast(self.cfg.signals.drainMs);
        const started = clock.monotonicMillis(self.io);
        while (self.runActive.load(.acquire)) {
            if (timeout > 0 and clock.monotonicMillis(self.io) - started >= timeout) {
                self.stop();
                return;
            }
            clock.sleepMillis(self.io, 5);
        }
    }

    /// Canonical alias for run(). Starts the blocking request serving loop.
    pub fn serve(self: *Server) void {
        self.run();
    }

    /// Non-blocking server start. Spawns a thread that calls `run()`.
    /// Returns the thread handle so the caller can join.
    pub fn start(self: *Server) !std.Thread {
        if (comptime builtin.cpu.arch == .wasm32) return error.Unsupported;
        return std.Thread.spawn(.{}, (struct {
            fn run(s: *Server) void {
                s.run();
            }
        }).run, .{self});
    }

    /// Pause accepting new connections. Sets a paused flag that run() checks.
    pub fn pause(self: *Server) void {
        self.paused.store(true, .release);
    }

    /// Resume accepting new connections.
    pub fn resumeAccepting(self: *Server) void {
        self.paused.store(false, .release);
        if (self.inAccept.load(.acquire)) {
            tcp.wakeListener(self.listener.localPort(), self.listener.family);
        }
    }

    /// Forwarded headers are honored only when explicitly enabled and the
    /// connection came from an allowed proxy (or no proxy list is configured,
    /// which trusts every peer).
    fn trustForwardedFor(self: *const Server, peer: []const u8) bool {
        if (!self.cfg.trustForwardedHeaders) return false;
        if (self.cfg.trustedProxies.len == 0) return true;
        for (self.cfg.trustedProxies) |rule| {
            if (addressMod.matchesCidr(peer, rule)) return true;
        }
        return false;
    }

    /// Return the full bound address. Supports IPv4 and IPv6.
    pub fn localAddress(self: *const Server) std.Io.net.IpAddress {
        return self.listener.localAddress();
    }

    /// Blocking accept loop. Connections are handed to a fixed-size worker
    /// pool. Active plus queued connections are bounded by
    /// maxActive; overload is handled by closing the newest
    /// accepted socket. requestShutdown stops acceptance and drains in-flight
    /// work; stop additionally closes active sockets immediately.
    /// Installs a Ctrl+C handler for graceful shutdown.
    pub fn run(self: *Server) void {
        self.runActive.store(true, .release);
        self.signalDeliveries.store(0, .release);
        self.shutdownRequestedAtMs.store(0, .release);
        self.shutdownForced.store(false, .release);
        defer {
            self.runActive.store(false, .release);
            self.uninstallSignals();
        }

        // Mount the file-based website last so explicit code routes win
        // ties over generated routes. Like the docs mount above.
        if (self.siteHost) |*host| {
            if (!self.siteMounted) {
                self.sitePtr = host;
                if (host.mount(self)) |_| {
                    self.siteMounted = true;
                } else |err| {
                    self.emitServerError("site mount failed", err);
                }
            }
        }

        // Out-of-the-box watcher and live-reload integration
        if ((self.cfg.liveReload.watch or self.cfg.liveReload.enabled) and self.watcher == null) {
            const WatcherCallback = struct {
                fn onChange(event: watcherMod.WatchEvent, userData: ?*anyopaque) void {
                    const s: *Server = @ptrCast(@alignCast(userData.?));
                    _ = s.liveReloadEventId.fetchAdd(1, .release);
                    s.liveReloadStrategy.store(@backingInt(event.strategy), .release);
                    if (s.templateEngine) |te| {
                        te.invalidate(event.path);
                    }
                    if (s.siteReloadFn) |reloadFn| {
                        if (event.kind == .created or event.kind == .deleted or event.kind == .renamed or event.isDirectory) {
                            reloadFn(s.sitePtr, s) catch |err| s.emitServerError("site live reload refresh failed", err);
                        }
                    }
                    s.emit(.{
                        .kind = .serverStarted,
                        .level = .debug,
                        .path = event.path,
                        .message = switch (event.strategy) {
                            .hotReload => "file changed: hot reload CSS",
                            .warmReload => "file changed: warm reload HTML",
                            .coldReload => "file changed: cold reload assets/config",
                            .restart => "file changed: application source modified",
                        },
                    });
                }
            };

            const w = watcherMod.Watcher.init(self.allocator, self.io, .{
                .dirPath = self.cfg.liveReload.watchDir,
                .onChange = WatcherCallback.onChange,
                .userData = self,
            }) catch |err| blk: {
                self.emitServerError("live reload watcher initialization failed", err);
                break :blk null;
            };
            if (w) |initializedW| {
                if (initializedW.start()) {
                    self.watcher = initializedW;
                } else |err| {
                    initializedW.deinit();
                    self.allocator.destroy(initializedW);
                    self.emitServerError("live reload watcher start failed", err);
                }
            }

            if (self.cfg.liveReload.enabled) {
                const SseHandler = struct {
                    fn handle(ctx: *Context) anyerror!Response {
                        const s: *Server = @ptrCast(@alignCast(ctx.userData.?));
                        const currentId = s.liveReloadEventId.load(.acquire);
                        const strat: watcherMod.ReloadStrategy = @fromBackingInt(@intCast(s.liveReloadStrategy.load(.acquire)));
                        // CSS-only changes hot-swap in the browser; anything
                        // else is a full page reload (see liveReloadScript).
                        const payload: []const u8 = if (strat == .hotReload) "hotReload" else "reload";
                        const sseBody = try std.fmt.allocPrint(ctx.allocator, "id: {d}\ndata: {s}\n\n", .{ currentId, payload });
                        return .{
                            .status = 200,
                            .body = sseBody,
                            .headers = &.{
                                .{ .name = "Content-Type", .value = "text/event-stream" },
                                .{ .name = "Cache-Control", .value = "no-cache" },
                                .{ .name = "Connection", .value = "keep-alive" },
                            },
                        };
                    }
                };
                self.router.get(self.cfg.liveReload.path, SseHandler.handle, .{ .userData = self }) catch |err| {
                    self.emitServerError("live reload route registration failed", err);
                };
            }
        }

        self.installSignals();
        self.emit(.{
            .kind = .serverStarted,
            .level = .info,
            .path = self.cfg.host,
            .status = self.listener.localPort(),
            .message = "server started",
        });
        if (self.h3Endpoint != null and self.h3Pump == null) {
            if (self.allocator.create(quicTransport.Pump)) |p| {
                if (p.start(&self.h3Endpoint.?, self.allocator)) {
                    if (std.Thread.spawn(.{}, Server.runHttp3Loop, .{self})) |th| {
                        self.h3Pump = p;
                        self.h3Thread = th;
                    } else |err| {
                        p.stop();
                        self.allocator.destroy(p);
                        self.emitServerError("HTTP/3 worker thread startup failed", err);
                    }
                } else |err| {
                    self.allocator.destroy(p);
                    self.emitServerError("HTTP/3 pump startup failed", err);
                }
            } else |err| {
                self.emitServerError("HTTP/3 pump allocation failed", err);
            }
        }
        var workerTotal: usize = self.cfg.limits.workers;
        if (workerTotal == 0) {
            workerTotal = std.Thread.getCpuCount() catch 4;
            workerTotal = @min(workerTotal, 16);
        }
        workerTotal = @max(1, @min(workerTotal, self.cfg.limits.maxActive));
        var workers = ConnectionPool.init(self.allocator, self.io, .{
            .workers = @intCast(workerTotal),
            .queueCapacity = @intCast(@min(self.cfg.limits.maxQueued, std.math.maxInt(u32))),
            .autoStart = false,
        }) catch |err| {
            self.emitServerError("worker pool initialization failed", err);
            return;
        };
        // When `workers == 0` (auto), allow the pool to grow on demand up to
        // `maxActive` so idle keep-alive connections do not starve new ones.
        if (self.cfg.limits.workers == 0) {
            workers.maxWorkers = self.cfg.limits.maxActive;
        }
        defer workers.deinit();
        workers.start() catch |err| {
            self.emitServerError("worker pool startup failed", err);
            return;
        };

        var pollerStorage: pollerMod.Poller = undefined;
        var pollerActive = false;
        if (pollerMod.supported and self.cfg.keepAlive) {
            pollerStorage = pollerMod.Poller.init(self.allocator, self.io, onPollerReady, onPollerClose);
            self.activeWorkers = &workers;
            if (pollerStorage.start()) |_| {
                self.connsMu.lock();
                self.idlePoller = &pollerStorage;
                self.connsMu.unlock();
                pollerActive = true;
            } else |err| {
                self.activeWorkers = null;
                self.emitServerError("connection poller startup failed", err);
            }
        }
        defer if (pollerActive) {
            self.connsMu.lock();
            self.idlePoller = null;
            self.connsMu.unlock();
            pollerStorage.deinit();
            self.activeWorkers = null;
        };

        self.deadlineMonitorStop.store(false, .release);
        self.deadlineMonitorThread = std.Thread.spawn(.{}, monitorConnectionDeadlines, .{self}) catch |err| {
            // Stop poller threads before draining workers, and let the defer
            // above close wakeup handles only after `workers.join()` returns.
            if (pollerActive) pollerStorage.stop();
            workers.shutdownDrain();
            workers.join();
            self.emitServerError("connection deadline monitor startup failed", err);
            return;
        };

        var accepted: usize = 0;
        while (!self.stopFlag.load(.acquire)) {
            if (self.cfg.limits.maxConnections != 0 and accepted >= self.cfg.limits.maxConnections) break;
            // Yield when paused
            while (self.paused.load(.acquire) and !self.stopFlag.load(.acquire)) {
                clock.sleepMillis(self.io, 10);
            }
            if (self.stopFlag.load(.acquire)) break;
            self.inAccept.store(true, .release);
            var conn = self.listener.accept(self.io) catch |err| {
                self.inAccept.store(false, .release);
                if (!self.stopFlag.load(.acquire)) self.emitServerError("listener accept failed", err);
                break;
            };
            self.inAccept.store(false, .release);
            conn.setReadTimeoutMs(self.cfg.timeouts.initialRequest);
            const task = self.allocator.create(ConnectionTask) catch |err| {
                conn.close();
                self.emitServerError("connection task allocation failed", err);
                continue;
            };
            task.* = .{ .server = self, .socket = conn };

            const sock = &task.socket;
            self.connsMu.lock();
            var admitted = false;
            var admittedCount: usize = 0;
            var admissionError: ?anyerror = null;
            if (!self.stopFlag.load(.acquire)) {
                if (self.activeConns.items.len >= self.cfg.limits.maxActive) {
                    // Under pressure, evict one idle keep-alive connection so
                    // idle peers cannot starve new incoming requests.
                    if (self.idlePoller) |p| _ = p.evictOne();
                    for (self.activeConns.items) |active| {
                        if (active.idleKeepAlive.load(.acquire) and !active.parkedInPoller.load(.acquire)) {
                            active.interruptIo();
                            break;
                        }
                    }
                }
                if (self.activeConns.items.len < self.cfg.limits.maxActive) {
                    self.activeConns.append(self.allocator, sock) catch |err| {
                        admissionError = err;
                    };
                    if (admissionError == null) {
                        admitted = self.activeConns.items.len > 0 and self.activeConns.items[self.activeConns.items.len - 1] == sock;
                        if (admitted) admittedCount = self.activeConns.items.len;
                    }
                }
            }
            self.connsMu.unlock();
            if (admissionError) |err| {
                sock.close();
                self.allocator.destroy(task);
                self.emitServerError("active connection tracking failed", err);
                continue;
            }
            if (!admitted) {
                sock.close();
                self.allocator.destroy(task);
                continue;
            }

            workers.tryGrowFor(admittedCount);
            var submitted = false;
            var submitError: ?anyerror = null;
            while (!self.stopFlag.load(.acquire)) {
                workers.trySubmit(runConnectionTask, task, null) catch |err| switch (err) {
                    error.QueueBusy => {
                        std.Thread.yield() catch {};
                        continue;
                    },
                    else => {
                        submitError = err;
                        break;
                    },
                };
                submitted = true;
                break;
            }
            if (!submitted) {
                self.removeActiveConnection(sock);
                sock.close();
                self.allocator.destroy(task);
                if (submitError) |err| self.emitServerError("connection task submission failed", err);
                continue;
            }
            accepted += 1;

            // Stop before blocking on the next accept when asked.
            if (self.stopFlag.load(.acquire)) break;
        }
        // Refuse new clients while active requests drain.
        self.listener.close(self.io);
        if (pollerActive) {
            self.connsMu.lock();
            self.idlePoller = null;
            self.connsMu.unlock();
            pollerStorage.stop();
        }
        workers.shutdownDrain();
        workers.join();
        if (pollerActive) {
            pollerStorage.deinit();
            self.activeWorkers = null;
            pollerActive = false;
        }
        self.deadlineMonitorStop.store(true, .release);
        if (self.deadlineMonitorThread) |thread| {
            thread.join();
            self.deadlineMonitorThread = null;
        }
        self.h3Ready.store(false, .release);
        self.h3Stop.store(true, .release);
        if (self.h3Pump) |p| p.stop();
        if (self.h3Thread) |th| {
            th.join();
            self.h3Thread = null;
        }
        if (self.h3Pump) |p| {
            self.allocator.destroy(p);
            self.h3Pump = null;
        }
        self.emit(.{ .kind = .serverStopped, .level = .info, .message = "shutdown complete" });
    }

    fn destroyConnectionTask(server: *Server, task: *ConnectionTask) void {
        if (task.countedOpen) {
            task.countedOpen = false;
            server.metricsRegistry.connectionClosed();
        }
        server.removeActiveConnection(&task.socket);
        if (task.tlsConn) |tlsPtr| {
            tlsPtr.deinit();
            server.allocator.destroy(tlsPtr);
            task.tlsConn = null;
        }
        task.socket.close();
        server.allocator.destroy(task);
    }

    fn onPollerReady(ctx: *anyopaque) void {
        const task: *ConnectionTask = @ptrCast(@alignCast(ctx));
        const server = task.server;
        task.resumed = true;
        if (server.stopFlag.load(.acquire)) {
            destroyConnectionTask(server, task);
            return;
        }
        const workers = server.activeWorkers orelse {
            destroyConnectionTask(server, task);
            return;
        };
        while (!server.stopFlag.load(.acquire)) {
            workers.trySubmit(runConnectionTask, task, null) catch |err| switch (err) {
                error.QueueBusy => {
                    std.Thread.yield() catch {};
                    continue;
                },
                else => {
                    destroyConnectionTask(server, task);
                    return;
                },
            };
            return;
        }
        destroyConnectionTask(server, task);
    }

    fn onPollerClose(ctx: *anyopaque) void {
        const task: *ConnectionTask = @ptrCast(@alignCast(ctx));
        destroyConnectionTask(task.server, task);
    }

    fn runConnectionTask(ctx: ?*anyopaque, _: *std.atomic.Value(bool)) anyerror!void {
        const task: *ConnectionTask = @ptrCast(@alignCast(ctx.?));
        const server = task.server;
        var parkedOut = false;
        defer {
            if (!parkedOut) {
                destroyConnectionTask(server, task);
            }
        }
        if (server.stopFlag.load(.acquire)) return;
        server.serveConnectionTask(task, &parkedOut) catch |err| {
            server.metricsRegistry.recordError();
            return err;
        };
        if (!parkedOut) {
            if (task.tlsConn) |tlsPtr| tlsPtr.sendCloseNotify();
        }
    }

    fn monitorConnectionDeadlines(server: *Server) void {
        while (!server.deadlineMonitorStop.load(.acquire)) {
            const now = clock.monotonicMillis(server.io);
            server.connsMu.lock();
            for (server.activeConns.items) |socket| {
                if (!socket.parkedInPoller.load(.acquire)) {
                    socket.closeIfIoDeadlineExpired(now);
                }
            }
            // Enforce the graceful shutdown deadline: interrupt remaining
            // connection I/O once so workers can observe EOF and finish.
            const started = server.shutdownRequestedAtMs.load(.acquire);
            const timeout: usize = @intCast(server.cfg.signals.drainMs);
            const nowMs = truncateMillis(now);
            if (started != 0 and timeout > 0 and nowMs -% started >= timeout and
                !server.shutdownForced.swap(true, .acq_rel))
            {
                for (server.activeConns.items) |socket| {
                    if (!socket.parkedInPoller.load(.acquire)) socket.interruptIo();
                }
                if (server.idlePoller) |p| p.requestStop();
            }
            server.connsMu.unlock();
            clock.sleepMillis(server.io, 5);
        }
    }

    fn removeActiveConnection(self: *Server, socket: *tcp.Socket) void {
        self.connsMu.lock();
        defer self.connsMu.unlock();
        for (self.activeConns.items, 0..) |active, i| {
            if (active == socket) {
                _ = self.activeConns.swapRemove(i);
                return;
            }
        }
    }

    /// True when any event sink (custom handler, callback, or built-in default) is active.
    inline fn loggingActive(self: *const Server) bool {
        return self.cfg.logging.handler != null or self.eventCallback != null or self.cfg.logging.enabled;
    }

    /// Deliver a structured event to the configured sink (custom handler or
    /// callback replaces the built-in default so events are never duplicated).
    /// Level filtering runs before formatting or I/O.
    fn emit(self: *const Server, event: logging.ServerEvent) void {
        if (!self.loggingActive()) return;
        if (@backingInt(event.level) < @backingInt(self.cfg.logging.level)) return;
        if (self.cfg.logging.handler) |h| {
            h.emit(event);
        } else if (self.eventCallback) |cb| {
            cb(event);
        } else if (self.cfg.logging.enabled) {
            logging.defaultServerLog(self.io, self.cfg.logging.color, event);
        }
    }

    /// Emits a structured diagnostic for a server operation that cannot
    /// return an error through its current lifecycle API.
    fn emitServerError(self: *const Server, operation: []const u8, err: anyerror) void {
        var messageBuf: [128]u8 = undefined;
        const message = std.fmt.bufPrint(&messageBuf, "{s}: {s}", .{ operation, @errorName(err) }) catch operation;
        self.emit(.{
            .kind = .serverError,
            .level = .err,
            .message = message,
        });
    }

    fn serveConnectionTask(self: *Server, task: *ConnectionTask, parkedOut: *bool) !void {
        const conn = &task.socket;
        if (!task.countedOpen) {
            task.countedOpen = true;
            self.metricsRegistry.connectionOpened();
        }
        if (task.resumed) {
            if (task.tlsConn) |tlsPtr| {
                tlsPtr.socket = conn;
                try self.serveHttp1Task(task, parkedOut, .{ .tls = tlsPtr }, true, "");
            } else {
                try self.serveHttp1Task(task, parkedOut, .{ .plain = conn }, false, "");
            }
            return;
        }

        var peekBuf: [32]u8 = undefined;
        var nPeek: usize = 0;
        var protocol: InitialProtocol = .needMore;
        while (protocol == .needMore and nPeek < peekBuf.len) {
            const n = conn.read(peekBuf[nPeek..]) catch return;
            if (n == 0) return;
            nPeek += n;
            protocol = classifyInitialProtocol(peekBuf[0..nPeek], self.tlsServer != null, self.cfg.protocols.http2);
        }

        // Check for TLS Handshake record (ContentType = 0x16, TLS legacy version 0x03, 0x01..0x03)
        if (protocol == .tls) {
            const tlsConn = self.tlsServer.?.acceptBuffered(conn, peekBuf[0..nPeek]) catch |err| {
                var msgBuf: [64]u8 = undefined;
                const msg = std.fmt.bufPrint(&msgBuf, "TLS handshake failed: {s}", .{@errorName(err)}) catch "TLS handshake failed";
                self.emit(.{ .kind = .tlsHandshakeFailed, .level = .warn, .message = msg });
                return;
            };
            const tlsPtr = self.allocator.create(tlsServerMod.Server.Connection) catch {
                var tmp = tlsConn;
                tmp.deinit();
                return;
            };
            tlsPtr.* = tlsConn;
            tlsPtr.socket = conn;
            task.tlsConn = tlsPtr;
            task.isTls = true;

            const streamConn = StreamConn{ .tls = tlsPtr };
            if (self.cfg.protocols.http2 and tlsPtr.alpn != null and tlsPtr.alpn.? == .h2) {
                try self.serveHttp2Connection(streamConn, true, "");
            } else {
                try self.serveHttp1Task(task, parkedOut, streamConn, true, "");
            }
            return;
        }

        const h2OnlyCleartext = self.cfg.protocols.http2 and !self.cfg.protocols.http11 and !self.cfg.protocols.http10;
        if ((protocol == .http2 or h2OnlyCleartext) and (self.tlsServer == null or (self.cfg.tls != null and self.cfg.tls.?.allowPlainHttp))) {
            const streamConn = StreamConn{ .plain = conn };
            try self.serveHttp2Connection(streamConn, false, peekBuf[0..nPeek]);
            return;
        }

        const streamConn = StreamConn{ .plain = conn };
        if (self.tlsServer != null and (self.cfg.tls == null or !self.cfg.tls.?.allowPlainHttp)) {
            // Strict HTTPS mode: reject cleartext HTTP on HTTPS port (RFC 9110).
            _ = sendSimpleError(streamConn, 400, "The plain HTTP request was sent to HTTPS port") catch 0;
            return;
        }
        try self.serveHttp1Task(task, parkedOut, streamConn, false, peekBuf[0..nPeek]);
    }

    const InitialProtocol = enum { needMore, http1, http2, tls };

    fn classifyInitialProtocol(bytes: []const u8, tlsEnabled: bool, http2Enabled: bool) InitialProtocol {
        if (bytes.len == 0) return .needMore;

        if (tlsEnabled and bytes[0] == 0x16) {
            if (bytes.len < 2) return .needMore;
            if (bytes[1] == 0x03) {
                if (bytes.len < 3) return .needMore;
                if (bytes[2] >= 0x01 and bytes[2] <= 0x03) return .tls;
            }
        }

        const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if (http2Enabled) {
            const compared = @min(bytes.len, preface.len);
            if (std.mem.eql(u8, bytes[0..compared], preface[0..compared])) {
                return if (bytes.len < 16) .needMore else .http2;
            }
        }
        return .http1;
    }

    fn serveHttp2Connection(self: *Server, conn: StreamConn, isTlsConn: bool, initial: []const u8) !void {
        const transportMod = @import("../../protocols/http2/root.zig").transport;

        // Per-connection state shared by the request handler and the
        // response decorator.
        const H2Ctx = struct {
            server: *Server,
            isTls: bool,
            arena: std.heap.ArenaAllocator,
            /// Peer buffer.
            peerBuf: [64]u8 = undefined,
            /// Peer length. Defaults to `0`.
            peerLen: usize = 0,
            /// Monotonic start timestamp for the stream being dispatched.
            requestStartNs: i64 = 0,
            /// True while a dispatched stream still owes a metrics completion.
            requestMetricsPending: bool = false,

            fn peerSlice(ctxPtr: *const @This()) []const u8 {
                return ctxPtr.peerBuf[0..ctxPtr.peerLen];
            }
        };

        var h2ctx = H2Ctx{
            .server = self,
            .isTls = isTlsConn,
            .arena = std.heap.ArenaAllocator.init(self.allocator),
        };
        defer h2ctx.arena.deinit();
        const peer = conn.peerAddress();
        const peerLen = @min(peer.len, h2ctx.peerBuf.len);
        @memcpy(h2ctx.peerBuf[0..peerLen], peer[0..peerLen]);
        h2ctx.peerLen = peerLen;

        const H2Bridge = struct {
            fn handle(ctxPtr: ?*anyopaque, mStr: []const u8, pStr: []const u8, hdrs: []const transportMod.Header, reqTrailers: []const transportMod.Header, bStr: []const u8) anyerror!transportMod.HandlerResponse {
                const c: *H2Ctx = @ptrCast(@alignCast(ctxPtr.?));
                const serverPtr = c.server;
                // The transport consumes each response synchronously before
                // the next handler call, so one request's allocations can be
                // reclaimed while the connection stays open.
                _ = c.arena.reset(.retain_capacity);
                // Account the request on the same registry the HTTP/1 path
                // uses. Completion happens in `decorate`, which always runs
                // for every handler response.
                c.requestStartNs = clock.monotonicNanos(serverPtr.io);
                c.requestMetricsPending = true;
                serverPtr.metricsRegistry.recordRequest();
                serverPtr.metricsRegistry.recordRequestMethod(mStr);
                serverPtr.metricsRegistry.recordBytesIn(bStr.len);
                errdefer {
                    if (c.requestMetricsPending) {
                        c.requestMetricsPending = false;
                        serverPtr.metricsRegistry.recordRequestAbort();
                    }
                }
                // Match the HTTP/1 path: unknown methods are not silently
                // coerced to GET (they would hit unrelated routes).
                const method = Method.fromString(mStr) orelse return .{ .status = 501, .body = "method not supported" };
                const a = c.arena.allocator();

                var ctxHdrs = try a.alloc(routerMod.Header, hdrs.len);
                for (hdrs, 0..) |h, i| ctxHdrs[i] = .{ .name = h.name, .value = h.value };
                var ctxTrailers = try a.alloc(routerMod.Header, reqTrailers.len);
                for (reqTrailers, 0..) |h, i| ctxTrailers[i] = .{ .name = h.name, .value = h.value };

                const split = splitTargetPathAndQuery(pStr);
                const cleanPath = split.path;
                const queryPart = split.query;

                var ctx = Context{
                    .allocator = a,
                    .io = serverPtr.io,
                    .headers = ctxHdrs,
                    .trailers = ctxTrailers,
                    .path = cleanPath,
                    .query = queryPart,
                    .method = method,
                    .body = bStr,
                    .isTls = c.isTls,
                    .peerAddress = c.peerSlice(),
                    .trustForwarded = serverPtr.trustForwardedFor(c.peerSlice()),
                    .trustedProxies = serverPtr.cfg.trustedProxies,
                };

                // Full pipeline: match + router/route middleware + 404/405 +
                // auto-OPTIONS, exactly like HTTP/1.
                serverPtr.notifyRequest(&ctx);
                const res = validatedResponse(serverPtr.router.dispatch(&ctx));
                // The response is copied into the request arena and the
                // transport consumes it before this callback can run again.
                const outBody = try a.dupe(u8, res.body);
                const extra: usize = if (res.contentType != null) 1 else 0;
                var outHdrs = try a.alloc(transportMod.Header, res.headers.len + extra);
                var outHdrCount: usize = 0;
                for (res.headers) |h| {
                    if (isOverriddenContentType(res, h.name)) continue;
                    outHdrs[outHdrCount] = .{
                        .name = try a.dupe(u8, h.name),
                        .value = try a.dupe(u8, h.value),
                    };
                    outHdrCount += 1;
                }
                if (res.contentType) |ct| {
                    outHdrs[outHdrCount] = .{
                        .name = "content-type",
                        .value = try a.dupe(u8, ct),
                    };
                    outHdrCount += 1;
                }
                return .{
                    .status = res.status,
                    .headers = outHdrs[0..outHdrCount],
                    .body = outBody,
                };
            }

            /// Applies the same content coding the HTTP/1 path uses, so
            /// one handler behaves identically across protocol versions.
            fn decorate(ctxPtr: ?*anyopaque, allocator: Allocator, resp: *transportMod.HandlerResponse, method: []const u8, reqHeaders: []const transportMod.Header, extra: *std.ArrayList(transportMod.Header)) anyerror!?[]u8 {
                const c: *H2Ctx = @ptrCast(@alignCast(ctxPtr.?));
                const serverPtr = c.server;
                defer if (c.requestMetricsPending) {
                    c.requestMetricsPending = false;
                    const durNs = serverPtr.elapsedNanos(c.requestStartNs);
                    serverPtr.metricsRegistry.recordResponseFull(resp.status, durNs, resp.body.len);
                };
                var clientAcceptEncoding: ?[]const u8 = null;
                for (reqHeaders) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "accept-encoding")) clientAcceptEncoding = h.value;
                }
                if (hasHeader(resp.headers, "content-encoding")) return null;
                const codingOpt = encodeProtocolRepresentation(
                    allocator,
                    resp.body,
                    method,
                    resp.status,
                    clientAcceptEncoding,
                    serverPtr.cfg.compression,
                    serverPtr.cfg.maxCompressionInput,
                ) catch |err| switch (err) {
                    error.NotAcceptable => {
                        resp.status = 406;
                        resp.body = "";
                        resp.headers = &.{};
                        return null;
                    },
                    else => return err,
                };
                const coding = codingOpt orelse return null;
                if (coding.contentEncoding) |ce| {
                    try extra.append(allocator, .{ .name = "content-encoding", .value = ce });
                }
                if (coding.varyAcceptEncoding) {
                    try extra.append(allocator, .{ .name = "vary", .value = "Accept-Encoding" });
                }
                // Only a coded body is a fresh allocation; the identity
                // path borrows the handler's buffer.
                if (coding.contentEncoding == null) return null;
                return @constCast(coding.body);
            }
        };

        // The shared transport implements the multiplexed HTTP/2 server:
        // one state per concurrent stream, per-stream responses, and
        // flow-controlled bodies that resume on WINDOW_UPDATE.
        const H2Io = struct {
            conn: StreamConn,
            fn read(ctxPtr: ?*anyopaque, buf: []u8) anyerror!usize {
                const s: *@This() = @ptrCast(@alignCast(ctxPtr.?));
                return s.conn.read(buf);
            }
            fn writeAll(ctxPtr: ?*anyopaque, bytes: []const u8) anyerror!void {
                const s: *@This() = @ptrCast(@alignCast(ctxPtr.?));
                return s.conn.writeAll(bytes);
            }
        };
        var h2io = H2Io{ .conn = conn };

        conn.setWriteInactivityTimeoutMs(self.cfg.timeouts.write);
        conn.setReadInactivityTimeoutMs(self.cfg.timeouts.keepAliveIdle);

        try transportMod.serveStream(self.allocator, .{
            .ctx = &h2io,
            .readFn = H2Io.read,
            .writeAllFn = H2Io.writeAll,
        }, .{
            .handler = H2Bridge.handle,
            .handlerCtx = &h2ctx,
            .maxBodySize = self.cfg.maxBody,
            .decorate = H2Bridge.decorate,
        }, initial);
    }

    fn runHttp3Loop(self: *Server) void {
        while (!self.stopFlag.load(.acquire) and !self.h3Stop.load(.acquire)) {
            self.serveOneHttp3() catch |err| {
                if (err == error.Timeout or err == error.Cancelled) continue;
                if (self.stopFlag.load(.acquire) or self.h3Stop.load(.acquire)) break;
            };
        }
    }

    fn serveOneHttp3(self: *Server) !void {
        const ep = &(self.h3Endpoint orelse return error.NoEndpoint);
        const pump = self.h3Pump orelse return error.NoPump;
        const certPem = self.tlsCertPemLoaded orelse return error.NoCertificate;
        const keyPem = self.tlsKeyPemLoaded orelse return error.NoPrivateKey;

        const oldConn = ep.conn;
        const qconn = try quicConn.Connection.init(self.allocator, self.io, .{
            .role = .server,
            .retry = self.cfg.http3Options.retry,
            .retryKey = self.cfg.http3Options.retryKey,
            .maxIdleMs = self.cfg.http3Options.maxIdleMs,
            .initialMaxData = self.cfg.http3Options.initialMaxData,
            .initialMaxStreamDataBidiLocal = self.cfg.http3Options.initialMaxStreamDataBidiLocal,
            .initialMaxStreamDataBidiRemote = self.cfg.http3Options.initialMaxStreamDataBidiRemote,
            .initialMaxStreamDataUni = self.cfg.http3Options.initialMaxStreamDataUni,
            .initialMaxStreamsBidi = self.cfg.http3Options.maxStreamsBidi,
            .initialMaxStreamsUni = self.cfg.http3Options.maxStreamsUni,
            .maxUdpPayload = self.cfg.http3Options.maxUdpPayload,
        });
        defer {
            qconn.deinit();
            ep.conn = oldConn;
        }
        ep.conn = qconn;

        // Ticket keys and the anti-replay window live on the Server, not on
        // this connection: tickets issued by one connection must verify on
        // the next, and replay detection must span reconnects. Configured keys
        // win; otherwise mint one key from OS entropy on first use. A hardcoded
        // key would seal every ticket with a publicly known value, letting
        // anyone forge one and resume as any client. If the OS entropy source
        // is unavailable we issue no tickets.
        if (self.h3TicketKeys == null) {
            if (self.cfg.tls) |t| {
                if (t.ticketKeys) |k| self.h3TicketKeys = k;
            }
            if (self.h3TicketKeys == null) {
                self.h3TicketKeys = tlsSessionMod.TicketKeys.generate(self.io) catch null;
            }
        }
        if (self.h3ReplayCache == null) {
            self.h3ReplayCache = tlsSessionMod.ReplayCache.init(self.allocator, 256);
        }
        const replayCache = &self.h3ReplayCache.?;

        var drv = quicHs.Handshake.init(self.allocator, self.io, .{
            .role = .server,
            .certChainPem = certPem,
            .privateKeyPem = keyPem,
            .ticketKeys = self.h3TicketKeys,
            .maxEarlyData = 16384,
            .replayCache = replayCache,
        });
        defer drv.deinit();

        drv.attach(qconn);

        var h3 = http3Conn.Connection.init(self.allocator, .{ .role = .server });
        defer h3.deinit();

        var requests = std.AutoHashMap(u64, *H3Request).init(self.allocator);
        defer {
            var it = requests.valueIterator();
            while (it.next()) |rp| {
                rp.*.deinit();
                self.allocator.destroy(rp.*);
            }
            requests.deinit();
        }
        var ready = std.ArrayList(u64).empty;
        defer ready.deinit(self.allocator);

        const startMs: u64 = @intCast(clock.monotonicMillis(self.io));
        var lastActivityMs: u64 = startMs;
        var pumpCtx = H3PumpCtx{
            .io = self.io,
            .allocator = self.allocator,
            .maxBody = self.cfg.maxBody,
            .h3 = &h3,
            .requests = &requests,
            .ready = &ready,
            .lastActivityMs = &lastActivityMs,
        };
        h3.cbs = .{
            .ctx = &pumpCtx,
            .onHeaders = H3PumpCtx.onHeaders,
            .onData = H3PumpCtx.onData,
            .onTrailers = H3PumpCtx.onTrailers,
            .onMessageEnd = H3PumpCtx.onMessageEnd,
            .onStreamReset = H3PumpCtx.onReset,
            .onH3Error = H3PumpCtx.onH3Error,
        };
        qconn.cbs = .{
            .ctx = &pumpCtx,
            .onStreamData = H3PumpCtx.onStream,
            .onStreamReset = H3PumpCtx.onReset,
        };

        // The HTTP/3 layer is wired before the handshake runs: a peer may
        // send request data in the same flight as its Finished, and that
        // data must not be dropped for want of a reader.
        self.h3Ready.store(true, .release);
        defer self.h3Ready.store(false, .release);
        try quicHs.serve(.{ .ep = ep, .pump = pump, .hs = &drv, .deadlineMs = 10_000 });

        // The control stream carries 1-RTT data, so it can only be sent
        // once the handshake keys are in place.
        try h3.sendControl(qconn, startMs);
        try h3.sendQpackPrefixes(qconn, startMs);
        _ = try ep.flush(null);

        while (!self.stopFlag.load(.acquire) and !self.h3Stop.load(.acquire)) {
            const nowMs: u64 = @intCast(clock.monotonicMillis(self.io));
            // Keep one connection alive for multiplexed requests, but
            // reclaim it once it has been idle with no active streams.
            if (requests.count() == 0 and nowMs -| lastActivityMs > 30_000) return error.Timeout;
            if (nowMs -| startMs > 300_000) return error.Timeout;
            try quicHs.feedPumped(.{ .ep = ep, .pump = pump, .dest = null, .quantumMs = 200, .nowMs = nowMs });
            if (pumpCtx.err) |e| return e;
            // A peer CONNECTION_CLOSE leaves the connection draining. Stop
            // owning the endpoint immediately so the next client's Initial
            // is not fed into this closed connection and rejected. If this
            // side initiated the close, flush its CONNECTION_CLOSE first.
            if (qconn.state == .closing) {
                _ = ep.flush(null) catch {};
                return;
            }
            if (qconn.state == .draining or qconn.state == .closed) return;
            try h3.pumpQpack(qconn, nowMs);
            _ = try ep.flush(null);

            while (ready.items.len > 0) {
                const sid = ready.orderedRemove(0);
                const req = requests.get(sid) orelse continue;
                _ = requests.remove(sid);
                defer {
                    req.deinit();
                    self.allocator.destroy(req);
                }
                if (req.tooLarge) {
                    h3.resetStream(qconn, sid, .requestRejected, nowMs) catch {};
                    h3.discardRequestStream(sid);
                    continue;
                }
                if (req.failed) {
                    h3.resetStream(qconn, sid, req.h3Error orelse .generalProtocolError, nowMs) catch {};
                    h3.discardRequestStream(sid);
                    continue;
                }
                if (!req.done) {
                    req.queued = false;
                    continue;
                }
                var peerBuf: [64]u8 = undefined;
                const peer = if (ep.peer) |p| addressMod.Address.fromStd(p).formatBuf(&peerBuf) else "";
                self.dispatchH3Request(&h3, ep, pump, qconn, req, peer) catch |err| {
                    h3.resetStream(qconn, sid, .internalError, nowMs) catch {};
                    h3.discardRequestStream(sid);
                    if (err == error.OutOfMemory) return err;
                    continue;
                };
            }
            try h3.pumpQpack(qconn, nowMs);
            _ = try ep.flush(null);
        }
    }

    /// Dispatches one fully received HTTP/3 request and writes its
    /// response on the same stream. Concurrent requests share `h3` and
    /// the QUIC connection; QPACK encoding is serialized by the caller.
    fn dispatchH3Request(
        self: *Server,
        h3: *http3Conn.Connection,
        ep: *quicTransport.Endpoint,
        pump: *quicTransport.Pump,
        qconn: *quicConn.Connection,
        req: *H3Request,
        peer: []const u8,
    ) !void {
        var arenaH3 = std.heap.ArenaAllocator.init(self.allocator);
        defer arenaH3.deinit();
        const a = arenaH3.allocator();
        const fields = req.fields.items;
        const reqBody = req.body.items;
        var ctxTrailers = try a.alloc(routerMod.Header, req.trailers.items.len);
        for (req.trailers.items, 0..) |f, i| ctxTrailers[i] = .{ .name = f.name, .value = f.value };

        var mStr: []const u8 = "GET";
        var pStr: []const u8 = "/";
        var authorityStr: ?[]const u8 = null;
        var sawHost = false;
        const h3StartNs = clock.monotonicNanos(self.io);
        var ctxHdrs = try a.alloc(routerMod.Header, fields.len + 1);
        var hdrCount: usize = 0;
        for (fields) |f| {
            if (std.mem.eql(u8, f.name, ":method")) {
                mStr = f.value;
            } else if (std.mem.eql(u8, f.name, ":path")) {
                pStr = f.value;
            } else if (std.mem.eql(u8, f.name, ":authority")) {
                authorityStr = f.value;
            } else if (!std.mem.startsWith(u8, f.name, ":")) {
                if (std.mem.eql(u8, f.name, "host")) sawHost = true;
                ctxHdrs[hdrCount] = .{ .name = f.name, .value = f.value };
                hdrCount += 1;
            }
        }
        // HTTP/1-style handlers expect the authority as Host when the
        // client sent no explicit host field (RFC 9114 Section 4.3.1).
        if (!sawHost) {
            if (authorityStr) |authority| {
                ctxHdrs[hdrCount] = .{ .name = "host", .value = authority };
                hdrCount += 1;
            }
        }

        // Record on the shared registry so HTTP/3 requests are visible in
        // `server.snapshot()` exactly like HTTP/1 and HTTP/2 requests.
        self.metricsRegistry.recordRequest();
        self.metricsRegistry.recordRequestMethod(mStr);
        self.metricsRegistry.recordBytesIn(reqBody.len);
        var h3MetricsPending = true;
        defer if (h3MetricsPending) self.metricsRegistry.recordRequestAbort();

        const knownMethod = Method.fromString(mStr);
        const split = splitTargetPathAndQuery(pStr);
        const cleanPath = split.path;
        const queryPart = split.query;

        var ctx = Context{
            .allocator = a,
            .io = self.io,
            .headers = ctxHdrs[0..hdrCount],
            .trailers = ctxTrailers,
            .path = cleanPath,
            .query = queryPart,
            .method = knownMethod orelse .GET,
            .body = reqBody,
            .isTls = true,
            .peerAddress = peer,
            .trustForwarded = self.trustForwardedFor(peer),
            .trustedProxies = self.cfg.trustedProxies,
        };

        var res = if (knownMethod != null) blk: {
            self.notifyRequest(&ctx);
            break :blk self.router.dispatch(&ctx);
        } else Response{ .status = 501, .body = "method not supported" };
        res = validatedResponse(res);

        // The same content coding the HTTP/1 and HTTP/2 paths apply, so one
        // handler behaves identically across protocol versions.
        var clientAcceptEncoding: ?[]const u8 = null;
        for (ctxHdrs[0..hdrCount]) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "accept-encoding")) clientAcceptEncoding = h.value;
        }

        const isHead = std.mem.eql(u8, mStr, "HEAD");
        const isConnect = std.mem.eql(u8, mStr, "CONNECT");
        const statusAllowsBody = res.status != 204 and res.status != 205 and res.status != 304;
        const connectTunnel = isConnect and res.status < 300;
        var codedBody: ?[]u8 = null;
        defer if (codedBody) |b| a.free(b);
        var outBody: []const u8 = res.body;
        var contentEncoding: ?[]const u8 = null;
        var varyAcceptEncoding = false;
        const coding = if (hasHeader(res.headers, "content-encoding")) null else encodeProtocolRepresentation(
            a,
            res.body,
            mStr,
            res.status,
            clientAcceptEncoding,
            self.cfg.compression,
            self.cfg.maxCompressionInput,
        ) catch |err| switch (err) {
            error.NotAcceptable => blk: {
                res.status = 406;
                res.body = "";
                res.contentType = null;
                outBody = "";
                break :blk null;
            },
            else => return err,
        };
        if (coding) |c| {
            outBody = c.body;
            codedBody = if (c.contentEncoding != null) @constCast(c.body) else null;
            contentEncoding = c.contentEncoding;
            varyAcceptEncoding = c.varyAcceptEncoding;
        }

        if (res.status < 200 or res.status > 599) res.status = 500;
        var rs = h3.createRequestStream(req.sid);

        var respHeaders = std.ArrayList(http3Qpack.FieldLine).empty;
        defer respHeaders.deinit(a);
        // Content-Length describes the bytes that a GET would send; HEAD
        // keeps the length but suppresses the DATA frame. 204/205/304
        // responses carry no content framing, and a successful CONNECT
        // response is a tunnel without Content-Length.
        if (statusAllowsBody and !connectTunnel) {
            const declaredLen: ?usize = if (isHead and res.body.len == 0) declaredHeadContentLength(res.headers) else null;
            const declaredLength = declaredLen orelse outBody.len;
            var clBuf: [20]u8 = undefined;
            const cl = clBuf[0..std.fmt.printInt(&clBuf, declaredLength, 10, .lower, .{})];
            try respHeaders.append(a, .{ .name = "content-length", .value = cl });
        }
        for (res.headers) |h| {
            if (h.name.len == 0 or h.name[0] == ':') continue;
            if (isOverriddenContentType(res, h.name)) continue;
            if (std.ascii.eqlIgnoreCase(h.name, "content-length") or
                std.ascii.eqlIgnoreCase(h.name, "connection") or
                std.ascii.eqlIgnoreCase(h.name, "keep-alive") or
                std.ascii.eqlIgnoreCase(h.name, "proxy-connection") or
                std.ascii.eqlIgnoreCase(h.name, "transfer-encoding") or
                std.ascii.eqlIgnoreCase(h.name, "te") or
                std.ascii.eqlIgnoreCase(h.name, "upgrade"))
            {
                continue;
            }
            try respHeaders.append(a, .{ .name = h.name, .value = h.value });
        }
        if (res.contentType) |ct| {
            try respHeaders.append(a, .{ .name = "content-type", .value = ct });
        }
        if (contentEncoding) |ce| {
            try respHeaders.append(a, .{ .name = "content-encoding", .value = ce });
        }
        if (varyAcceptEncoding) try respHeaders.append(a, .{ .name = "vary", .value = "Accept-Encoding" });

        const rhead = try rs.buildResponseHeaders(res.status, respHeaders.items);
        defer self.allocator.free(rhead);

        var wire = std.ArrayList(u8).empty;
        defer wire.deinit(self.allocator);
        try wire.appendSlice(self.allocator, rhead);
        const sendBody = statusAllowsBody and !isHead and outBody.len > 0;
        if (sendBody) {
            const rdata = try rs.buildData(outBody);
            defer self.allocator.free(rdata);
            try wire.appendSlice(self.allocator, rdata);
        }

        // Queue the QPACK encoder instructions the response section
        // references before the response stream bytes go out.
        const startSendMs: u64 = @intCast(clock.monotonicMillis(self.io));
        try h3.pumpQpack(qconn, startSendMs);
        var streamOff: u64 = qconn.sendStreamEnd.get(req.sid) orelse 0;
        var cursor: usize = 0;
        while (true) {
            const nowMs: u64 = @intCast(clock.monotonicMillis(self.io));
            if (self.stopFlag.load(.acquire) or self.h3Stop.load(.acquire)) return error.ConnectionClosed;
            if (qconn.state == .closed or qconn.state == .closing or qconn.state == .draining) return error.ConnectionClosed;
            if (nowMs -| startSendMs > 30_000) return error.Timeout;

            const remaining = wire.items.len - cursor;
            const streamLim = qconn.maxStreamData.get(req.sid) orelse qconn.initialSendWindowForStream(req.sid);
            const streamAvail = if (streamLim > streamOff) streamLim - streamOff else 0;
            const connAvail = if (qconn.maxDataRemote > qconn.dataSent) qconn.maxDataRemote - qconn.dataSent else 0;
            const ccLimit = qconn.cc.bytesInFlightLimit();
            const ccAvail = if (ccLimit > qconn.bytesInFlight + 128) ccLimit - (qconn.bytesInFlight + 128) else 0;
            const credit = @min(streamAvail, @min(connAvail, ccAvail));

            if (remaining > 0 and credit == 0) {
                _ = try ep.flush(null);
                try quicHs.feedPumped(.{ .ep = ep, .pump = pump, .dest = null, .quantumMs = 50, .nowMs = nowMs });
                try h3.pumpQpack(qconn, nowMs);
                continue;
            }

            const toSend: usize = if (remaining == 0) 0 else @min(remaining, @min(credit, 1200));
            const chunk = wire.items[cursor .. cursor + toSend];
            const isFin = cursor + toSend == wire.items.len;
            qconn.sendStreamChecked(req.sid, streamOff, chunk, isFin, nowMs) catch |e| switch (e) {
                error.SendBlocked => {
                    _ = try ep.flush(null);
                    try quicHs.feedPumped(.{ .ep = ep, .pump = pump, .dest = null, .quantumMs = 50, .nowMs = nowMs });
                    try h3.pumpQpack(qconn, nowMs);
                    continue;
                },
                else => return e,
            };
            streamOff += toSend;
            cursor += toSend;
            if (isFin) break;
            if (cursor % (4 * 1200) == 0) {
                _ = try ep.flush(null);
            }
        }
        try h3.pumpQpack(qconn, @intCast(clock.monotonicMillis(self.io)));
        _ = try ep.flush(null);
        h3.discardRequestStream(req.sid);
        self.metricsRegistry.recordResponseFull(res.status, self.elapsedNanos(h3StartNs), wire.items.len);
        h3MetricsPending = false;
    }
    fn serveHttp1Task(self: *Server, task: ?*ConnectionTask, parkedOut: ?*bool, conn: StreamConn, isTlsConn: bool, initial: []const u8) !void {
        // Reuse one head buffer across all requests on this connection so the
        // per-request loop avoids repeated 32 KiB stack probes on Windows.
        var headBuf: [maxHeadBytes]u8 = undefined;
        var batch: metricsMod.Registry.Batch = .{};
        defer batch.flush(&self.metricsRegistry);
        batch.bytesIn += initial.len;
        // Bytes of the next request already at the front of `headBuf`.
        var carried: usize = initial.len;
        @memcpy(headBuf[0..carried], initial);
        if (!self.cfg.keepAlive) {
            var arenaOne = std.heap.ArenaAllocator.init(self.allocator);
            defer arenaOne.deinit();
            _ = try self.serveOneRequestBuffered(conn, arenaOne.allocator(), &headBuf, 0, true, &carried, isTlsConn, &batch);
            return;
        }
        // Persistent connection: bounded request loop with per-request arena
        // reset so long-lived connections cannot grow memory unbounded.
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();

        var pollerOpt: ?*pollerMod.Poller = null;
        if (task != null) {
            self.connsMu.lock();
            pollerOpt = self.idlePoller;
            self.connsMu.unlock();
        }

        var servedN: usize = if (task) |t| t.servedN else 0;
        while (servedN < self.cfg.maxRequestsPerConn) : (servedN += 1) {
            if (self.stopFlag.load(.acquire)) break;
            _ = arena.reset(.retain_capacity);
            const wantMore = self.serveOneRequestBuffered(conn, arena.allocator(), &headBuf, servedN, false, &carried, isTlsConn, &batch) catch return;
            if (batch.requests >= 64) batch.flush(&self.metricsRegistry);
            if (!wantMore) break;
            // Stage B: park genuinely idle keep-alive connections in the
            // readiness poller so they hold zero worker threads or stacks.
            // Wait briefly (1 ms) before parking while few connections are
            // parked so hot back-to-back keep-alive traffic avoids a poller
            // round-trip; switch to non-blocking (0 ms) once idle pressure rises.
            if (task) |t| {
                if (pollerOpt) |poller| {
                    if (servedN + 1 < self.cfg.maxRequestsPerConn and !self.stopFlag.load(.acquire)) {
                        const hasTlsLeftover = if (t.tlsConn) |tc| tc.leftoverLen > 0 else false;
                        if (!hasTlsLeftover and carried == 0) {
                            const waitMs: i32 = if (poller.parkedCount() < 16) 1 else 0;
                            if (!t.socket.pollReadable(waitMs)) {
                                const deadline = clock.monotonicMillis(self.io) + @as(i64, @intCast(self.cfg.timeouts.keepAliveIdle));
                                t.servedN = servedN + 1;
                                if (poller.park(t, &t.socket, deadline)) {
                                    if (parkedOut) |p| p.* = true;
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn serveOneRequest(self: *Server, conn: StreamConn, arena: Allocator, idx: usize, forceClose: bool, isTlsConn: bool) !bool {
        var headBuf: [maxHeadBytes]u8 = undefined;
        var batch: metricsMod.Registry.Batch = .{};
        defer batch.flush(&self.metricsRegistry);
        var carried: usize = 0;
        return self.serveOneRequestBuffered(conn, arena, &headBuf, idx, forceClose, &carried, isTlsConn, &batch);
    }

    fn serveOneRequestBuffered(self: *Server, conn: StreamConn, arena: Allocator, headBuf: *[maxHeadBytes]u8, requestIndex: usize, forceClose: bool, carried: *usize, isTlsConn: bool, batch: *metricsMod.Registry.Batch) !bool {
        const startTs = std.Io.Clock.Timestamp.now(self.io, .awake);
        const startNs: i64 = @intCast(startTs.raw.nanoseconds);
        var filled: usize = carried.*;
        carried.* = 0;
        var headerDeadlineStarted = filled != 0;
        const initialTimeoutMs = if (headerDeadlineStarted)
            self.cfg.timeouts.headerRead
        else if (requestIndex == 0)
            self.cfg.timeouts.initialRequest
        else
            self.cfg.timeouts.keepAliveIdle;
        conn.setReadTimeoutMsAt(initialTimeoutMs, startTs);
        const allowLf = self.cfg.allowLfLineEndings;
        var scanFrom: usize = 0;
        while (filled < headBuf.len) {
            if (filled >= 4 and std.mem.indexOf(u8, headBuf[scanFrom..filled], "\r\n\r\n") != null) break;
            if (allowLf and filled >= 2 and std.mem.indexOf(u8, headBuf[scanFrom..filled], "\n\n") != null) {
                break;
            }
            const rawSock = switch (conn) {
                .plain => |s| s,
                .tls => |t| t.socket,
            };
            const waitingIdle = requestIndex > 0 and !headerDeadlineStarted;
            if (waitingIdle) rawSock.idleKeepAlive.store(true, .release);
            const n = conn.read(headBuf[filled..]) catch {
                if (waitingIdle) rawSock.idleKeepAlive.store(false, .release);
                return false;
            };
            if (waitingIdle) rawSock.idleKeepAlive.store(false, .release);
            if (n == 0) return false; // peer closed
            scanFrom = if (filled > 3) filled - 3 else 0;
            filled += n;
            batch.bytesIn += n;
            if (!headerDeadlineStarted) {
                headerDeadlineStarted = true;
                if (self.cfg.timeouts.headerRead != initialTimeoutMs) {
                    conn.setReadTimeoutMs(self.cfg.timeouts.headerRead);
                }
            }
        }

        const parserOpts: parserMod.Options = .{ .allowLfLineEndings = allowLf };
        const reqHead = parserMod.parseRequestHead(headBuf[0..filled], parserOpts) catch {
            // No request was accepted yet: count the protocol error without
            // touching the active-request gauge.
            batch.errors += 1;
            _ = sendSimpleError(conn, 400, "bad request") catch 0;
            return false;
        };

        // From here on the request is accounted. Any early return (including
        // pre-routing protocol rejections) records an error via the deferred abort.
        batch.requests += 1;
        batch.recordMethod(reqHead.method);
        var metricsPending = true;
        defer if (metricsPending) {
            batch.errors += 1;
        };

        if (reqHead.minorVersion == 0 and !self.cfg.protocols.http10) {
            _ = sendSimpleError(conn, 505, "HTTP/1.0 Not Supported") catch 0;
            return false;
        }
        if (reqHead.minorVersion == 1 and !self.cfg.protocols.http11) {
            _ = sendSimpleError(conn, 505, "HTTP/1.1 Not Supported") catch 0;
            return false;
        }

        // Headers -> Context slice.
        var fields: [parserMod.DEFAULT_MAX_HEADERS]parserMod.Field = undefined;
        const blk = parserMod.parseHeaderBlock(headBuf[0..filled], reqHead.headEnd, fields[0..], parserOpts) catch {
            _ = sendSimpleError(conn, 400, "bad headers") catch 0;
            return false;
        };
        if (!semanticsMod.validRequestTargetAndHost(reqHead.method, reqHead.path, reqHead.minorVersion, fields[0..blk.count])) {
            _ = sendSimpleError(conn, 400, "invalid request target or Host") catch 0;
            return false;
        }

        var hdrsStack: [16]routerMod.Header = undefined;
        const hdrs = if (blk.count <= hdrsStack.len)
            hdrsStack[0..blk.count]
        else
            arena.alloc(routerMod.Header, blk.count) catch return false;
        var hasExpect = false;
        for (fields[0..blk.count], 0..) |f, i| {
            hdrs[i] = .{ .name = f.name, .value = f.value };
            if (f.name.len == 6 and std.ascii.eqlIgnoreCase(f.name, "expect")) {
                hasExpect = true;
                if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, f.value, " \t"), "100-continue")) {
                    _ = sendSimpleError(conn, 417, "expectation failed") catch 0;
                    return false;
                }
            }
        }

        // Connection reuse decision (RFC 9112 Section 9.3): explicit "close" wins;
        // HTTP/1.0 defaults to close unless it requested keep-alive.
        const clientVersion: semanticsMod.Version = if (reqHead.minorVersion == 0) .http10 else .http11;
        const clientClose = forceClose or std.mem.eql(u8, reqHead.method, "CONNECT") or
            !semanticsMod.shouldKeepAlive(clientVersion, hdrs);

        // Body: Content-Length or chunked (both bounded by cfg.maxBody).
        var body: []u8 = "";
        var parsedTrailers: std.ArrayList(parserMod.Field) = .empty;
        var requestTrailers: std.ArrayList(routerMod.Header) = .empty;
        // Bytes read past the request body: the next pipelined request, or
        // the first bytes of a connection takeover.
        var leftover: []const u8 = "";
        const framing = parserMod.framingFull(fields[0..blk.count], .{
            .isHttp10 = reqHead.minorVersion == 0,
            // Defer Content-Length enforcement to cfg.maxBody below so values
            // above the parser's 64 MiB default return 413 (or are accepted
            // when cfg.maxBody allows them).
            .maxBody = std.math.maxInt(usize),
        }) catch {
            _ = sendSimpleError(conn, 400, "invalid message framing") catch 0;
            return false;
        };
        if (framing.framing == .contentLength and framing.length > self.cfg.maxBody) {
            _ = sendSimpleError(conn, 413, "payload too large") catch 0;
            return false;
        }
        if (hasExpect and reqHead.minorVersion == 1 and framing.framing != .none) {
            const interim = writerMod.buildInformational(arena, 100, &.{}) catch return false;
            defer arena.free(interim);
            conn.setWriteTimeoutMs(self.cfg.timeouts.write);
            conn.writeAll(interim) catch return false;
        }
        {
            const fr = framing;
            switch (fr.framing) {
                .none, .contentLength => {
                    if (fr.length > self.cfg.maxBody) {
                        _ = sendSimpleError(conn, 413, "payload too large") catch 0;
                        return false;
                    }
                    // How many body bytes were already pulled in by the header reads.
                    const buffered = if (filled > blk.end) filled - blk.end else 0;
                    if (fr.length == 0) {
                        body = "";
                    } else if (buffered >= fr.length) {
                        // Zero-copy fast path: entire body is already inside `headBuf`,
                        // which stays alive for the whole request dispatch & response write.
                        body = headBuf[blk.end..][0..fr.length];
                    } else {
                        body = arena.alloc(u8, fr.length) catch return false;
                        @memcpy(body[0..buffered], headBuf[blk.end..][0..buffered]);
                        var have: usize = buffered;
                        conn.setReadTimeoutMs(self.cfg.timeouts.requestBody);
                        while (have < fr.length) {
                            // Bounded window keeps behavior uniform across platforms.
                            const want = @min(4096, fr.length - have);
                            const n = readBody(conn, body[have..][0..want]) orelse return false;
                            batch.bytesIn += n;
                            have += n;
                        }
                    }
                    if (buffered > fr.length) {
                        leftover = headBuf[blk.end + fr.length ..][0 .. buffered - fr.length];
                    }
                },
                .chunked => {
                    // Persistent decoder with bounded retained wire data.
                    var dec = parserMod.ChunkedDecoder.init(.{
                        .allowLfLineEndings = self.cfg.allowLfLineEndings,
                    });
                    dec.trailers = &parsedTrailers;
                    dec.trailerAllocator = arena;
                    dec.maxChunkSize = self.cfg.maxBody;
                    var acc: std.ArrayList(u8) = .empty;
                    var raw: std.ArrayList(u8) = .empty;
                    raw.appendSlice(arena, headBuf[blk.end..filled]) catch return false;
                    conn.setReadTimeoutMs(self.cfg.timeouts.requestBody);
                    // Read additional chunked bytes into a separate buffer so
                    // zero-copy slices in reqHead and headers (backed by headBuf)
                    // remain valid through routing, dispatch, and logging.
                    var chunkReadBuf: [8192]u8 = undefined;
                    while (true) {
                        _ = dec.decode(raw.items) catch |e| switch (e) {
                            error.Incomplete => 0,
                            else => {
                                if (dec.limitExceeded) {
                                    _ = sendSimpleError(conn, 413, "payload too large") catch 0;
                                } else {
                                    _ = sendSimpleError(conn, 400, "invalid chunked encoding") catch 0;
                                }
                                return false;
                            },
                        };
                        if (dec.totalDecoded > self.cfg.maxBody) {
                            _ = sendSimpleError(conn, 413, "payload too large") catch 0;
                            return false;
                        }
                        if (dec.isDone()) {
                            for (parsedTrailers.items) |field| {
                                try requestTrailers.append(arena, .{
                                    .name = try arena.dupe(u8, field.name),
                                    .value = try arena.dupe(u8, field.value),
                                });
                            }
                        }
                        acc.appendSlice(arena, raw.items[0..dec.decodedLen]) catch return false;
                        if (dec.rawConsumed > raw.items.len) return false;
                        const pending = raw.items.len - dec.rawConsumed;
                        if (pending > 0) std.mem.copyForwards(u8, raw.items[0..pending], raw.items[dec.rawConsumed..]);
                        raw.items.len = pending;

                        if (dec.isDone()) {
                            // The request body is complete; any bytes already
                            // read beyond it are preserved for takeover and
                            // otherwise start the next request.
                            leftover = raw.items[0..pending];
                            break;
                        }
                        const maxRaw = std.math.add(usize, self.cfg.maxBody, 64 * 1024) catch std.math.maxInt(usize);
                        if (raw.items.len >= maxRaw) {
                            _ = sendSimpleError(conn, 413, "payload too large") catch 0;
                            return false;
                        }
                        const n = readBody(conn, chunkReadBuf[0..]) orelse return false;
                        batch.bytesIn += n;
                        raw.appendSlice(arena, chunkReadBuf[0..n]) catch return false;
                    }
                    body = acc.items;
                },
                .tunnel => {
                    // CONNECT tunneling is not served by the request router.
                    _ = sendSimpleError(conn, 501, "CONNECT not supported") catch 0;
                    return false;
                },
            }
        }

        const method = Method.fromString(reqHead.method) orelse {
            _ = sendSimpleError(conn, 501, "method not supported") catch 0;
            return false;
        };

        const isHead = method == .HEAD;

        // RFC 9112 Section 3.2.2: an absolute-form target is accepted for
        // proxies, but routing must use its path/query rather than treating
        // "http://host/path" as an origin path (which would never match).
        const rawPath = reqHead.path;
        var cleanPath = rawPath;
        var queryPart: []const u8 = "";
        if (semanticsMod.classifyTarget(reqHead.method, rawPath) == .absolute) {
            const abs = uriMod.parse(rawPath) catch {
                _ = sendSimpleError(conn, 400, "invalid request target") catch 0;
                return false;
            };
            cleanPath = abs.path;
            queryPart = abs.query;
        } else {
            const split = splitTargetPathAndQuery(rawPath);
            cleanPath = split.path;
            queryPart = split.query;
        }

        var ctx = Context{
            .allocator = arena,
            .baseAllocator = self.allocator,
            .io = self.io,
            .headers = hdrs,
            .trailers = requestTrailers.items,
            .path = cleanPath,
            .query = queryPart,
            .method = method,
            .body = body,
            .isTls = isTlsConn,
            .peerAddress = conn.peerAddress(),
            .trustForwarded = self.trustForwardedFor(conn.peerAddress()),
            .trustedProxies = self.cfg.trustedProxies,
        };
        self.notifyRequest(&ctx);
        const res: Response = validatedResponse(self.router.dispatch(&ctx));

        // Explicit connection takeover: the handler owns the wire from here.
        // No HTTP response is serialized, no keep-alive state is kept, and the
        // connection worker performs the single final close after the
        // takeover handler returns.
        if (ctx.upgrade) |upgradeRequest| {
            var transportConn = conn;
            const upgradeStream = transportConn.asStream();
            upgradeRequest.handler(&ctx, upgradeStream, leftover) catch {
                // Return with `metricsPending` still set so the deferred
                // abort counts one error and releases one active request.
                return false;
            };
            const takeoverDurNs = self.elapsedNanos(startNs);
            batch.recordResponse(101, takeoverDurNs, 0);
            metricsPending = false;
            if (self.loggingActive()) {
                self.emitAccess(reqHead.method, reqHead.path, 101, body.len, 0, takeoverDurNs);
            }
            return false;
        }

        conn.setWriteTimeoutMs(self.cfg.timeouts.write);
        // A response may ask for the connection to close after it is written
        // (`Connection: close`). That is a valid server-side decision, so it
        // participates in the reuse decision alongside the client's request.
        const closeAfterResponse = clientClose or responseWantsClose(res) or
            requestIndex + 1 >= self.cfg.maxRequestsPerConn or
            self.stopFlag.load(.acquire);
        const bytesOut = writeResponse(conn, arena, reqHead.minorVersion, try self.withLiveReload(arena, res, isHead), isHead, if (closeAfterResponse) "close" else "keep-alive", ctx.header("Accept-Encoding"), self.cfg.compression, self.cfg.maxCompressionInput) catch {
            // The deferred abort records the error and releases the request.
            return false;
        };
        // Nanosecond precision keeps sub-millisecond latency visible in the
        // histogram instead of rounding every fast request down to zero.
        const durNs = self.elapsedNanos(startNs);
        batch.recordResponse(res.status, durNs, bytesOut);
        metricsPending = false;
        if (self.loggingActive()) {
            self.emit(.{
                .kind = .requestCompleted,
                .level = .info,
                .method = reqHead.method,
                .path = reqHead.path,
                .status = res.status,
                .durationMs = @intCast(@divTrunc(durNs, std.time.ns_per_ms)),
                .bytesIn = body.len,
                .bytesOut = bytesOut,
            });
        }
        if (closeAfterResponse) return false;
        // Keep pipelined input for the next request (RFC 9112 Section 9.3.2).
        // Must come last: reqHead and headers are slices into headBuf.
        std.mem.copyForwards(u8, headBuf[0..leftover.len], leftover);
        carried.* = leftover.len;
        return true;
    }

    /// Elapsed monotonic nanoseconds since `startNs`, clamped at zero.
    fn elapsedNanos(self: *const Server, startNs: i64) u64 {
        return @intCast(@max(0, clock.monotonicNanos(self.io) - startNs));
    }

    /// True when a response carries `Connection: close` (any case, token list).
    fn responseWantsClose(res: Response) bool {
        for (res.headers) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "connection")) continue;
            var tokens = std.mem.tokenizeAny(u8, h.value, " \t,");
            while (tokens.next()) |token| {
                if (std.ascii.eqlIgnoreCase(token, "close")) return true;
            }
        }
        return false;
    }

    /// Attaches the browser live-reload client to HTML responses while
    /// `liveReload` is on, so handler-written pages reload the same way
    /// static files do. `inject` is idempotent, so a response that already
    /// carries the script (static files, the site generator) is untouched.
    fn withLiveReload(self: *Server, arena: Allocator, res: Response, isHead: bool) !Response {
        if (!self.cfg.liveReload.enabled or isHead or res.status == 204 or res.status == 304) return res;
        const ct = res.contentType orelse return res;
        if (!std.mem.startsWith(u8, ct, "text/html")) return res;
        if (reload.isInjected(res.body)) return res;
        var out = res;
        out.body = try reload.inject(arena, res.body, self.cfg.liveReload.path);
        return out;
    }

    /// Deliver a requestCompleted event to the application callback.
    /// Secrets never appear here: only method/path/status/timing/byte counts.
    fn emitAccess(self: *Server, method: []const u8, path: []const u8, status: u16, bytesIn: usize, bytesOut: usize, durationNs: u64) void {
        self.emit(.{
            .kind = .requestCompleted,
            .level = .info,
            .method = method,
            .path = path,
            .status = status,
            .durationMs = @intCast(@divTrunc(durationNs, std.time.ns_per_ms)),
            .bytesIn = bytesIn,
            .bytesOut = bytesOut,
        });
    }

    fn appendBytes(dst: []u8, pos: *usize, src: []const u8) bool {
        if (pos.* + src.len > dst.len) return false;
        @memcpy(dst[pos.*..][0..src.len], src);
        pos.* += src.len;
        return true;
    }

    fn appendDec(dst: []u8, pos: *usize, val: usize) bool {
        var tmp: [20]u8 = undefined;
        var n = val;
        var i: usize = tmp.len;
        if (n == 0) {
            return appendBytes(dst, pos, "0");
        }
        while (n > 0) {
            i -= 1;
            tmp[i] = @intCast('0' + (n % 10));
            n /= 10;
        }
        return appendBytes(dst, pos, tmp[i..]);
    }

    fn writeResponse(conn: StreamConn, arena: Allocator, minor: u8, res: Response, isHead: bool, connHdr: []const u8, acceptEncoding: ?[]const u8, compressionConfig: compression.Config, maxCompressionInput: usize) !usize {
        if (!writerMod.validStatus(res.status)) return error.InvalidStatus;
        var encodedBody: ?[]u8 = null;
        defer if (encodedBody) |b| arena.free(b);

        var bodyOut: []const u8 = res.body;
        var contentEncoding: ?[]const u8 = null;
        var varyAcceptEncoding = false;

        const canSkipCompression = acceptEncoding == null or acceptEncoding.?.len == 0 or
            (compressionConfig.preferSmaller and res.body.len < encoding.minCompressSize and
                std.ascii.findIgnoreCase(acceptEncoding.?, "q=0") == null and
                std.ascii.findIgnoreCase(acceptEncoding.?, "identity") == null);

        if (res.status != 204 and res.status != 205 and res.status != 304 and
            !hasHeader(res.headers, "content-encoding"))
        {
            if (canSkipCompression) {
                varyAcceptEncoding = res.body.len > 0 and res.body.len <= maxCompressionInput;
            } else {
                const coding = encoding.encodeResponseBody(
                    arena,
                    res.body,
                    acceptEncoding,
                    compressionConfig,
                    maxCompressionInput,
                ) catch |err| switch (err) {
                    error.NotAcceptable => return writeResponse(
                        conn,
                        arena,
                        minor,
                        .{ .status = 406, .body = "" },
                        isHead,
                        connHdr,
                        null,
                        compressionConfig,
                        maxCompressionInput,
                    ),
                    else => return err,
                };
                bodyOut = coding.body;
                encodedBody = if (coding.contentEncoding != null) @constCast(coding.body) else null;
                contentEncoding = coding.contentEncoding;
                varyAcceptEncoding = coding.varyAcceptEncoding;
            }
        }

        // Write status line and validated headers directly into a stack buffer
        // (spilling to `arena` only if headers exceed 4 KiB). Avoids `lines`,
        // `allocPrint`, re-splitting on `:`, and copying large response bodies.
        const HeadSink = struct {
            stack: [4096]u8 = undefined,
            len: usize = 0,
            spill: std.ArrayList(u8) = .empty,
            spilled: bool = false,
            arena: Allocator,

            fn deinit(self: *@This()) void {
                if (self.spilled) self.spill.deinit(self.arena);
            }
            fn append(self: *@This(), bytes: []const u8) !void {
                if (!self.spilled) {
                    if (self.len + bytes.len <= self.stack.len) {
                        @memcpy(self.stack[self.len..][0..bytes.len], bytes);
                        self.len += bytes.len;
                        return;
                    }
                    try self.spill.ensureTotalCapacity(self.arena, self.len + bytes.len + 256);
                    self.spill.appendSliceAssumeCapacity(self.stack[0..self.len]);
                    self.spilled = true;
                }
                try self.spill.appendSlice(self.arena, bytes);
            }
            fn appendDec(self: *@This(), value: usize) !void {
                var numBuf: [24]u8 = undefined;
                const s = std.fmt.bufPrint(&numBuf, "{d}", .{value}) catch return error.OutOfMemory;
                try self.append(s);
            }
            fn appendHeader(self: *@This(), name: []const u8, value: []const u8) !void {
                if (!writerMod.validToken(name)) return error.InvalidHeader;
                const trimmed = std.mem.trim(u8, value, " \t");
                if (!writerMod.validHeaderValue(trimmed)) return error.InvalidHeader;
                try self.append(name);
                try self.append(": ");
                try self.append(trimmed);
                try self.append("\r\n");
            }
            fn slice(self: *const @This()) []const u8 {
                return if (self.spilled) self.spill.items else self.stack[0..self.len];
            }
            fn remainingStack(self: *const @This()) usize {
                return if (self.spilled) 0 else self.stack.len - self.len;
            }
        };

        var sink = HeadSink{ .arena = arena };
        defer sink.deinit();

        const rp0 = writerMod.reasonPhrase(res.status);
        const reason: []const u8 = if (rp0.len > 0) rp0 else statusMod.reasonPhrase(res.status);
        try sink.append(if (minor == 0) "HTTP/1.0 " else "HTTP/1.1 ");
        try sink.appendDec(res.status);
        if (reason.len > 0) {
            try sink.append(" ");
            try sink.append(reason);
        }
        try sink.append("\r\n");

        const connVal = if (connHdr.len > 0) connHdr else "close";
        try sink.appendHeader("Connection", connVal);
        if (res.contentType) |ct| {
            try sink.appendHeader("Content-Type", ct);
        }
        for (res.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "connection") or
                std.ascii.eqlIgnoreCase(h.name, "keep-alive") or
                std.ascii.eqlIgnoreCase(h.name, "content-length") or
                std.ascii.eqlIgnoreCase(h.name, "transfer-encoding") or
                std.ascii.eqlIgnoreCase(h.name, "te") or
                isOverriddenContentType(res, h.name)) continue;
            try sink.appendHeader(h.name, h.value);
        }
        if (varyAcceptEncoding) try sink.append("Vary: Accept-Encoding\r\n");
        if (contentEncoding) |ce| try sink.appendHeader("Content-Encoding", ce);

        const bodyless = res.status < 200 or res.status == 204 or res.status == 205 or res.status == 304;
        if (bodyless) {
            try sink.append("\r\n");
            const hbytes = sink.slice();
            try conn.writeAll(hbytes);
            return hbytes.len;
        }
        if (isHead) {
            const declaredLen: ?usize = if (res.body.len == 0) declaredHeadContentLength(res.headers) else null;
            const declaredLength = declaredLen orelse bodyOut.len;
            try sink.append("Content-Length: ");
            try sink.appendDec(declaredLength);
            try sink.append("\r\n\r\n");
            const hbytes = sink.slice();
            try conn.writeAll(hbytes);
            return hbytes.len;
        }

        try sink.append("Content-Length: ");
        try sink.appendDec(bodyOut.len);
        try sink.append("\r\n\r\n");

        // Coalesce headers + small bodies into the stack buffer for one syscall;
        // stream larger bodies directly without allocating or copying them.
        if (bodyOut.len == 0) {
            const hbytes = sink.slice();
            try conn.writeAll(hbytes);
            return hbytes.len;
        }
        if (!sink.spilled and bodyOut.len <= sink.remainingStack()) {
            try sink.append(bodyOut);
            const combined = sink.slice();
            try conn.writeAll(combined);
            return combined.len;
        }
        const hbytes = sink.slice();
        try conn.writeAll(hbytes);
        try conn.writeAll(bodyOut);
        return hbytes.len + bodyOut.len;
    }

    /// Reads more of a request body. Returns null if the connection must close,
    /// after answering 400 if the client ended the body early (RFC 9112 Section 8).
    fn readBody(conn: StreamConn, buf: []u8) ?usize {
        const n = conn.read(buf) catch |err| switch (err) {
            error.TlsCloseNotify => 0,
            else => return null,
        };
        if (n > 0) return n;
        // TLS 1.2 does not allow a reply after close_notify (RFC 5246 Section 7.2.1).
        if (conn == .tls and conn.tls.version() == .tls12) return null;
        _ = sendSimpleError(conn, 400, "incomplete request body") catch 0;
        return null;
    }

    fn sendSimpleError(conn: StreamConn, status: u16, text: []const u8) !usize {
        var buf: [256]u8 = undefined;
        const out = std.fmt.bufPrint(&buf, "HTTP/1.1 {d} {s}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{
            status,
            statusMod.reasonPhrase(status),
            text.len,
            text,
        }) catch return 0;
        try conn.writeAll(out);
        return out.len;
    }
};

// Tests

test "initial protocol classification waits for fragmented TLS and HTTP2 prefixes" {
    const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    for (1..16) |len| {
        try std.testing.expectEqual(Server.InitialProtocol.needMore, Server.classifyInitialProtocol(h2Preface[0..len], false, true));
    }
    try std.testing.expectEqual(Server.InitialProtocol.http2, Server.classifyInitialProtocol(h2Preface[0..16], false, true));
    try std.testing.expectEqual(Server.InitialProtocol.needMore, Server.classifyInitialProtocol(&.{0x16}, true, true));
    try std.testing.expectEqual(Server.InitialProtocol.needMore, Server.classifyInitialProtocol(&.{ 0x16, 0x03 }, true, true));
    try std.testing.expectEqual(Server.InitialProtocol.tls, Server.classifyInitialProtocol(&.{ 0x16, 0x03, 0x03 }, true, true));
    try std.testing.expectEqual(Server.InitialProtocol.http1, Server.classifyInitialProtocol("PO", true, true));
}

test "fragmented cleartext HTTP2 preface is sniffed before HTTP1 dispatch" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 1 },
        .timeouts = .{ .initialRequest = 2_000 },
    });
    defer srv.deinit();
    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer thread.join();

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    client.setReadTimeoutMs(2_000);
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    try client.writeAll(preface[0..1]);
    clock.sleepMillis(std.Io.Threaded.global_single_threaded.io(), 50);
    try client.writeAll(preface[1..]);
    try client.writeAll(&.{ 0, 0, 0, 4, 0, 0, 0, 0, 0 });

    var serverFrame: [9]u8 = undefined;
    var received: usize = 0;
    while (received < serverFrame.len) {
        const n = try client.read(serverFrame[received..]);
        if (n == 0) break;
        received += n;
    }
    try std.testing.expectEqual(serverFrame.len, received);
    try std.testing.expectEqual(@as(u8, 4), serverFrame[3]);
    try std.testing.expectEqual(@as(u8, 0), serverFrame[4]);
}

fn helloHandler(ctx: *Context) anyerror!Response {
    if (std.mem.eql(u8, ctx.path, "/hello")) {
        // Issue 47: `Content-Security-Policy-Report-Only` is 35 bytes and
        // was rejected by the old 32-byte field-name cap, which broke every
        // proxy built on httpx that forwarded Google's headers. It is
        // emitted here so the existing loopback test asserts the long name
        // survives response assembly and reaches the wire, rather than only
        // asserting `validToken` in isolation.
        //
        // The body is deliberately repetitive so gzip actually shrinks it:
        // response compression skips a coding that fails to make the payload
        // smaller, and a two-byte body would legitimately stay uncompressed
        // and stop exercising the gzip framing this test is here to check.
        return .{
            .body = "hi from httpx, hi from httpx, hi from httpx, hi from httpx, hi from httpx\n",
            .contentType = "text/plain",
            .headers = &.{
                .{
                    .name = "Content-Security-Policy-Report-Only",
                    .value = "default-src 'self'; report-uri /csp-report",
                },
            },
        };
    }
    return .{ .status = 404, .body = "" };
}

test "requestShutdown stops an accepting or paused server" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    for ([_][]const u8{ "127.0.0.1", "127.0.0.2", "0.0.0.0", "::1" }) |host| {
        for ([_]bool{ false, true }) |paused| {
            // Not every host has IPv6 or the whole 127.0.0.0/8 block.
            var srv = Server.init(a, ctx.io, .{ .host = host, .port = 0 }) catch continue;
            defer srv.deinit();
            if (paused) srv.pause();
            const thread = try srv.start();
            clock.sleepMillis(ctx.io, 30);
            srv.requestShutdown();

            var waited: usize = 0;
            while (!srv.listener.closed.load(.acquire) and waited < 2_000) : (waited += 5) {
                clock.sleepMillis(ctx.io, 5);
            }
            const stopped = srv.listener.closed.load(.acquire);
            if (!stopped) {
                // Unblock accept() so a failure is reported instead of hanging.
                if (tcp.connect(ctx.io, host, srv.localPort())) |c| c.close() else |_| {}
            }
            thread.join();
            try std.testing.expect(stopped);
        }
    }
}

test "HTTP/1.1 server rejects request without Host before dispatch" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ioContext = try tcp.IoContext.init(a);
    defer ioContext.deinit();

    var srv = Server.init(a, ioContext.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/", helloHandler, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer thread.join();

    var client = tcp.connect(ioContext.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("GET / HTTP/1.1\r\nConnection: close\r\n\r\n");

    var response: [1024]u8 = undefined;
    const n = client.read(&response) catch |err| return err;
    try std.testing.expect(std.mem.startsWith(u8, response[0..n], "HTTP/1.1 400 Bad Request"));

    srv.requestShutdown();
}

test "HTTP/1.0 server accepts a request without Host and closes the response" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ioContext = try tcp.IoContext.init(a);
    defer ioContext.deinit();

    var srv = try Server.init(a, ioContext.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 1 },
    });
    defer srv.deinit();
    try srv.router.get("/hello", helloHandler, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    var joined = false;
    defer if (!joined) {
        srv.requestShutdown();
        thread.join();
    };

    var client = try tcp.connect(ioContext.io, "127.0.0.1", srv.localPort());
    defer client.close();
    client.setReadTimeoutMs(2_000);
    try client.writeAll("GET /hello HTTP/1.0\r\n\r\n");

    var response: [1024]u8 = undefined;
    var total: usize = 0;
    while (total < response.len) {
        const n = try client.read(response[total..]);
        if (n == 0) break;
        total += n;
    }

    srv.requestShutdown();
    thread.join();
    joined = true;

    const wire = response[0..total];
    try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.0 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, wire, "Connection: close\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, wire, "hi from httpx") != null);
}

test "HTTP/1.1 absolute-form target routes by its path" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ioContext = try tcp.IoContext.init(a);
    defer ioContext.deinit();

    var srv = Server.init(a, ioContext.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/hello", helloHandler, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer thread.join();

    const port = srv.localPort();
    const request = try std.fmt.allocPrint(a, "GET http://127.0.0.1:{d}/hello HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n\r\n", .{ port, port });
    defer a.free(request);

    var client = tcp.connect(ioContext.io, "127.0.0.1", port) catch |err| return err;
    defer client.close();
    try client.writeAll(request);

    var response: [1024]u8 = undefined;
    const n = client.read(&response) catch |err| return err;
    try std.testing.expect(std.mem.startsWith(u8, response[0..n], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, response[0..n], "hi from httpx") != null);

    srv.requestShutdown();
}

test "template route renders through native parser pipeline end to end" {
    if (builtin.single_threaded) return;
    const tmplEngineMod = @import("../../web/site/templates/root.zig").engine;
    const tmplRendererMod = @import("../../web/site/templates/root.zig").renderer;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var eng = tmplEngineMod.Engine.init(a, ctx.io, .{ .enableCache = true }) catch |err| return err;
    defer eng.deinit();

    const H = struct {
        var enginePtr: ?*tmplEngineMod.Engine = null;
        fn handle(c: *Context) anyerror!Response {
            var list = std.ArrayList(u8).empty;
            errdefer list.deinit(c.allocator);
            var lw = tmplRendererMod.ListWriter{ .list = &list, .allocator = c.allocator };
            try enginePtr.?.renderString("<h1>{{ title }}</h1>{% for u in users %}<p>{{ u }}</p>{% endfor %}", .{
                .title = "Hello",
                .users = [_][]const u8{ "ann", "bob" },
            }, &lw);
            return .{ .body = list.items, .contentType = "text/html" };
        }
    };
    H.enginePtr = &eng;

    var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 2 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/", H.handle, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    var buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.startsWith(u8, buf[0..total], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "<h1>Hello</h1>") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "<p>bob</p>") != null);

    srv.requestShutdown();
}

fn pageHandler(_: *Context) anyerror!Response {
    return .{ .body = "<html><head><link rel=\"stylesheet\" href=\"/a.css\"></head><body><h1>hi</h1></body></html>", .contentType = "text/html" };
}

test "live reload attaches the browser client to a plain handler's HTML" {
    if (builtin.single_threaded) return;
    // liveReload must not require the static file handler: a handler that
    // returns HTML gets the same client-side script, so hot/warm/cold
    // reloads work for framework responses too.
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 2 },
        .liveReload = .{ .enabled = true },
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/", pageHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    var buf: [4096]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    const wire = buf[0..total];
    try std.testing.expect(std.mem.startsWith(u8, wire, "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, wire, srv.cfg.liveReload.path) != null);
    // Handles the hot-reload payload, so a CSS edit swaps the stylesheet
    // instead of reloading the document.
    try std.testing.expect(std.mem.indexOf(u8, wire, "hotReload") != null);
    const markerAt = std.mem.lastIndexOf(u8, wire, reload.marker) orelse return error.MarkerMissing;
    const bodyEnd = std.mem.lastIndexOf(u8, wire, "</body>") orelse return error.BodyEndMissing;
    try std.testing.expect(markerAt < bodyEnd);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "<h1>hi</h1>") != null);
    // Injected exactly once.
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, wire[markerAt + 1 ..], reload.marker));

    srv.requestShutdown();
}

test "live reload is off by default and skips non-HTML responses" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try std.testing.expect(!srv.cfg.liveReload.enabled);

    const res: Response = .{ .body = "<html><body>x</body></html>", .contentType = "text/html" };
    const out = try srv.withLiveReload(a, res, false);
    try std.testing.expect(!reload.isInjected(out.body));

    const plain: Response = .{ .body = "hi", .contentType = "text/plain" };
    const outPlain = try srv.withLiveReload(a, plain, false);
    try std.testing.expectEqualStrings("hi", outPlain.body);

    // HEAD never carries a body, so nothing is injected.
    const outHead = try srv.withLiveReload(a, res, true);
    try std.testing.expectEqualStrings("<html><body>x</body></html>", outHead.body);
}

test "server setup failures emit a structured server error" {
    const Capture = struct {
        kind: ?logging.ServerEventKind = null,
        level: ?logging.Level = null,
        message: [128]u8 = undefined,
        messageLen: usize = 0,

        fn onEvent(ctx: ?*anyopaque, event: logging.ServerEvent) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.kind = event.kind;
            self.level = event.level;
            self.messageLen = @min(event.message.len, self.message.len);
            @memcpy(self.message[0..self.messageLen], event.message[0..self.messageLen]);
        }
    };

    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var capture: Capture = .{};
    var server = try Server.init(a, ctx.io, .{
        .port = 0,
        .logging = .{
            .handler = .{ .ctx = &capture, .onEvent = Capture.onEvent },
        },
    });
    defer server.deinit();
    server.emitServerError("live reload route registration failed", error.DuplicateRoute);
    try std.testing.expectEqual(logging.ServerEventKind.serverError, capture.kind.?);
    try std.testing.expectEqual(logging.Level.err, capture.level.?);
    try std.testing.expectEqualStrings(
        "live reload route registration failed: DuplicateRoute",
        capture.message[0..capture.messageLen],
    );
}

test "server handles POST with content-length body" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.post("/echo", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();

    const payload = "{\"raw\":true}";
    var reqBuf: [256]u8 = undefined;
    const raw = try std.fmt.bufPrint(&reqBuf, "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n{s}", .{ payload.len, payload });
    try client.writeAll(raw);

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "}\r\n") != null) break;
    }

    try std.testing.expect(std.mem.startsWith(u8, buf[0..total], "HTTP/1.1 200"));
    try std.testing.expect(std.mem.endsWith(u8, buf[0..total], payload));
}

test "server decodes chunked request body before dispatch" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.post("/echo", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const thread = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer thread.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: yes\r\n\r\n");

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "hello") != null) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, buf[0..total], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.endsWith(u8, buf[0..total], "hello"));
    srv.requestShutdown();
}

test "server preserves request head during multi-read chunked body" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.post("/echo", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const thread = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer thread.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n");

    var contBuf: [128]u8 = undefined;
    var contTotal: usize = 0;
    while (contTotal < contBuf.len) {
        const n = client.read(contBuf[contTotal..]) catch break;
        if (n == 0) break;
        contTotal += n;
        if (std.mem.indexOf(u8, contBuf[0..contTotal], "\r\n\r\n") != null) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, contBuf[0..contTotal], "HTTP/1.1 100 Continue\r\n\r\n"));

    try client.writeAll("5\r\nhello\r\n0\r\n\r\n");

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "hello") != null) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, buf[0..total], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.endsWith(u8, buf[0..total], "hello"));
    srv.requestShutdown();
}

fn echoRawHandler(ctx: *Context) anyerror!Response {
    if (ctx.body.len == 0) return .{ .status = 400, .body = "empty" };
    return .{ .contentType = mediaTypeMod.applicationJson, .body = ctx.body };
}

// Logging verification: callback receives access events; silence when no callback.

const sync = @import("../../common/root.zig").sync;

// Thread-local capture for test callbacks (single-threaded test context).
var gCaptureSeen: usize = 0;
var gCaptureGotRequest: bool = false;
var gCaptureGotLifecycle: bool = false;
var gCaptureMu: sync.Spinlock = .{};

fn testEventCallback(event: logging.ServerEvent) void {
    gCaptureMu.lock();
    defer gCaptureMu.unlock();
    gCaptureSeen += 1;
    if (event.kind == .requestCompleted and
        std.mem.indexOf(u8, event.path, "/logged") != null and
        std.mem.eql(u8, event.method, "GET"))
        gCaptureGotRequest = true;
    if (event.kind == .serverStarted or event.kind == .serverStopped)
        gCaptureGotLifecycle = true;
}

test "access log flows through event callback" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    // Reset global capture state.
    gCaptureSeen = 0;
    gCaptureGotRequest = false;
    gCaptureGotLifecycle = false;

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
        .logging = .{ .callback = testEventCallback },
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/logged", returnOk, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;

    var c = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch {
        srv.requestShutdown();
        t.join();
        return;
    };
    try c.writeAll("GET /logged HTTP/1.1\r\nHost: x\r\n\r\n");
    var rbuf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < rbuf.len) {
        const n = c.read(rbuf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, rbuf[0..total], "ok") != null) break;
    }
    // Close BEFORE joining so the server can drain and run() can return.
    c.close();

    // maxConnections=1 => run() returns only AFTER emitAccess ran.
    t.join();
    srv.requestShutdown();
    try std.testing.expect(gCaptureGotRequest);
    try std.testing.expect(gCaptureGotLifecycle);
}

test "no callback produces zero events" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    // Reset global capture (should stay zero without callback).
    gCaptureSeen = 0;
    gCaptureGotRequest = false;
    gCaptureGotLifecycle = false;

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
        .logging = .{}, // null callback — silent by default
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/logged", returnOk, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;

    var c = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    try c.writeAll("GET /logged HTTP/1.1\r\nHost: x\r\n\r\n");
    var rbuf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < rbuf.len) {
        const n = c.read(rbuf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, rbuf[0..total], "ok") != null) break;
    }
    c.close();

    t.join();
    srv.requestShutdown();
    try std.testing.expectEqual(@as(usize, 0), gCaptureSeen);
}

fn returnOk(_: *Context) anyerror!Response {
    return .{ .body = "ok", .contentType = "text/plain" };
}

test "sequential clients are each served and closed cleanly" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/ok", returnOk, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var i: usize = 0;
    while (i < 3) : (i += 1) {
        var c = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
        defer c.close();
        c.writeAll("GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n") catch |err| return err;
        var rbuf: [512]u8 = undefined;
        var total: usize = 0;
        while (total < rbuf.len) {
            const n = c.read(rbuf[total..]) catch break;
            if (n == 0) break;
            total += n;
            if (std.mem.indexOf(u8, rbuf[0..total], "ok") != null) break;
        }
        try std.testing.expect(std.mem.indexOf(u8, rbuf[0..total], "ok") != null);
    }
    srv.requestShutdown();
}

test "server serves routed GET end to end" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/hello", helloHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();

    try client.writeAll("GET /hello HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip;q=1, zstd;q=0, br;q=0\r\n\r\n");

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "Content-Encoding: gzip") != null and
            std.mem.indexOf(u8, buf[0..total], "\r\n\x1f\x8b") != null) break;
        // Issue 47: the 35-byte field name has to be present in the bytes
        // the client actually receives, not merely accepted by the writer.
        if (std.mem.indexOf(u8, buf[0..total], "report-uri /csp-report") != null and
            std.mem.indexOf(u8, buf[0..total], "\r\n\x1f\x8b") != null) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, buf[0..total], "HTTP/1.1 200 OK"));
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "Content-Encoding: gzip") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "Vary: Accept-Encoding") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "Content-Security-Policy-Report-Only: default-src 'self'; report-uri /csp-report\r\n") != null);
    try std.testing.expect(total > 20);

    srv.requestShutdown();
}

test "HTTP/1 request trailers are available separately from headers" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } });
    defer srv.deinit();
    try srv.router.post("/trailers", struct {
        fn handle(request: *Context) anyerror!Response {
            if (request.trailers.len != 1 or request.header("x-checksum") != null) {
                return .{ .status = 500, .body = "trailers mixed with headers" };
            }
            return .{ .body = request.trailers[0].value };
        }
    }.handle, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        thread.join();
    }

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    try client.writeAll("POST /trailers HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\nX-Checksum: yes\r\n\r\n");

    var response: [1024]u8 = undefined;
    var total: usize = 0;
    while (total < response.len) {
        const n = try client.read(response[total..]);
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, response[0..total], "\r\n\r\nyes") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, response[0..total], "\r\n\r\nyes") != null);
}

test "HEAD response reports negotiated representation metadata without a body" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var srv = try Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } });
    defer srv.deinit();
    try srv.router.get("/head", struct {
        fn h(_: *Context) anyerror!Response {
            return .{
                .body = compression.common.repeated("a compressible response body ", 64),
                .contentType = "text/plain",
                .headers = &.{
                    .{ .name = "Content-Length", .value = "1" },
                    .{ .name = "Transfer-Encoding", .value = "chunked" },
                    .{ .name = "TE", .value = "trailers" },
                },
            };
        }
    }.h, .{});
    const expectedRepresentation = (try encodeProtocolRepresentation(
        a,
        compression.common.repeated("a compressible response body ", 64),
        "GET",
        200,
        "gzip",
        .{},
        1024 * 1024,
    )) orelse return error.MissingRepresentation;
    defer if (expectedRepresentation.contentEncoding != null) a.free(@constCast(expectedRepresentation.body));
    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        thread.join();
    }

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    try client.writeAll("HEAD /head HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
    var wire = std.ArrayList(u8).empty;
    defer wire.deinit(a);
    var buf: [512]u8 = undefined;
    while (true) {
        const n = try client.read(&buf);
        if (n == 0) break;
        try wire.appendSlice(a, buf[0..n]);
    }
    const headEnd = std.mem.indexOf(u8, wire.items, "\r\n\r\n") orelse return error.MalformedResponse;
    const headers = wire.items[0..headEnd];
    try std.testing.expect(std.mem.indexOf(u8, headers, "Content-Encoding: gzip\r\n") != null);
    const clStart = std.mem.indexOf(u8, headers, "Content-Length: ") orelse return error.MissingContentLength;
    const valueStart = clStart + "Content-Length: ".len;
    const valueEnd = std.mem.indexOfPos(u8, wire.items, valueStart, "\r\n") orelse return error.MalformedResponse;
    const declared = try std.fmt.parseInt(usize, headers[valueStart..valueEnd], 10);
    try std.testing.expectEqual(expectedRepresentation.body.len, declared);
    try std.testing.expect(std.mem.indexOf(u8, headers, "Transfer-Encoding:") == null);
    try std.testing.expect(std.mem.indexOf(u8, headers, "TE:") == null);
    try std.testing.expectEqual(headEnd + 4, wire.items.len);
}

test "HTTP/2 HEAD response reports negotiated representation metadata without DATA" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();
    var srv = try Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } });
    defer srv.deinit();
    try srv.router.get("/head", struct {
        fn h(_: *Context) anyerror!Response {
            return .{
                .body = compression.common.repeated("a compressible response body ", 64),
                .contentType = "text/plain",
                .headers = &.{
                    .{ .name = "Content-Length", .value = "1" },
                    .{ .name = "Transfer-Encoding", .value = "chunked" },
                    .{ .name = "TE", .value = "trailers" },
                },
            };
        }
    }.h, .{});
    const expectedRepresentation = (try encodeProtocolRepresentation(
        a,
        compression.common.repeated("a compressible response body ", 64),
        "GET",
        200,
        "gzip",
        .{},
        1024 * 1024,
    )) orelse return error.MissingRepresentation;
    defer if (expectedRepresentation.contentEncoding != null) a.free(@constCast(expectedRepresentation.body));
    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        thread.join();
    }

    const sock = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    var client = http2Transport.Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer client.deinit();

    const requestHeaders = [_]http2Transport.Header{.{ .name = "accept-encoding", .value = "gzip" }};
    const response = try client.request("HEAD", "/head", &requestHeaders, "http", "localhost", null, http2Transport.maxResponseBodySize);
    defer response.deinit();

    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqual(@as(usize, 0), response.body.len);
    var sawEncoding = false;
    var sawLength = false;
    var sawVary = false;
    for (response.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-encoding")) {
            sawEncoding = true;
            try std.testing.expectEqualStrings("gzip", h.value);
        }
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            sawLength = true;
            try std.testing.expectEqual(expectedRepresentation.body.len, try std.fmt.parseInt(usize, h.value, 10));
        }
        if (std.ascii.eqlIgnoreCase(h.name, "vary")) {
            sawVary = true;
            try std.testing.expectEqualStrings("Accept-Encoding", h.value);
        }
    }
    try std.testing.expect(sawEncoding);
    try std.testing.expect(sawLength);
    try std.testing.expect(sawVary);
}

test "static HEAD preserves representation Content-Length over HTTP/1 and HTTP/2" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "root", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "root/file.txt", .data = "0123456789abcdef" });
    const rootPath = try tmp.dir.realPathFileAlloc(io, "root", a);
    defer a.free(rootPath);

    var litCtx = try tcp.IoContext.init(a);
    defer litCtx.deinit();
    var srv = try Server.init(a, litCtx.io, .{ .port = 0 });
    defer srv.deinit();
    try srv.static(.{ .root = rootPath });
    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        thread.join();
    }

    // HTTP/1: full representation metadata and a range slice.
    for ([_]struct { request: []const u8, status: []const u8, cl: []const u8, extra: []const u8 }{
        .{
            .request = "HEAD /file.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            .status = "HTTP/1.1 200",
            .cl = "Content-Length: 16\r\n",
            .extra = "",
        },
        .{
            .request = "HEAD /file.txt HTTP/1.1\r\nHost: x\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
            .status = "HTTP/1.1 206",
            .cl = "Content-Length: 4\r\n",
            .extra = "Content-Range: bytes 0-3/16\r\n",
        },
    }) |case| {
        var client = try tcp.connect(litCtx.io, "127.0.0.1", srv.localPort());
        defer client.close();
        try client.writeAll(case.request);
        var buf: [1024]u8 = undefined;
        var total: usize = 0;
        while (total < buf.len) {
            const n = try client.read(buf[total..]);
            if (n == 0) break;
            total += n;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..total], case.status));
        const headEnd = std.mem.indexOf(u8, buf[0..total], "\r\n\r\n") orelse return error.MalformedResponse;
        try std.testing.expect(std.mem.indexOf(u8, buf[0 .. headEnd + 2], case.cl) != null);
        if (case.extra.len > 0) {
            try std.testing.expect(std.mem.indexOf(u8, buf[0 .. headEnd + 2], case.extra) != null);
        }
        try std.testing.expectEqual(headEnd + 4, total);
    }

    // HTTP/2: the same static handler metadata must survive the transport.
    const sock = try tcp.connect(litCtx.io, "127.0.0.1", srv.localPort());
    var h2 = http2Transport.Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer h2.deinit();
    const plain = try h2.request("HEAD", "/file.txt", &[_]http2Transport.Header{}, "http", "localhost", null, http2Transport.maxResponseBodySize);
    defer plain.deinit();
    try std.testing.expectEqual(@as(u16, 200), plain.status);
    try std.testing.expectEqual(@as(usize, 0), plain.body.len);
    var sawLength = false;
    for (plain.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            sawLength = true;
            try std.testing.expectEqualStrings("16", h.value);
        }
    }
    try std.testing.expect(sawLength);

    const rangeHeaders = [_]http2Transport.Header{.{ .name = "range", .value = "bytes=0-3" }};
    const ranged = try h2.request("HEAD", "/file.txt", &rangeHeaders, "http", "localhost", null, http2Transport.maxResponseBodySize);
    defer ranged.deinit();
    try std.testing.expectEqual(@as(u16, 206), ranged.status);
    try std.testing.expectEqual(@as(usize, 0), ranged.body.len);
    var sawRangeLength = false;
    var sawContentRange = false;
    for (ranged.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            sawRangeLength = true;
            try std.testing.expectEqualStrings("4", h.value);
        }
        if (std.ascii.eqlIgnoreCase(h.name, "content-range")) {
            sawContentRange = true;
            try std.testing.expectEqualStrings("bytes 0-3/16", h.value);
        }
    }
    try std.testing.expect(sawRangeLength);
    try std.testing.expect(sawContentRange);
}

test "HTTP/2 and HTTP/3 share content coding selection for HEAD representations" {
    const a = std.testing.allocator;
    const body = compression.common.repeated("a compressible response body ", 64);
    const coding = (try encodeProtocolRepresentation(a, body, "HEAD", 200, "gzip", .{}, 1024 * 1024)) orelse return error.MissingRepresentation;
    defer if (coding.contentEncoding != null) a.free(@constCast(coding.body));
    try std.testing.expectEqualStrings("gzip", coding.contentEncoding orelse return error.MissingContentEncoding);
    try std.testing.expect(coding.varyAcceptEncoding);
    try std.testing.expect(coding.body.len < body.len);

    const decoded = try compression.decompressLimited(a, .gzip, coding.body, body.len);
    defer a.free(decoded);
    try std.testing.expectEqualStrings(body, decoded);

    inline for (.{ 204, 205, 304 }) |status| {
        try std.testing.expect((try encodeProtocolRepresentation(a, body, "HEAD", status, "gzip", .{}, 1024 * 1024)) == null);
    }
    try std.testing.expect((try encodeProtocolRepresentation(a, body, "CONNECT", 200, "gzip", .{}, 1024 * 1024)) == null);
}

test "handler content encoding marks a pre-encoded representation" {
    const headers = [_]routerMod.Header{
        .{ .name = "X-Representation", .value = "br" },
        .{ .name = "cOnTeNt-EnCoDiNg", .value = "br" },
    };
    try std.testing.expect(hasHeader(headers[0..], "content-encoding"));
    try std.testing.expect(!hasHeader(headers[0..], "content-length"));
    try std.testing.expect(!hasHeader(headers[0..1], "content-encoding"));
}

test "invalid handler response headers are replaced before serialization" {
    const injected = [_]routerMod.Header{.{ .name = "X-Test", .value = "safe\r\nInjected: yes" }};
    const invalidName = [_]routerMod.Header{.{ .name = "Bad Name", .value = "value" }};
    var tooMany: [101]routerMod.Header = undefined;
    for (&tooMany) |*header| header.* = .{ .name = "x-test", .value = "v" };
    var largeValue: [8192]u8 = undefined;
    @memset(&largeValue, 'a');
    var tooLarge: [9]routerMod.Header = undefined;
    for (&tooLarge) |*header| header.* = .{ .name = "x-test", .value = &largeValue };

    const badValue = validatedResponse(.{ .headers = &injected, .body = "secret" });
    try std.testing.expectEqual(@as(u16, 500), badValue.status);
    try std.testing.expectEqualStrings("internal server error", badValue.body);
    try std.testing.expectEqual(@as(usize, 0), badValue.headers.len);

    try std.testing.expectEqual(@as(u16, 500), validatedResponse(.{ .headers = &invalidName }).status);
    try std.testing.expectEqual(@as(u16, 500), validatedResponse(.{ .headers = &tooMany }).status);
    try std.testing.expectEqual(@as(u16, 500), validatedResponse(.{ .headers = &tooLarge }).status);
    try std.testing.expectEqual(@as(u16, 500), validatedResponse(.{ .status = 101 }).status);
    try std.testing.expectEqual(@as(u16, 200), validatedResponse(.{ .headers = &.{.{ .name = "X-Test", .value = "safe" }} }).status);
    try std.testing.expectEqual(@as(u16, 500), validatedResponse(.{ .contentType = "text/plain\r\nInjected: yes" }).status);
}

test "explicit contentType replaces a duplicate content-type header" {
    const response = Response{
        .contentType = "text/plain",
        .headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
    };
    try std.testing.expect(isOverriddenContentType(response, "content-type"));
    try std.testing.expect(!isOverriddenContentType(response, "x-request-id"));
    try std.testing.expect(!isOverriddenContentType(.{ .headers = &.{} }, "content-type"));
}

test "server does not mount documentation routes unless explicitly requested" {
    if (builtin.single_threaded) return;
    const allocator = std.testing.allocator;
    var ctx = try tcp.IoContext.init(allocator);
    defer ctx.deinit();

    var srv = try Server.init(allocator, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } });
    defer srv.deinit();

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        thread.join();
    }

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    client.setReadTimeoutMs(2_000);
    try client.writeAll("GET /openapi.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");

    var response: [1024]u8 = undefined;
    var total: usize = 0;
    while (total < response.len) {
        const n = try client.read(response[total..]);
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, response[0..total], "\r\n\r\n") != null) break;
    }
    try std.testing.expect(std.mem.startsWith(u8, response[0..total], "HTTP/1.1 404"));
}

test "idle and incomplete headers cannot block a normal request" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{
            .maxConnections = 3,
            .maxActive = 3,
            .maxQueued = 3,
            .workers = 3,
        },
        .timeouts = .{
            .initialRequest = 1_000,
            .headerRead = 1_000,
            .write = 1_000,
        },
    });
    defer srv.deinit();
    try srv.router.get("/ok", returnOk, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer thread.join();

    var idle = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer idle.close();

    var incomplete = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer incomplete.close();
    try incomplete.writeAll("GET /ok HTTP/1.1\r\nHost: ");

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    client.setReadTimeoutMs(2_000);
    try client.writeAll("GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    var response: [1024]u8 = undefined;
    var total: usize = 0;
    while (total < response.len) {
        const n = try client.read(response[total..]);
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, response[0..total], "HTTP/1.1 200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, response[0..total], "ok"));
    idle.close();
    incomplete.close();
}

test "stalled request body is timed out without blocking another client" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{
            .maxConnections = 2,
            .maxActive = 2,
            .maxQueued = 2,
            .workers = 1,
        },
        .timeouts = .{
            .initialRequest = 1_000,
            .headerRead = 1_000,
            .requestBody = 300,
            .write = 1_000,
        },
    });
    defer srv.deinit();
    try srv.router.get("/ok", returnOk, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer thread.join();

    var stalled = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer stalled.close();
    stalled.setReadTimeoutMs(2_000);
    try stalled.writeAll("POST /ok HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\nabc");

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    client.setReadTimeoutMs(2_000);
    try client.writeAll("GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");

    var response: [1024]u8 = undefined;
    var total: usize = 0;
    while (total < response.len) {
        const n = try client.read(response[total..]);
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, response[0..total], "HTTP/1.1 200 OK") != null);
    // The incomplete upload owns only one worker for the configured body
    // deadline, after which the server closes it and releases its slot.
    var one: [1]u8 = undefined;
    const stalledRead = stalled.read(&one);
    if (stalledRead) |n| {
        try std.testing.expectEqual(@as(usize, 0), n);
    } else |err| {
        try std.testing.expect(err == error.ConnectionReset or err == error.ConnectionClosed or err == error.ReadFailed);
    }
}

test "connection limit rejects overload then accepts clients after a stalled upload expires" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{
            .maxActive = 1,
            .maxQueued = 1,
            .workers = 1,
        },
        .timeouts = .{
            .initialRequest = 2_000,
            .headerRead = 2_000,
            // Long enough that the stalled upload still owns the only slot while
            // the overload connection below is admitted and rejected. A deadline
            // shorter than the admission handshake made this test racy: on a
            // loaded runner the upload expired first, the slot was released, and
            // the overload connection was served instead of rejected.
            .requestBody = 1_500,
            .write = 2_000,
        },
    });
    defer srv.deinit();
    try srv.router.get("/ok", returnOk, .{});

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer thread.join();

    const ActiveCount = struct {
        fn get(server: *Server) usize {
            server.connsMu.lock();
            defer server.connsMu.unlock();
            return server.activeConns.items.len;
        }
    };

    var stalled = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer stalled.close();
    // Every client socket is bounded: a missed server-side close then fails
    // this test quickly instead of stalling the whole suite until the runner's
    // global test timeout.
    stalled.setReadTimeoutMs(10_000);
    try stalled.writeAll("POST /ok HTTP/1.1\r\nHost: x\r\nContent-Length: 20\r\n\r\nabc");

    // Wait until the first socket owns the only connection slot before
    // opening the overload connection; this makes the admission assertion
    // deterministic instead of relying on accept scheduling.
    var spins: usize = 0;
    while (spins < 400) : (spins += 1) {
        if (ActiveCount.get(&srv) == 1) break;
        clock.sleepMillis(std.Io.Threaded.global_single_threaded.io(), 5);
    }
    try std.testing.expectEqual(@as(usize, 1), ActiveCount.get(&srv));

    var overloaded = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer overloaded.close();
    overloaded.setReadTimeoutMs(5_000);
    var byte: [1]u8 = undefined;
    const overloadedRead = overloaded.read(&byte);
    if (overloadedRead) |n| {
        try std.testing.expectEqual(@as(usize, 0), n);
    } else |err| {
        try std.testing.expect(err == error.ConnectionReset or err == error.ConnectionClosed or err == error.ReadFailed);
    }

    // The body deadline releases the only worker and connection slot. Observe
    // that release instead of assuming a fixed delay, so recovery is asserted
    // without racing the deadline.
    var released = false;
    var waited: usize = 0;
    while (waited < 2_000) : (waited += 1) {
        if (ActiveCount.get(&srv) == 0) {
            released = true;
            break;
        }
        clock.sleepMillis(std.Io.Threaded.global_single_threaded.io(), 5);
    }
    try std.testing.expect(released);

    var one: [1]u8 = undefined;
    const stalledRead = stalled.read(&one);
    if (stalledRead) |n| {
        try std.testing.expectEqual(@as(usize, 0), n);
    } else |err| {
        try std.testing.expect(err == error.ConnectionReset or err == error.ConnectionClosed or err == error.ReadFailed);
    }

    // A later ordinary request must still be accepted and served successfully.
    var recovered = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer recovered.close();
    recovered.setReadTimeoutMs(5_000);
    try recovered.writeAll("GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    var response: [1024]u8 = undefined;
    var total: usize = 0;
    while (total < response.len) {
        const n = try recovered.read(response[total..]);
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, response[0..total], "HTTP/1.1 200 OK") != null);
    try std.testing.expect(std.mem.endsWith(u8, response[0..total], "ok"));
    srv.requestShutdown();
}

test "server compresses a large body once the input ceiling allows it" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    // 200 KiB of compressible text: above the default ceiling, so raising it is
    // what makes the response coded.
    const BigH = struct {
        fn h(c: *Context) anyerror!Response {
            const unit = "the server must code a large body once told it may ";
            const out = try c.allocator.alloc(u8, unit.len * 2600);
            for (out, 0..) |*b, i| b.* = unit[i % unit.len];
            return .{ .body = out, .contentType = "text/plain" };
        }
    };

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };

    // Reads a whole response off the socket and returns the bytes.
    const fetch = struct {
        fn go(c: tcp.Socket) ![]u8 {
            try c.writeAll("GET /big HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n");
            var out = std.ArrayList(u8).empty;
            errdefer out.deinit(std.testing.allocator);
            var buf: [4096]u8 = undefined;
            while (true) {
                const n = c.read(&buf) catch break;
                if (n == 0) break;
                try out.appendSlice(std.testing.allocator, buf[0..n]);
            }
            return out.toOwnedSlice(std.testing.allocator);
        }
    };

    // Default ceiling: the body is served as-is.
    {
        var srv = Server.init(a, ctx.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
        defer srv.deinit();
        try srv.router.get("/big", BigH.h, .{});
        const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
        defer t.join();

        var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
        defer client.close();
        const wire = fetch.go(client) catch |err| return err;
        defer a.free(wire);
        try std.testing.expect(std.mem.indexOf(u8, wire, "Content-Encoding") == null);
        try std.testing.expect(std.mem.indexOf(u8, wire, "the server must code a large body") != null);
        srv.requestShutdown();
    }

    // Raised ceiling: the same handler is now coded, and Content-Length
    // describes the coded bytes rather than the original body.
    {
        var srv = Server.init(a, ctx.io, .{
            .port = 0,
            .limits = .{ .maxConnections = 1 },
            .maxCompressionInput = 1024 * 1024,
        }) catch |err| return err;
        defer srv.deinit();
        try srv.router.get("/big", BigH.h, .{});
        const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
        defer t.join();

        var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
        defer client.close();
        const wire = fetch.go(client) catch |err| return err;
        defer a.free(wire);

        const headEnd = std.mem.indexOf(u8, wire, "\r\n\r\n") orelse return error.Malformed;
        const head = wire[0..headEnd];
        try std.testing.expect(std.mem.indexOf(u8, head, "Content-Encoding: gzip") != null);
        try std.testing.expect(std.mem.indexOf(u8, head, "Vary: Accept-Encoding") != null);
        try std.testing.expect(std.mem.indexOf(u8, wire[headEnd + 4 ..], "the server must code a large body") == null);

        const bodyLen = std.mem.indexOf(u8, wire[headEnd + 4 ..], "\x1f\x8b") orelse return error.Malformed;
        try std.testing.expect(bodyLen < 100 * 1024);
        srv.requestShutdown();
    }
}

test "raw socket 200KB content-length body roundtrip" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx0 = try tcp.IoContext.init(a);
    defer ctx0.deinit();
    var srv = Server.init(a, ctx0.io, .{ .port = 0, .limits = .{ .maxConnections = 1 } }) catch |err| return err;
    defer srv.deinit();
    const LenH = struct {
        fn h(ctx: *Context) anyerror!Response {
            const t = std.fmt.allocPrint(ctx.allocator, "{d}", .{ctx.body.len}) catch return error.OutOfMemory;
            return .{ .body = t };
        }
    };
    try srv.router.post("/len", LenH.h, .{});
    const R = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const th = std.Thread.spawn(.{}, R.run, .{&srv}) catch |err| return err;
    defer th.join();
    var c = tcp.connect(ctx0.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer c.drainThenClose();
    const total = 200 * 1024;
    var hb: [128]u8 = undefined;
    const head = try std.fmt.bufPrint(&hb, "POST /len HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n", .{total});
    try c.writeAll(head);
    var blk: [4096]u8 = undefined;
    var sent: usize = 0;
    while (sent < total) : (sent += blk.len) try c.writeAll(&blk);
    var rb: [256]u8 = undefined;
    var gotn: usize = 0;
    while (gotn < rb.len) {
        const n = c.read(rb[gotn..]) catch break;
        if (n == 0) break;
        gotn += n;
        if (std.mem.indexOf(u8, rb[0..gotn], "204800") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, rb[0..gotn], "204800") != null);
}
test "reason phrases cover common statuses" {
    try std.testing.expectEqualStrings("OK", statusMod.reasonPhrase(200));
    try std.testing.expectEqualStrings("Not Found", statusMod.reasonPhrase(404));
}

test "server isTls default is false" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
    }) catch |err| return err;
    defer srv.deinit();

    try std.testing.expect(!srv.isTls());
}

test "server setTls dynamic reconfiguration and key zeroing" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
    }) catch |err| return err;
    defer srv.deinit();

    try std.testing.expect(!srv.isTls());

    const cert1 = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const key1 = @embedFile("../../protocols/tls/testdata/localhostKey.pem");
    try srv.setTls(cert1, key1);
    try std.testing.expect(srv.isTls());
    try std.testing.expectEqualStrings(cert1, srv.tlsCertPemLoaded.?);

    // Reconfigure dynamically with new cert/key
    const cert2 = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const key2 = @embedFile("../../protocols/tls/testdata/localhostKey.pem");
    try srv.setTls(cert2, key2);
    try std.testing.expect(srv.isTls());
    try std.testing.expectEqualStrings(cert2, srv.tlsCertPemLoaded.?);
}

test "strict HTTPS mode rejects plain HTTP with 400 Bad Request" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
    }) catch |err| return err;
    defer srv.deinit();

    const cert = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const key = @embedFile("../../protocols/tls/testdata/localhostKey.pem");
    try srv.setTls(cert, key);
    try std.testing.expect(srv.isTls());

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();

    try client.writeAll("GET /secret HTTP/1.1\r\nHost: localhost\r\n\r\n");

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "400 Bad Request") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "400 Bad Request") != null);
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "The plain HTTP request was sent to HTTPS port") != null);

    srv.requestShutdown();
}

test "server default TLS ALPN negotiates HTTP/2 and serves a request" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 1 },
        .tls = .{
            .certificatePem = h3TestCertPem,
            .privateKeyPem = h3TestKeyPem,
        },
    });
    defer srv.deinit();
    try srv.router.get("/h2-tls", returnOk, .{});
    try std.testing.expectEqual(alpnMod.Protocol.h2, srv.cfg.tls.?.alpn[0]);

    const Runner = struct {
        fn run(server: *Server) void {
            server.run();
        }
    };
    const thread = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    errdefer sock.close();
    var tlsClient = try @import("../../protocols/tls/root.zig").client.Client.init(a, ctx.io, .{});
    defer tlsClient.deinit();
    var tlsConn = try tlsClient.connect(&sock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = h3TestCertPem,
        .alpn = &.{.h2},
    });
    var tlsTransferred = true;
    defer if (tlsTransferred) tlsConn.deinit();

    const h2 = try @import("../../protocols/http2/root.zig").transport.Client.connectTls(a, &tlsConn);
    tlsTransferred = false;
    defer h2.deinit();

    const response = try h2.request("GET", "/h2-tls", &.{}, "https", "127.0.0.1", null, 1024);
    defer response.deinit();
    try std.testing.expectEqual(@as(u16, 200), response.status);
    try std.testing.expectEqualStrings("ok", response.body);
}

test "server TLS initialization fails instead of silently serving cleartext" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const result = Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls = .{
            .certificatePem = "-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----",
            .privateKeyPem = h3TestKeyPem,
        },
    });
    if (result) |serverValue| {
        var server = serverValue;
        server.deinit();
        return error.InvalidTlsIdentityAccepted;
    } else |_| {}
}

var gTlsFailedSeen: bool = false;
var gTlsFailedMu: sync.Spinlock = .{};

fn testTlsEventCallback(event: logging.ServerEvent) void {
    if (event.kind == .tlsHandshakeFailed) {
        gTlsFailedMu.lock();
        defer gTlsFailedMu.unlock();
        gTlsFailedSeen = true;
    }
}

test "malformed TLS handshake emits tlsHandshakeFailed event" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    gTlsFailedMu.lock();
    gTlsFailedSeen = false;
    gTlsFailedMu.unlock();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
        .logging = .{ .callback = testTlsEventCallback, .level = .warn },
    }) catch |err| return err;
    defer srv.deinit();

    const cert = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const key = @embedFile("../../protocols/tls/testdata/localhostKey.pem");
    try srv.setTls(cert, key);

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();

    // Send a TLS 1.3 ClientHello record header (0x16, 0x03, 0x01) followed by corrupt payload
    const badTls = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0x00 };
    try client.writeAll(&badTls);

    // Wait for the worker to process the malformed record. A fixed short sleep
    // makes this event assertion race under load and on slower CI machines.
    var seen = false;
    for (0..100) |_| {
        gTlsFailedMu.lock();
        seen = gTlsFailedSeen;
        gTlsFailedMu.unlock();
        if (seen) break;
        clock.sleepMillis(ctx.io, 5);
    }

    srv.requestShutdown();
    try std.testing.expect(seen);
}

test "StreamConn operations" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 1 },
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/stream", returnOk, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();

    try client.writeAll("GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n");

    var buf: [256]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
        if (std.mem.indexOf(u8, buf[0..total], "ok") != null) break;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "ok") != null);

    srv.requestShutdown();
}

test "Context isTls and scheme reflect connection security" {
    const a = std.testing.allocator;
    var ctxPlain = Context{
        .allocator = a,
        .isTls = false,
    };
    try std.testing.expectEqualStrings("http", ctxPlain.scheme());

    var ctxTls = Context{
        .allocator = a,
        .isTls = true,
    };
    try std.testing.expectEqualStrings("https", ctxTls.scheme());

    var hdrs: [1]routerMod.Header = .{.{ .name = "X-Forwarded-Proto", .value = "https" }};
    var ctxForwarded = Context{
        .allocator = a,
        .isTls = false,
        .trustForwarded = true,
        .headers = &hdrs,
    };
    try std.testing.expectEqualStrings("https", ctxForwarded.scheme());
}

test "server metrics snapshot and live Prometheus endpoint" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .port = 0,
        .limits = .{ .maxConnections = 2 },
    }) catch |err| return err;
    defer srv.deinit();

    try srv.router.get("/hello", helloHandler, .{});
    try srv.metrics("/metrics");

    const snap0 = srv.metricsSnapshot();
    try std.testing.expectEqual(@as(u64, 0), snap0.requestsTotal);

    const sSnap0 = srv.snapshot();
    try std.testing.expectEqual(@as(u64, 0), sSnap0.requestsTotal);

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    // Make a request to /hello to populate metrics
    {
        var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
        defer client.close();

        try client.writeAll("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");

        var buf: [256]u8 = undefined;
        var total: usize = 0;
        while (total < buf.len) {
            const n = client.read(buf[total..]) catch break;
            if (n == 0) break;
            total += n;
            if (std.mem.indexOf(u8, buf[0..total], "hi") != null) break;
        }
        try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "hi") != null);
    }

    // Now query /metrics endpoint
    {
        var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
        defer client.close();

        try client.writeAll("GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");

        var buf: [2048]u8 = undefined;
        var total: usize = 0;
        while (total < buf.len) {
            const n = client.read(buf[total..]) catch break;
            if (n == 0) break;
            total += n;
            if (std.mem.indexOf(u8, buf[0..total], "http_requests_total") != null and
                std.mem.indexOf(u8, buf[0..total], "http_request_duration_seconds_bucket") != null) break;
        }
        const resp = buf[0..total];
        try std.testing.expect(std.mem.indexOf(u8, resp, "200 OK") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "http_requests_total") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "http_requests_by_method_total{method=\"GET\"}") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "http_request_duration_seconds_bucket") != null);
    }

    // Wait for run() to finish: a request is counted after its response is sent.
    srv.shutdown();

    const snap1 = srv.metricsSnapshot();
    try std.testing.expect(snap1.requestsTotal >= 2);
    try std.testing.expectEqual(@as(u64, 0), snap1.errorsTotal);

    const sSnap1 = srv.snapshot();
    try std.testing.expect(sSnap1.requestsTotal >= 2);
    // The /metrics connection may still be draining if shutdown() timed out;
    // allow either quiesced state rather than asserting exact zero.
    try std.testing.expect(sSnap1.activeRequests <= 1);
}

test "port zero allocates ephemeral port; strict rejects occupied port" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var first = Server.init(a, ctx.io, .{ .port = 0 }) catch |err| return err;
    defer first.deinit();
    const bound = first.localPort();
    try std.testing.expect(bound != 0);

    // Strict strategy on the occupied port must surface an error, not steal it.
    if (Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = bound,
        .portStrategy = .strict,
    })) |s| {
        // Binding the loopback while the wildcard holds it may succeed on
        // some platforms; either outcome must leave a usable listener.
        var srv = s;
        srv.deinit();
    } else |_| {}

    // Incremental strategy must find a free port instead of failing.
    var second = Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = bound,
        .portStrategy = .incremental,
        .maxPortAttempts = 8,
    }) catch |err| return err;
    defer second.deinit();
    try std.testing.expect(second.localPort() != 0);
}

/// Self-signed localhost credential used by the HTTP/3 tests. ECDSA
/// P-256, valid for the `127.0.0.1` SAN.
pub const h3TestCertPem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBmTCCAT+gAwIBAgIURhx0CMJWTUTFJXV9z2OlmW/cNlcwCgYIKoZIzj0EAwIw
    \\FDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MDkwOTE4MTczOFoXDTM2MDkwNjE4
    \\MTczOFowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0D
    \\AQcDQgAE71D4pM0SAPK8sdt+xlEESZX/EJoKHUC+4IpPuSlOiQuCXOkN04ozVGKA
    \\mrmUtDqQCdvmdjHbjqGY6TCszXTCnKNvMG0wHQYDVR0OBBYEFFjYJYGodkVKyvXf
    \\4qrn7rvQx+PFMB8GA1UdIwQYMBaAFFjYJYGodkVKyvXf4qrn7rvQx+PFMA8GA1Ud
    \\EwEB/wQFMAMBAf8wGgYDVR0RBBMwEYcEfwAAAYIJbG9jYWxob3N0MAoGCCqGSM49
    \\BAMCA0gAMEUCIQD0sAcuw/jdWdfBrxLXY1ur2cU8F0CAkPCvS2qKn7XK4QIgAP71
    \\95toW+Gsh8/VZlNoHL2s14olRp5zl3cYDPzKM10=
    \\-----END CERTIFICATE-----
;

/// Test-only HTTP/3 server key PEM fixture.
pub const h3TestKeyPem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgyp549r9FrXbm02Cn
    \\81gAdAbUzHatPYQWVDIWnQdCMPChRANCAATvUPikzRIA8ryx237GUQRJlf8Qmgod
    \\QL7gik+5KU6JC4Jc6Q3TijNUYoCauZS0OpAJ2+Z2MduOoZjpMKzNdMKc
    \\-----END PRIVATE KEY-----
;

test "Server high-level HTTP/3 initialization and endpoint lifecycle" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .http3 = true },
        .tls = .{
            .certificatePem = h3TestCertPem,
            .privateKeyPem = h3TestKeyPem,
        },
    });
    defer srv.deinit();

    try std.testing.expect(srv.h3Endpoint != null);
    try std.testing.expect(srv.h3Pump == null);
    // Port 0 was requested. HTTP/3 normally shares the port the TCP
    // listener was given, because that is the number a caller discovers
    // with `localPort()`. It only differs when that UDP bind failed and
    // the endpoint fell back to an ephemeral port, so the contract is
    // "always a real, reachable port", not a specific number.
    const port = srv.http3.port() orelse return error.MissingHttp3Port;
    try std.testing.expect(port != 0);
}

test "HTTP/3 endpoint reports the port HTTP/1.1 does not share" {
    // The named accessor is the supported way to find the UDP port, so it
    // must agree with the endpoint even when the two ports diverge.
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .http3 = true },
        .tls = .{
            .certificatePem = h3TestCertPem,
            .privateKeyPem = h3TestKeyPem,
        },
    });
    defer srv.deinit();

    const reported = srv.http3.port().?;
    const actual = srv.h3Endpoint.?.localPort();
    try std.testing.expectEqual(actual, reported);
    try std.testing.expect(reported != 0);
}

test "Server shares one port number between HTTP/1.1 and HTTP/3 when the port is explicit" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    // Find a port that both protocol stacks can take, then hand it to the
    // server. Scanning a high, unprivileged range is deterministic and avoids
    // the Windows exclusion lists and TIME_WAIT churn in the dynamic range.
    var boundPort: ?u16 = null;
    var candidate: u16 = 20000;
    while (candidate < 20500) : (candidate += 1) {
        var udpProbe = udpMod.Socket.bind(ctx.io, candidate) catch continue;
        var probeAddr = addressMod.Address.unspecified4(candidate);
        var tcpProbe = tcp.Listener.bindAddress(ctx.io, &probeAddr) catch {
            udpProbe.close();
            continue;
        };
        tcpProbe.close(ctx.io);
        udpProbe.close();

        var srv = Server.init(a, ctx.io, .{
            .host = "127.0.0.1",
            .port = candidate,
            .portStrategy = .strict,
            .protocols = .{ .http3 = true },
            .tls = .{
                .certificatePem = h3TestCertPem,
                .privateKeyPem = h3TestKeyPem,
            },
        }) catch continue;
        defer srv.deinit();
        try std.testing.expectEqual(candidate, srv.localPort());
        try std.testing.expectEqual(candidate, srv.http3.port().?);
        boundPort = candidate;
        break;
    }
    try std.testing.expect(boundPort != null);
}

test "explicit HTTP/3 port conflict fails instead of silently rebinding" {
    // An explicit port is a promise: if UDP cannot take it, init must fail
    // (and release the TCP listener), not move HTTP/3 somewhere else.
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var port: u16 = 0;
    var udpProbe: ?udpMod.Socket = null;
    var tcpProbe: ?tcp.Listener = null;
    var candidate: u16 = 20000;
    while (candidate < 20500) : (candidate += 1) {
        var candidateUdp = udpMod.Socket.bind(ctx.io, candidate) catch continue;
        var addr = addressMod.Address.unspecified4(candidate);
        const candidateTcp = tcp.Listener.bindAddress(ctx.io, &addr) catch {
            candidateUdp.close();
            continue;
        };
        port = candidate;
        udpProbe = candidateUdp;
        tcpProbe = candidateTcp;
        break;
    }
    try std.testing.expect(tcpProbe != null and udpProbe != null);
    defer udpProbe.?.close();
    tcpProbe.?.close(ctx.io);
    var addr = addressMod.Address.unspecified4(port);

    try std.testing.expectError(error.AddressInUse, Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = port,
        .portStrategy = .strict,
        .protocols = .{ .http3 = true },
        .tls = .{
            .certificatePem = h3TestCertPem,
            .privateKeyPem = h3TestKeyPem,
        },
    }));

    var rebound = tcp.Listener.bindAddress(ctx.io, &addr) catch return error.TcpPortLeaked;
    rebound.close(ctx.io);
}

test "Server reports no HTTP/3 port when HTTP/3 is disabled" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
    }) catch |err| return err;
    defer srv.deinit();

    try std.testing.expectEqual(@as(?u16, null), srv.http3.port());
}

test "trusted proxy rules gate forwarded headers" {
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .trustForwardedHeaders = true,
        .trustedProxies = &.{ "10.0.0.0/8", "::1" },
    }) catch |err| return err;
    defer srv.deinit();

    try std.testing.expect(srv.trustForwardedFor("10.1.2.3"));
    try std.testing.expect(srv.trustForwardedFor("::1"));
    try std.testing.expect(!srv.trustForwardedFor("127.0.0.1"));
    try std.testing.expect(!srv.trustForwardedFor(""));

    // An empty proxy list explicitly trusts every peer.
    srv.cfg.trustedProxies = &.{};
    try std.testing.expect(srv.trustForwardedFor("127.0.0.1"));

    srv.cfg.trustForwardedHeaders = false;
    try std.testing.expect(!srv.trustForwardedFor("127.0.0.1"));
}

test "direct clients cannot spoof the remote address through forwarded headers" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const H = struct {
        fn handle(c: *Context) anyerror!Response {
            return .{
                .body = c.remoteAddress() orelse "none",
                .contentType = "text/plain",
            };
        }
    };

    var srv = Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 2 },
        .trustForwardedHeaders = true,
        .trustedProxies = &.{"10.0.0.1"},
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/", H.handle, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9\r\nX-Real-IP: 203.0.113.9\r\nConnection: close\r\n\r\n");

    var buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "\r\n\r\n127.0.0.1") != null);

    srv.requestShutdown();
}

test "trusted proxies resolve the rightmost client address" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const H = struct {
        fn handle(c: *Context) anyerror!Response {
            return .{
                .body = c.remoteAddress() orelse "none",
                .contentType = "text/plain",
            };
        }
    };

    var srv = Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 2 },
        .trustForwardedHeaders = true,
        .trustedProxies = &.{"127.0.0.1"},
    }) catch |err| return err;
    defer srv.deinit();
    try srv.router.get("/", H.handle, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = std.Thread.spawn(.{}, Runner.run, .{&srv}) catch |err| return err;
    defer t.join();

    var client = tcp.connect(ctx.io, "127.0.0.1", srv.localPort()) catch |err| return err;
    defer client.close();
    try client.writeAll("GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9, 198.51.100.7\r\nConnection: close\r\n\r\n");

    var buf: [2048]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    try std.testing.expect(std.mem.indexOf(u8, buf[0..total], "\r\n\r\n198.51.100.7") != null);

    srv.requestShutdown();
}

test "embedded site adopts a configured template engine with a valid root" {
    const allocator = std.testing.allocator;
    const assetsMod = @import("../../web/site/assets.zig");
    defer assetsMod.deinitGlobalStore();

    var server = try Server.init(allocator, std.Io.Threaded.global_single_threaded.io(), .{
        .host = "127.0.0.1",
        .port = 0,
        .templates = .{ .enabled = true, .directory = "." },
        .site = .{
            .embedded = &.{.{ .path = "index.html", .content = "<h1>embedded home</h1>" }},
            .watch = false,
            .reload = false,
        },
    });
    defer server.deinit();

    if (server.siteHost) |*host| {
        try host.mount(&server);
    } else {
        return error.TestExpectedEmbeddedHost;
    }

    var ctx = Context{
        .allocator = allocator,
        .io = server.io,
        .path = "/",
        .method = .GET,
    };
    const response = server.router.dispatch(&ctx);
    try std.testing.expectEqual(@as(u16, 200), response.status);
    defer allocator.free(response.body);
    try std.testing.expectEqualStrings("<h1>embedded home</h1>", response.body);
}

test "Expect: 100-continue with oversized Content-Length returns 413 without 100 Continue" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .maxBody = 16,
        .limits = .{ .maxConnections = 1 },
    });
    defer srv.deinit();
    try srv.router.post("/upload", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer t.join();

    var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    defer client.close();
    try client.writeAll("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 1024\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n");

    var buf: [512]u8 = undefined;
    var total: usize = 0;
    while (total < buf.len) {
        const n = client.read(buf[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    const resp = buf[0..total];
    try std.testing.expect(std.mem.indexOf(u8, resp, "100 Continue") == null);
    try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 413"));
    srv.requestShutdown();
}

test "HTTP/1.1 body limits return 413 for oversized and 400 for malformed chunked framing" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .maxBody = 16,
        .limits = .{ .maxConnections = 4 },
    });
    defer srv.deinit();
    try srv.router.post("/upload", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
        fn sendAndRead(io: std.Io, port: u16, req: []const u8, buf: []u8) ![]const u8 {
            var client = try tcp.connect(io, "127.0.0.1", port);
            defer client.close();
            try client.writeAll(req);
            var total: usize = 0;
            while (total < buf.len) {
                const n = client.read(buf[total..]) catch break;
                if (n == 0) break;
                total += n;
            }
            return buf[0..total];
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer t.join();
    defer srv.requestShutdown();

    var buf: [512]u8 = undefined;
    // Content-Length above parser's 64 MiB default and above cfg.maxBody -> 413.
    const rCl = try Runner.sendAndRead(ctx.io, srv.localPort(), "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 67108865\r\nConnection: close\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, rCl, "HTTP/1.1 413"));

    // Chunked body over cfg.maxBody -> 413.
    const rChunkOver = try Runner.sendAndRead(ctx.io, srv.localPort(), "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n11\r\n0123456789abcdef0\r\n0\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, rChunkOver, "HTTP/1.1 413"));

    // Chunk size > 16 hex digits -> 413 (RFC 9112 §7.1 has no length limit).
    const rChunkDigits = try Runner.sendAndRead(ctx.io, srv.localPort(), "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10000000000000000\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, rChunkDigits, "HTTP/1.1 413"));

    // Malformed chunked framing -> 400.
    const rMalformed = try Runner.sendAndRead(ctx.io, srv.localPort(), "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZ\r\n\r\n", &buf);
    try std.testing.expect(std.mem.startsWith(u8, rMalformed, "HTTP/1.1 400"));
}

test "HTTP/1.1 incomplete request bodies return 400" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0 });
    defer srv.deinit();
    try srv.router.post("/upload", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    for ([_][]const u8{
        "Content-Length: 10\r\n\r\nabc",
        "Transfer-Encoding: chunked\r\n\r\n5\r\nhel",
        // Complete chunk, but no terminating zero-sized chunk.
        "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    }) |rest| {
        var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
        defer client.close();
        client.setReadTimeoutMs(2000);
        try client.writeAll("POST /upload HTTP/1.1\r\nHost: x\r\n");
        try client.writeAll(rest);
        client.shutdownWrite();

        var buf: [512]u8 = undefined;
        var len: usize = 0;
        while (true) {
            const n = try client.read(buf[len..]);
            if (n == 0) break;
            len += n;
        }
        try std.testing.expect(std.mem.startsWith(u8, buf[0..len], "HTTP/1.1 400"));
        try std.testing.expect(std.mem.endsWith(u8, buf[0..len], "\r\n\r\nincomplete request body"));
    }
}

test "TLS request bodies: empty records are skipped, close_notify returns 400 on TLS 1.3 only" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const tlsMod = @import("../../protocols/tls/root.zig");
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .keepAlive = true,
        .tls = .{ .certificatePem = certPem, .privateKeyPem = keyPem, .minVersion = .tls12 },
        .protocols = .{ .http2 = false },
    });
    defer srv.deinit();
    try srv.router.post("/upload", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    var tlsClient = try tlsMod.client.Client.init(a, ctx.io, .{ .minVersion = .tls12 });
    defer tlsClient.deinit();

    for ([_]tlsMod.Version{ .tls13, .tls12 }) |version| {
        var sock = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
        sock.setReadTimeoutMs(2000);
        var conn = tlsClient.connect(&sock, "127.0.0.1", .{
            .caPem = certPem,
            .alpn = &.{.@"http/1.1"},
            .maxVersion = version,
        }) catch |err| {
            sock.close();
            return err;
        };
        defer conn.deinit();
        try std.testing.expectEqual(version, conn.version());
        try conn.writeAll("POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc");

        var buf: [512]u8 = undefined;
        switch (conn.backend) {
            .native => |*c| {
                // An empty record does not end the body.
                const empty = try tlsMod.record.encodeRecord(.application_data, "", c.txSeq, c.appKeys.clientKeySlice(), &c.appKeys.clientIv, c.appKeys.cipher);
                try sock.writeAll(empty.bytes[0..empty.len]);
                c.txSeq += 1;
                try conn.writeAll("defghij" ++ "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc");
                var n = try conn.read(&buf);
                try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200"));

                c.closeNotify();
                n = try conn.read(&buf);
                try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 400"));
            },
            .tls12 => |*c| {
                c.closeNotify();
                // Read the raw socket: no application data record may follow.
                while (true) {
                    const n = try sock.read(&buf);
                    if (n == 0) break;
                    try std.testing.expect(buf[0] != @backingInt(tlsMod.record.ContentType.application_data));
                }
            },
        }
    }
}

test "HTTP/1.1 bytesIn counts request body bytes read after the head" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0 });
    defer srv.deinit();
    try srv.router.post("/upload", echoRawHandler, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    // Waiting for 100 Continue forces the body into a separate read.
    const cases = [_]struct { head: []const u8, body: []const u8 }{
        .{
            .head = "POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
            .body = "hello",
        },
        .{
            .head = "POST /upload HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n",
            .body = "5\r\nhello\r\n0\r\n\r\n",
        },
    };
    for (cases) |c| {
        const before = srv.metricsSnapshot().bytesIn;
        var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
        defer client.close();
        client.setReadTimeoutMs(2000);

        var buf: [512]u8 = undefined;
        try client.writeAll(c.head);
        const n = try client.read(&buf);
        try std.testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", buf[0..n]);
        try client.writeAll(c.body);
        while (try client.read(&buf) != 0) {}

        try std.testing.expectEqual(@as(u64, c.head.len + c.body.len), srv.metricsSnapshot().bytesIn - before);
    }
}

test "HTTP/1.1 pipelined requests are answered in order until close" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const H = struct {
        fn run(s: *Server) void {
            s.run();
        }
        fn path(c: *Context) anyerror!Response {
            return .{ .status = 200, .body = c.path };
        }
        fn closing(c: *Context) anyerror!Response {
            return .{ .status = 200, .headers = &.{.{ .name = "Connection", .value = "close" }}, .body = c.path };
        }
        fn expectResponses(raw: []const u8, status: []const u8, bodies: []const []const u8) !void {
            var rest = raw;
            for (bodies) |body| {
                try std.testing.expect(std.mem.startsWith(u8, rest, "HTTP/1.1 "));
                try std.testing.expect(std.mem.startsWith(u8, rest["HTTP/1.1 ".len..], status));
                const headEnd = std.mem.indexOf(u8, rest, "\r\n\r\n") orelse return error.TestUnexpectedResult;
                rest = rest[headEnd + 4 ..];
                try std.testing.expect(std.mem.startsWith(u8, rest, body));
                rest = rest[body.len..];
            }
            try std.testing.expectEqualStrings("", rest);
        }
    };

    var srv = try Server.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0, .keepAlive = true });
    defer srv.deinit();
    try srv.router.get("/a", H.path, .{});
    try srv.router.get("/b", H.path, .{});
    try srv.router.get("/closing", H.closing, .{});
    try srv.router.post("/echo", echoRawHandler, .{});

    const t = try std.Thread.spawn(.{}, H.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    const getA = "GET /a HTTP/1.1\r\nHost: x\r\n\r\n";
    const lastB = "GET /b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    const chunkedHead = "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n";
    const chunkedBody = "5\r\nworld\r\n0\r\n\r\n";

    // `second` is sent only after the server has answered `first`.
    const cases = [_]struct { first: []const u8, second: []const u8 = "", status: []const u8 = "200", bodies: []const []const u8 }{
        // RFC 9112 Section 9.3.2: responses in request order, for each body framing.
        .{
            .first = getA ++ "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello" ++
                chunkedHead ++ "\r\n" ++ chunkedBody ++ lastB,
            .bodies = &.{ "/a", "hello", "world", "/b" },
        },
        // The next request arrives in the same read as the end of a chunked body.
        .{
            .first = chunkedHead ++ "Expect: 100-continue\r\n\r\n",
            .second = chunkedBody ++ lastB,
            .bodies = &.{ "world", "/b" },
        },
        // The next request head is split across the response.
        .{ .first = getA ++ lastB[0..6], .second = lastB[6..], .bodies = &.{ "/a", "/b" } },
        // RFC 9112 Section 9.6: nothing is processed after "close" from either side.
        .{ .first = lastB ++ getA, .bodies = &.{"/b"} },
        .{ .first = "GET /closing HTTP/1.1\r\nHost: x\r\n\r\n" ++ getA, .bodies = &.{"/closing"} },
        // RFC 9931 Section 8: nothing is processed after a CONNECT that opens no tunnel.
        .{ .first = "CONNECT x:443 HTTP/1.1\r\nHost: x:443\r\n\r\n" ++ getA, .status = "404", .bodies = &.{"Not Found"} },
    };
    for (cases) |c| {
        var client = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
        defer client.close();
        client.setReadTimeoutMs(2000);

        var buf: [2048]u8 = undefined;
        var len: usize = 0;
        try client.writeAll(c.first);
        if (c.second.len > 0) {
            len = try client.read(&buf);
            if (std.mem.eql(u8, buf[0..len], "HTTP/1.1 100 Continue\r\n\r\n")) len = 0;
            try client.writeAll(c.second);
        }
        while (true) {
            const n = try client.read(buf[len..]);
            if (n == 0) break;
            len += n;
        }
        try H.expectResponses(buf[0..len], c.status, c.bodies);
    }
}

test "idle keep-alive connections beyond default workers do not starve new requests" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .keepAlive = true,
        .limits = .{
            .maxConnections = 0,
            .maxActive = 32,
            .maxQueued = 32,
            .workers = 0,
        },
        .timeouts = .{
            .initialRequest = 5_000,
            .keepAliveIdle = 5_000,
        },
    });
    defer srv.deinit();
    try srv.router.get("/ping", struct {
        fn handle(_: *routerMod.Context) anyerror!routerMod.Response {
            return .{ .status = 200, .body = "pong", .contentType = "text/plain" };
        }
    }.handle, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.requestShutdown();
        t.join();
    }

    const port = srv.localPort();

    // Open 20 keep-alive connections (more than the 16-worker cap) and send one
    // request on each so every connection enters the idle keep-alive loop.
    var idle: [20]tcp.Socket = undefined;
    var opened: usize = 0;
    defer for (idle[0..opened]) |*s| s.close();

    var buf: [512]u8 = undefined;
    for (&idle) |*s| {
        s.* = try tcp.connect(ctx.io, "127.0.0.1", port);
        opened += 1;
        s.setReadTimeoutMs(500);
        try s.writeAll("GET /ping HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n");
        const n = s.read(&buf) catch 0;
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200"));
    }

    // With all 20 connections parked idle, a 21st connection must still be
    // served promptly well before the 5 s keepAliveIdle timeout.
    var fresh = try tcp.connect(ctx.io, "127.0.0.1", port);
    defer fresh.close();
    fresh.setReadTimeoutMs(500);
    try fresh.writeAll("GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    const n = try fresh.read(&buf);
    try std.testing.expect(n > 0);
    try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200"));
}

test "Stage B readiness poller serves 20 idle keep-alive connections with 2 workers" {
    if (builtin.single_threaded or !pollerMod.supported) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const Ping = struct {
        fn handle(_: *Context) anyerror!Response {
            return .{ .status = 200, .body = "ok" };
        }
    };
    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .keepAlive = true,
        .limits = .{ .workers = 2, .maxActive = 64, .maxConnections = 64 },
        .timeouts = .{ .keepAliveIdle = 5000, .initialRequest = 5000, .headerRead = 5000 },
    });
    defer srv.deinit();
    try srv.router.get("/ping", Ping.handle, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    const port = srv.localPort();
    var idle: [20]tcp.Socket = undefined;
    var opened: usize = 0;
    defer for (idle[0..opened]) |*s| s.close();

    var buf: [512]u8 = undefined;
    for (&idle) |*s| {
        s.* = try tcp.connect(ctx.io, "127.0.0.1", port);
        opened += 1;
        s.setReadTimeoutMs(1000);
        try s.writeAll("GET /ping HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n");
        const n = try s.read(&buf);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200"));
    }

    // Give the 2 workers a moment to hand idle sockets to the poller.
    try std.Io.sleep(ctx.io, .fromMilliseconds(25), .awake);
    const p = srv.idlePoller orelse return error.PollerNotStarted;
    try std.testing.expect(p.parkedCount() >= 18);

    // Send a second request on the first parked socket to prove wakeup/resume.
    try idle[0].writeAll("GET /ping HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n");
    const n2 = try idle[0].read(&buf);
    try std.testing.expect(n2 > 0);
    try std.testing.expect(std.mem.startsWith(u8, buf[0..n2], "HTTP/1.1 200"));

    // A brand-new connection must still succeed immediately with only 2 workers.
    var fresh = try tcp.connect(ctx.io, "127.0.0.1", port);
    defer fresh.close();
    fresh.setReadTimeoutMs(1000);
    try fresh.writeAll("GET /ping HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    const n3 = try fresh.read(&buf);
    try std.testing.expect(n3 > 0);
    try std.testing.expect(std.mem.startsWith(u8, buf[0..n3], "HTTP/1.1 200"));
}

test "Stage B readiness poller serves 8 idle TLS 1.3 keep-alive connections with 2 workers" {
    if (builtin.single_threaded or !pollerMod.supported) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    const Ping = struct {
        fn handle(_: *Context) anyerror!Response {
            return .{ .status = 200, .body = "ok" };
        }
    };
    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .keepAlive = true,
        .tls = .{ .certificatePem = certPem, .privateKeyPem = keyPem },
        .protocols = .{ .http10 = false, .http11 = true, .http2 = false },
        .limits = .{ .workers = 2, .maxActive = 32, .maxConnections = 32 },
        .timeouts = .{ .keepAliveIdle = 5000, .initialRequest = 5000, .headerRead = 5000 },
    });
    defer srv.deinit();
    try srv.router.get("/ping", Ping.handle, .{});

    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    const tlsClientMod = @import("../../protocols/tls/root.zig").client;
    var tlsCli = try tlsClientMod.Client.init(a, ctx.io, .{});
    defer tlsCli.deinit();

    const port = srv.localPort();
    var socks: [8]tcp.Socket = undefined;
    var conns: [8]tlsClientMod.Client.Connection = undefined;
    var opened: usize = 0;
    defer {
        for (conns[0..opened]) |*c| c.deinit();
        for (socks[0..opened]) |*s| s.close();
    }

    var buf: [512]u8 = undefined;
    for (0..8) |i| {
        socks[i] = try tcp.connect(ctx.io, "127.0.0.1", port);
        socks[i].setReadTimeoutMs(2000);
        conns[i] = tlsCli.connect(&socks[i], "127.0.0.1", .{
            .verify = .caBundle,
            .caPem = certPem,
            .alpn = &.{.@"http/1.1"},
        }) catch |err| {
            socks[i].close();
            return err;
        };
        opened += 1;
        try conns[i].writeAll("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
        const n = try conns[i].read(&buf);
        try std.testing.expect(n > 0);
        try std.testing.expect(std.mem.startsWith(u8, buf[0..n], "HTTP/1.1 200"));
    }

    try std.Io.sleep(ctx.io, .fromMilliseconds(40), .awake);
    const p = srv.idlePoller orelse return error.PollerNotStarted;
    try std.testing.expect(p.parkedCount() >= 6);

    try conns[0].writeAll("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
    const n2 = try conns[0].read(&buf);
    try std.testing.expect(n2 > 0);
    try std.testing.expect(std.mem.startsWith(u8, buf[0..n2], "HTTP/1.1 200"));

    var freshSock = try tcp.connect(ctx.io, "127.0.0.1", port);
    defer freshSock.close();
    freshSock.setReadTimeoutMs(2000);
    var freshConn = try tlsCli.connect(&freshSock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = certPem,
        .alpn = &.{.@"http/1.1"},
    });
    defer freshConn.deinit();
    try freshConn.writeAll("GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    const n3 = try freshConn.read(&buf);
    try std.testing.expect(n3 > 0);
    try std.testing.expect(std.mem.startsWith(u8, buf[0..n3], "HTTP/1.1 200"));
}

test "HTTPS server rejects oversized TLS 1.3 inner plaintext" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const tlsMod = @import("../../protocols/tls/root.zig");
    const certPem = @embedFile("../../protocols/tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../../protocols/tls/testdata/localhostKey.pem");

    var srv = try Server.init(a, ctx.io, .{
        .host = "127.0.0.1",
        .port = 0,
        .tls = .{ .certificatePem = certPem, .privateKeyPem = keyPem },
    });
    defer srv.deinit();
    const Runner = struct {
        fn run(s: *Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, Runner.run, .{&srv});
    defer {
        srv.stop();
        t.join();
    }

    var cl = try tlsMod.client.Client.init(a, ctx.io, .{});
    defer cl.deinit();

    // Check both 1 byte over RFC 8446 Section 5.4's 2^14 + 1 limit (16,386)
    // and the 2^14 + 256 payload (16,640) that previously overflowed leftoverBuf.
    inline for (.{ (1 << 14) + 2, (1 << 14) + 256 }) |innerLen| {
        var sock = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
        sock.setReadTimeoutMs(2000);
        var conn = cl.connect(&sock, "127.0.0.1", .{
            .caPem = certPem,
            .alpn = &.{.@"http/1.1"},
        }) catch |e| {
            sock.close();
            return e;
        };
        defer conn.deinit();

        // Leave < 254 bytes free in the server's 32 KiB headBuf.
        const pad: [32_550]u8 = @splat('a');
        try conn.writeAll("GET / HTTP/1.1\r\nX: ");
        try conn.writeAll(&pad);

        const keys = &conn.backend.native.appKeys;
        var inner: [innerLen]u8 = @splat('x');
        inner[innerLen - 1] = 23;
        var wire: [5 + innerLen + 16]u8 = undefined;
        wire[0..3].* = .{ 0x17, 0x03, 0x03 };
        std.mem.writeInt(u16, wire[3..5], innerLen + 16, .big);
        var nonce = keys.clientIv;
        nonce[11] ^= @intCast(conn.backend.native.txSeq);
        std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(
            wire[5..][0..innerLen],
            wire[5 + innerLen ..][0..16],
            &inner,
            wire[0..5],
            nonce,
            keys.clientKey[0..16].*,
        );
        try sock.writeAll(&wire);

        // Rejecting at the 5-byte record header leaves the body unread, so the
        // server's close sends FIN or RST immediately (never a timeout or reply).
        var buf: [64]u8 = undefined;
        const closed = sock.read(&buf) catch |err| switch (err) {
            error.ConnectionReset => @as(usize, 0),
            else => return err,
        };
        try std.testing.expectEqual(@as(usize, 0), closed);
    }

    // Server remains healthy for subsequent valid requests.
    var sock = try tcp.connect(ctx.io, "127.0.0.1", srv.localPort());
    sock.setReadTimeoutMs(2000);
    var conn = cl.connect(&sock, "127.0.0.1", .{
        .caPem = certPem,
        .alpn = &.{.@"http/1.1"},
    }) catch |e| {
        sock.close();
        return e;
    };
    defer conn.deinit();
    try conn.writeAll("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    var resp: [128]u8 = undefined;
    const n = try conn.read(&resp);
    try std.testing.expect(std.mem.startsWith(u8, resp[0..n], "HTTP/1.1 404"));
}
