//! Structured logging and observability — the ONE foundation for all of httpx.
//!
//! Design:
//!   * HTTPX generates structured events and delivers them to an optional
//!     application-supplied callback. HTTPX NEVER automatically prints to
//!     stdout, stderr, or any other output destination.
//!   * When no callback is configured, event generation is skipped entirely
//!     (single branch, near-zero overhead).
//!   * The application callback decides what to do: print, forward to a
//!     third-party logger, send to telemetry, write to a file, or ignore.
//!   * `ServerEvent` and `ClientEvent` carry structured fields (method, path,
//!     status, duration, bytes) so the application owns formatting.
//!   * `Logger`/`Sink`/`WriterSink` remain available as OPTIONAL adapter
//!     helpers the application can use to build a callback — HTTPX itself
//!     no longer creates them automatically.
//!   * Header redaction helpers keep secrets out of events by construction.
//!
//! Callback threading: callbacks are invoked synchronously on the request
//! thread/connection thread. Borrowed slices (method, path, url, message)
//! are valid only for the duration of the callback call. Do not retain them.
//!
//! References:
//!   - RFC 9110 Section 10.1.1 — Authorization (secret redaction)
//!   - RFC 9110 Section 10.2.3 — Proxy-Authorization (secret redaction)
//!   - RFC 5424 — The Syslog Protocol (severity levels mapping)

const std = @import("std");
const builtin = @import("builtin");
const z = @import("zigantic");
const tint = @import("tint");

/// Compile-time floor below which `Logger.log` / `isComptimeEnabled` strip
/// formatting and dispatch completely.
pub const comptimeMinLevel: Level = if (builtin.mode == .fast) .info else .trace;

/// Returns `true` at comptime when `level` passes `comptimeMinLevel`.
pub fn isComptimeEnabled(comptime level: Level) bool {
    return @backingInt(level) >= @backingInt(comptimeMinLevel);
}

// Levels

/// Log severity levels in increasing order of importance.
pub const Level = enum(u8) {
    /// Trace-level diagnostic event.
    trace = 0,
    /// Debug-level diagnostic event.
    debug = 1,
    /// Informational event.
    info = 2,
    /// Warning event.
    warn = 3,
    /// Error event.
    err = 4,
    /// Fatal error event.
    fatal = 5,
    /// Returns the display label for this value.
    pub fn label(self: Level) []const u8 {
        return switch (self) {
            .trace => "TRACE",
            .debug => "DEBUG",
            .info => "INFO ",
            .warn => "WARN ",
            .err => "ERROR",
            .fatal => "FATAL",
        };
    }
    /// Returns the ANSI color sequence used for this log level.
    pub fn colorCode(self: Level) tint.ansi.Sequence {
        return switch (self) {
            .trace => tint.color.ansi4.brightBlack.fg(),
            .debug => tint.color.ansi4.brightBlack.fg(),
            .info => tint.color.ansi4.green.fg(),
            .warn => tint.color.ansi4.yellow.fg(),
            .err => tint.color.ansi4.red.fg(),
            .fatal => tint.color.ansi4.magenta.fg(),
        };
    }
};

/// When to emit ANSI color escapes in log output.
pub const ColorMode = enum { auto, always, never };

// Server-Side Structured Events

/// Identifies what happened in the server event.
pub const ServerEventKind = enum {
    /// Server started listening.
    serverStarted,
    /// Server stopped.
    serverStopped,
    /// Connection accepted.
    connectionAccepted,
    /// Connection closed.
    connectionClosed,
    /// Request received.
    requestReceived,
    /// Request completed.
    requestCompleted,
    /// Request failed.
    requestFailed,
    /// Handler returned an error.
    handlerError,
    /// Middleware returned an error.
    middlewareError,
    /// Worker thread started.
    workerStarted,
    /// Worker thread stopped.
    workerStopped,
    /// No route matched the request.
    routeNotFound,
    /// Method not allowed for the route.
    methodNotAllowed,
    /// TLS handshake failed.
    tlsHandshakeFailed,
    /// A server-level setup or runtime operation failed.
    serverError,
};

/// Structured server-side event delivered to the application callback.
///
/// All slice fields (method, path, message) are borrowed for the duration
/// of the callback call only. Do not store them — copy if you need persistence.
///
/// HTTPX never formats or prints this event. The callback owns all output.
pub const ServerEvent = struct {
    /// What happened.
    kind: ServerEventKind,
    /// Severity level of this event.
    level: Level,
    /// HTTP method string, e.g. "GET", "POST". Empty when not applicable.
    method: []const u8 = "",
    /// Request path, e.g. "/api/users". Empty when not applicable.
    path: []const u8 = "",
    /// HTTP response status code (0 when not applicable).
    status: u16 = 0,
    /// Wall-clock request duration in milliseconds (0 when not applicable).
    durationMs: i64 = 0,
    /// Request body bytes received (0 when not applicable).
    bytesIn: usize = 0,
    /// Response bytes sent including headers (0 when not applicable).
    bytesOut: usize = 0,
    /// Optional human-readable message for diagnostic context.
    message: []const u8 = "",
    /// Monotonic request identifier (0 when not applicable).
    requestId: u64 = 0,
    /// Monotonic connection identifier (0 when not applicable).
    connectionId: u64 = 0,

    /// Convenience accessor — same as `event.method`.
    pub fn methodName(self: ServerEvent) []const u8 {
        return self.method;
    }

    /// Convenience accessor — same as `event.status`.
    pub fn statusCode(self: ServerEvent) u16 {
        return self.status;
    }
};

/// Function type for server-side event callbacks.
///
/// Example — application-controlled access log:
///
/// ```zig
/// fn onEvent(event: httpx.logging.ServerEvent) void {
///     if (event.kind == .requestCompleted) {
///         std.debug.print("{s} {s} {d} {d}ms\n", .{
///             event.method, event.path, event.status, event.durationMs,
///         });
///     }
/// }
/// ```
///
/// HTTPX does not print anything itself — the callback owns output.
pub const ServerEventCallback = *const fn (event: ServerEvent) void;

/// Context-carrying server event handler (avoids global/threadlocal state).
pub const ServerEventHandler = struct {
    /// Caller-owned opaque context borrowed for the lifetime of the server.
    ctx: ?*anyopaque = null,
    /// Callback invoked synchronously for each emitted `ServerEvent`.
    onEvent: *const fn (ctx: ?*anyopaque, event: ServerEvent) void,

    /// Delivers `event` to this handler.
    pub fn emit(self: ServerEventHandler, event: ServerEvent) void {
        self.onEvent(self.ctx, event);
    }
};

// Client-Side Structured Events

/// Identifies what happened in the client event.
pub const ClientEventKind = enum {
    /// Request started.
    requestStarted,
    /// Request completed.
    requestCompleted,
    /// Request failed.
    requestFailed,
    /// Request redirected.
    redirect,
    /// Request retried.
    retry,
    /// DNS lookup performed.
    dnsLookup,
    /// DNS lookup served from cache.
    dnsCacheHit,
    /// Connection established.
    connectionEstablished,
    /// Pooled connection reused.
    connectionReused,
    /// TLS handshake completed.
    tlsHandshake,
    /// Operation timed out.
    timeout,
    /// Operation cancelled.
    cancellation,
};

/// Structured client-side event delivered to the application callback.
///
/// All slice fields are borrowed for the duration of the callback call only.
///
/// HTTPX never formats or prints this event. The callback owns all output.
pub const ClientEvent = struct {
    /// What happened.
    kind: ClientEventKind,
    /// Severity level of this event.
    level: Level,
    /// HTTP method string, e.g. "GET". Empty when not applicable.
    method: []const u8 = "",
    /// The request URL (may be redacted — never contains credentials).
    url: []const u8 = "",
    /// HTTP response status code (0 when not applicable).
    status: u16 = 0,
    /// Wall-clock request duration in milliseconds (0 when not applicable).
    durationMs: i64 = 0,
    /// Request body bytes sent (0 when not applicable).
    bytesSent: usize = 0,
    /// Response body bytes received (0 when not applicable).
    bytesReceived: usize = 0,
    /// Optional human-readable message for diagnostic context.
    message: []const u8 = "",
    /// Monotonic request identifier (0 when not applicable).
    requestId: u64 = 0,
    /// Monotonic connection identifier (0 when not applicable).
    connectionId: u64 = 0,

    /// Convenience accessor — same as `event.method`.
    pub fn methodName(self: ClientEvent) []const u8 {
        return self.method;
    }

    /// Convenience accessor — same as `event.status`.
    pub fn statusCode(self: ClientEvent) u16 {
        return self.status;
    }
};

/// Function type for client-side event callbacks.
///
/// Example — application-controlled request log:
///
/// ```zig
/// fn onClientEvent(event: httpx.logging.ClientEvent) void {
///     if (event.kind == .requestCompleted) {
///         std.debug.print("{s} {d} {d}ms\n", .{
///             event.method, event.status, event.durationMs,
///         });
///     }
/// }
/// ```
pub const ClientEventCallback = *const fn (event: ClientEvent) void;

/// Context-carrying client event handler (avoids global/threadlocal state).
pub const ClientEventHandler = struct {
    /// Caller-owned opaque context borrowed for the lifetime of the client.
    ctx: ?*anyopaque = null,
    /// Callback invoked synchronously for each emitted `ClientEvent`.
    onEvent: *const fn (ctx: ?*anyopaque, event: ClientEvent) void,

    /// Delivers `event` to this handler.
    pub fn emit(self: ClientEventHandler, event: ClientEvent) void {
        self.onEvent(self.ctx, event);
    }
};

/// Formats a `ServerEvent` safely (control-char escaped, optional ANSI via `tint`).
pub fn writeServerEvent(w: *std.Io.Writer, event: ServerEvent, color: bool) std.Io.Writer.Error!void {
    if (color) try w.writeAll(event.level.colorCode().slice());
    try w.writeAll(event.level.label());
    if (color) try w.writeAll(tint.ansi.reset.all);
    try w.writeAll(" [server:");
    try writeSanitized(w, @tagName(event.kind));
    try w.writeAll("]");
    if (event.connectionId != 0) try w.print(" conn={d}", .{event.connectionId});
    if (event.requestId != 0) try w.print(" req={d}", .{event.requestId});
    if (event.method.len > 0) {
        try w.writeAll(" ");
        try writeSanitized(w, event.method);
    }
    if (event.path.len > 0) {
        try w.writeAll(" ");
        try writeSanitized(w, event.path);
    }
    if (event.status != 0) try w.print(" status={d}", .{event.status});
    if (event.durationMs != 0) try w.print(" ms={d}", .{event.durationMs});
    if (event.bytesIn != 0) try w.print(" in={d}", .{event.bytesIn});
    if (event.bytesOut != 0) try w.print(" out={d}", .{event.bytesOut});
    if (event.message.len > 0) {
        try w.writeAll(" msg=");
        try writeSanitized(w, event.message);
    }
    try w.writeAll("\n");
}

/// Formats a `ClientEvent` safely (URL redacted, control-char escaped, optional ANSI via `tint`).
pub fn writeClientEvent(w: *std.Io.Writer, event: ClientEvent, color: bool) std.Io.Writer.Error!void {
    if (color) try w.writeAll(event.level.colorCode().slice());
    try w.writeAll(event.level.label());
    if (color) try w.writeAll(tint.ansi.reset.all);
    try w.writeAll(" [client:");
    try writeSanitized(w, @tagName(event.kind));
    try w.writeAll("]");
    if (event.connectionId != 0) try w.print(" conn={d}", .{event.connectionId});
    if (event.requestId != 0) try w.print(" req={d}", .{event.requestId});
    if (event.method.len > 0) {
        try w.writeAll(" ");
        try writeSanitized(w, event.method);
    }
    if (event.url.len > 0) {
        var urlBuf: [512]u8 = undefined;
        try w.writeAll(" ");
        try writeSanitized(w, redactUrl(event.url, &urlBuf));
    }
    if (event.status != 0) try w.print(" status={d}", .{event.status});
    if (event.durationMs != 0) try w.print(" ms={d}", .{event.durationMs});
    if (event.bytesSent != 0) try w.print(" sent={d}", .{event.bytesSent});
    if (event.bytesReceived != 0) try w.print(" recv={d}", .{event.bytesReceived});
    if (event.message.len > 0) {
        try w.writeAll(" msg=");
        try writeSanitized(w, event.message);
    }
    try w.writeAll("\n");
}

/// Returns `true` when `NO_COLOR` is set to a non-empty value in the process environment.
pub fn noColorSet() bool {
    if (comptime builtin.os.tag == .wasi or builtin.cpu.arch == .wasm32) return true;
    const raw = std.c.getenv("NO_COLOR") orelse return false;
    return raw[0] != 0;
}

/// Built-in default stderr logger for `ServerEvent` (honors TTY and `NO_COLOR`).
pub fn defaultServerLog(io: std.Io, mode: ColorMode, event: ServerEvent) void {
    if (comptime builtin.cpu.arch == .wasm32) return;
    const stderr = std.Io.File.stderr();
    const isTty = stderr.isTty(io) catch false;
    const color = resolveColor(mode, isTty, noColorSet());
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    writeServerEvent(&w, event, color) catch {};
    stderr.writeStreamingAll(io, w.buffered()) catch {};
}

/// Built-in default stderr logger for `ClientEvent` (honors TTY and `NO_COLOR`).
pub fn defaultClientLog(io: std.Io, mode: ColorMode, event: ClientEvent) void {
    if (comptime builtin.cpu.arch == .wasm32) return;
    const stderr = std.Io.File.stderr();
    const isTty = stderr.isTty(io) catch false;
    const color = resolveColor(mode, isTty, noColorSet());
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    writeClientEvent(&w, event, color) catch {};
    stderr.writeStreamingAll(io, w.buffered()) catch {};
}

// Low-level Logger / Sink (application adapter helpers)
//
// These types are NOT used internally by HTTPX to produce automatic output.
// They are provided as optional helper adapters for applications that want
// to implement a callback using a writer-backed formatted logger.
//
// Example (application code, not HTTPX internals):
//
//   var w: std.Io.Writer = std.Io.File.stderr().writer(io, &buf);
//   var ws = httpx.WriterSink.init(&w, false);
//   const logger = httpx.Logger.writer(&ws, .info, true);
//
//   fn onServerEvent(event: httpx.logging.ServerEvent) void {
//       logger.log(event.level, "server", "{s} {s} {d}", .{
//           event.method, event.path, event.status,
//       });
//   }

/// Validation schema for `Field`.
const FieldSchema = z.objectOf(.{
    .name = z.string(.{}),
    .value = z.string(.{}),
}, .{});
/// One structured key/value pair attached to a record.
pub const Field = FieldSchema.Value;

/// Validation schema for `Record`.
const RecordSchema = z.objectOf(.{
    .level = z.enumType(Level, .{}),
    .component = z.string(.{}),
    .message = z.string(.{}),
    .fields = z.withDefault(z.array(FieldSchema, .{}), &.{}),
}, .{});
/// Structured record delivered to every sink. Secrets must be redacted by
/// callers BEFORE constructing a Record — never put tokens here.
pub const Record = RecordSchema.Value;

/// Explicit custom-logger integration point. Implement this vtable to bridge
/// ANY external logging library into httpx.
pub const Sink = struct {
    ptr: *anyopaque,
    /// Sink callback that receives each formatted record.
    logFn: *const fn (ptr: *anyopaque, record: Record) void,

    /// Delivers `record` to this sink.
    pub fn deliver(self: Sink, record: Record) void {
        self.logFn(self.ptr, record);
    }
};

/// Determines whether ANSI color sequences should be emitted given TTY status,
/// explicit `ColorMode`, and the `NO_COLOR` convention.
pub fn resolveColor(mode: ColorMode, isTty: bool, noColorEnvSet: bool) bool {
    return switch (mode) {
        .always => true,
        .never => false,
        .auto => isTty and !noColorEnvSet,
    };
}

fn writeSanitized(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    var start: usize = 0;
    for (text, 0..) |c, i| {
        if (c == '\r' or c == '\n' or c == '\t' or c < 0x20 or c == 0x7F) {
            if (i > start) try w.writeAll(text[start..i]);
            switch (c) {
                '\r' => try w.writeAll("\\r"),
                '\n' => try w.writeAll("\\n"),
                '\t' => try w.writeAll("\\t"),
                else => try w.print("\\x{x:0>2}", .{c}),
            }
            start = i + 1;
        }
    }
    if (start < text.len) try w.writeAll(text[start..]);
}

/// Trims a trailing incomplete UTF-8 byte sequence so truncation never splits a code point.
fn trimIncompleteUtf8(bytes: []const u8) []const u8 {
    if (bytes.len == 0) return bytes;
    var i: usize = bytes.len;
    var cont: usize = 0;
    while (i > 0 and cont < 3 and (bytes[i - 1] & 0xC0) == 0x80) {
        i -= 1;
        cont += 1;
    }
    if (i == 0) return bytes;
    const lead = bytes[i - 1];
    const expected: usize = if (lead < 0x80)
        1
    else if ((lead & 0xE0) == 0xC0)
        2
    else if ((lead & 0xF0) == 0xE0)
        3
    else if ((lead & 0xF8) == 0xF0)
        4
    else
        return bytes;
    const have = bytes.len - (i - 1);
    return if (have < expected) bytes[0 .. i - 1] else bytes;
}

/// Optional logging adapter handle (application use only — not used by HTTPX
/// internals to produce automatic output).
///
/// Copyable by value; `log()` is thread-safe when the underlying sink is.
pub const Logger = struct {
    sink: Sink,
    /// Minimum level. Defaults to `.info`.
    minLevel: Level = .info,
    enabled: bool = true,

    /// Built-in writer-backed logger (application use).
    pub fn writer(ws: *WriterSink, minLevel: Level, enabled: bool) Logger {
        return .{
            .sink = ws.sink(),
            .minLevel = minLevel,
            .enabled = enabled,
        };
    }

    /// Wrap an arbitrary custom/external logger.
    pub fn custom(sink: Sink, minLevel: Level, enabled: bool) Logger {
        return .{ .sink = sink, .minLevel = minLevel, .enabled = enabled };
    }

    /// A logger that swallows everything (tests, quiet mode).
    pub fn disabled() Logger {
        return .{ .sink = .{ .ptr = undefined, .logFn = &noopLog }, .minLevel = .trace, .enabled = false };
    }

    /// Formats and emits a log record at `level` when enabled.
    /// Zero formatting or allocation runs when disabled at comptime or runtime.
    pub fn log(self: *const Logger, comptime level: Level, comptime component: []const u8, comptime fmt: []const u8, args: anytype) void {
        if (comptime !isComptimeEnabled(level)) return;
        if (!self.enabled) return;
        if (@backingInt(level) < @backingInt(self.minLevel)) return;

        var buf: [1024]u8 = undefined;
        var fbs = std.Io.Writer.fixed(&buf);
        const truncMarker = "...[truncated]";
        var truncated = false;
        fbs.print(fmt, args) catch {
            truncated = true;
        };
        const message = finalizeMessage(&buf, fbs.end, truncated, truncMarker);
        self.sink.deliver(.{
            .level = level,
            .component = component,
            .message = message,
        });
    }

    /// Log with structured fields appended after the message.
    pub fn logFields(self: *const Logger, comptime level: Level, comptime component: []const u8, fields: []const Field, comptime fmt: []const u8, args: anytype) void {
        if (comptime !isComptimeEnabled(level)) return;
        if (!self.enabled) return;
        if (@backingInt(level) < @backingInt(self.minLevel)) return;

        var buf: [1024]u8 = undefined;
        var fbs = std.Io.Writer.fixed(&buf);
        const truncMarker = "...[truncated]";
        var truncated = false;
        fbs.print(fmt, args) catch {
            truncated = true;
        };
        if (!truncated) {
            for (fields) |f| {
                fbs.print(" {s}={s}", .{ f.name, f.value }) catch {
                    truncated = true;
                    break;
                };
            }
        }
        self.sink.deliver(.{
            .level = level,
            .component = component,
            .message = finalizeMessage(&buf, fbs.end, truncated, truncMarker),
        });
    }

    fn finalizeMessage(buf: *[1024]u8, used: usize, truncated: bool, marker: []const u8) []const u8 {
        if (!truncated) return trimIncompleteUtf8(buf[0..used]);
        const maxKeep = if (used > buf.len - marker.len) buf.len - marker.len else used;
        const clean = trimIncompleteUtf8(buf[0..maxKeep]);
        const start = clean.len;
        @memcpy(buf[start .. start + marker.len], marker);
        return buf[0 .. start + marker.len];
    }
};

fn noopLog(_: *anyopaque, _: Record) void {}

// WriterSink
// Application-use helper: writes "[LABEL] [component] message" to any writer.

/// Log sink that writes formatted records to a writer.
///
/// Reentrancy-safe: a thread already inside `logImpl` drops nested calls
/// instead of deadlocking. Uses `std.Io.Mutex` when initialized via `initWithIo`
/// so slow writers never busy-wait a CPU core.
pub const WriterSink = struct {
    w: *std.Io.Writer,
    io: ?std.Io = null,
    ioMu: std.Io.Mutex = .init,
    color: bool = false,
    /// Fallback atomic guard when no `std.Io` was supplied to `init`.
    busy: std.atomic.Value(bool) = .init(false),

    threadlocal var inWrite: bool = false;

    /// Creates a new `WriterSink` from `w` and `color`.
    pub fn init(w: *std.Io.Writer, color: bool) WriterSink {
        return .{ .w = w, .color = color };
    }

    /// Creates a blocking-mutex-backed `WriterSink` suitable for slow writers.
    pub fn initWithIo(io: std.Io, w: *std.Io.Writer, color: bool) WriterSink {
        return .{ .w = w, .io = io, .color = color };
    }

    /// Returns a `Sink` that writes into this writer sink.
    pub fn sink(self: *WriterSink) Sink {
        return .{ .ptr = self, .logFn = &logImpl };
    }

    fn logImpl(ptr: *anyopaque, record: Record) void {
        const self: *WriterSink = @ptrCast(@alignCast(ptr));
        // Prevent same-thread reentrant logging from deadlocking.
        if (inWrite) return;
        inWrite = true;
        defer inWrite = false;

        if (self.io) |io| {
            self.ioMu.lockUncancelable(io);
            defer self.ioMu.unlock(io);
            self.writeRecord(record);
            return;
        }
        if (self.busy.cmpxchgStrong(false, true, .acq_rel, .monotonic) != null) return;
        defer self.busy.store(false, .release);
        self.writeRecord(record);
    }

    fn writeRecord(self: *WriterSink, record: Record) void {
        const w = self.w;
        if (self.color) w.writeAll(record.level.colorCode().slice()) catch return;
        w.writeAll(record.level.label()) catch return;
        if (self.color) w.writeAll(tint.ansi.reset.all) catch return;
        w.writeAll(" [") catch return;
        writeSanitized(w, record.component) catch return;
        w.writeAll("] ") catch return;
        writeSanitized(w, record.message) catch return;
        for (record.fields) |f| {
            w.writeAll(" ") catch return;
            writeSanitized(w, f.name) catch return;
            w.writeAll("=") catch return;
            writeSanitized(w, f.value) catch return;
        }
        w.writeAll("\n") catch return;
    }
};

// Secret Redaction

/// Returns true for header names whose values must never be logged verbatim.
/// Use this in callbacks to filter sensitive data before printing.
pub fn isSensitiveHeader(name: []const u8) bool {
    const sensitive = [_][]const u8{
        "authorization",     "proxy-authorization",  "x-forwarded-authorization",
        "proxy-auth",        "authentication",       "cookie",
        "cookie2",           "set-cookie",           "set-cookie2",
        "sec-websocket-key", "sec-websocket-accept", "x-api-key",
        "api-key",           "private-key",          "session-token",
        "access-token",      "refresh-token",        "id-token",
        "x-auth-token",      "x-access-token",       "x-refresh-token",
        "x-session-id",      "x-csrf-token",         "x-csrf",
        "x-xsrf-token",      "x-xsrf",               "csrf-token",
        "x-secret",          "x-internal-token",     "x-amz-security-token",
        "www-authenticate",  "proxy-authenticate",
    };
    for (sensitive) |s| {
        if (std.ascii.eqlIgnoreCase(name, s)) return true;
    }
    return false;
}

/// Returns true for query parameter names that commonly carry credentials or tokens.
pub fn isSensitiveQueryParam(name: []const u8) bool {
    const sensitive = [_][]const u8{
        "token",                "access_token",    "refresh_token",
        "id_token",             "api_key",         "apikey",
        "key",                  "secret",          "password",
        "passwd",               "code",            "sig",
        "signature",            "x-amz-signature", "x-amz-credential",
        "x-amz-security-token",
    };
    for (sensitive) |s| {
        if (std.ascii.eqlIgnoreCase(name, s)) return true;
    }
    return false;
}

/// Redacts `userinfo@` and sensitive query parameter values from `url` into `buf`.
/// Returns the redacted slice (or `url` unchanged if it has nothing to redact
/// and fits safely). Truncates cleanly with `"...[truncated]"` if `buf` is short.
pub fn redactUrl(url: []const u8, buf: []u8) []const u8 {
    if (buf.len == 0) return "";
    var w = std.Io.Writer.fixed(buf);
    var rest = url;
    if (std.mem.indexOf(u8, rest, "://")) |schemeEnd| {
        w.writeAll(rest[0 .. schemeEnd + 3]) catch return truncSlice(buf, w.end);
        rest = rest[schemeEnd + 3 ..];
    }
    const authEnd = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const auth = rest[0..authEnd];
    if (std.mem.lastIndexOfScalar(u8, auth, '@')) |at| {
        w.writeAll("[REDACTED]@") catch return truncSlice(buf, w.end);
        w.writeAll(auth[at + 1 ..]) catch return truncSlice(buf, w.end);
    } else {
        w.writeAll(auth) catch return truncSlice(buf, w.end);
    }
    rest = rest[authEnd..];

    const qIdx = std.mem.indexOfScalar(u8, rest, '?') orelse {
        w.writeAll(rest) catch return truncSlice(buf, w.end);
        return w.buffered();
    };
    w.writeAll(rest[0 .. qIdx + 1]) catch return truncSlice(buf, w.end);
    const afterQ = rest[qIdx + 1 ..];
    const fragIdx = std.mem.indexOfScalar(u8, afterQ, '#');
    const query = if (fragIdx) |fi| afterQ[0..fi] else afterQ;
    const frag = if (fragIdx) |fi| afterQ[fi..] else "";

    var it = std.mem.splitScalar(u8, query, '&');
    var first = true;
    while (it.next()) |pair| {
        if (!first) w.writeByte('&') catch return truncSlice(buf, w.end);
        first = false;
        if (std.mem.indexOfScalar(u8, pair, '=')) |eq| {
            const k = pair[0..eq];
            w.writeAll(k) catch return truncSlice(buf, w.end);
            w.writeByte('=') catch return truncSlice(buf, w.end);
            if (isSensitiveQueryParam(k)) {
                w.writeAll("[REDACTED]") catch return truncSlice(buf, w.end);
            } else {
                w.writeAll(pair[eq + 1 ..]) catch return truncSlice(buf, w.end);
            }
        } else {
            w.writeAll(pair) catch return truncSlice(buf, w.end);
        }
    }
    w.writeAll(frag) catch return truncSlice(buf, w.end);
    return w.buffered();
}

fn truncSlice(buf: []u8, used: usize) []const u8 {
    const marker = "...[truncated]";
    if (buf.len <= marker.len) return buf[0..@min(used, buf.len)];
    const keep = @min(used, buf.len - marker.len);
    @memcpy(buf[keep .. keep + marker.len], marker);
    return buf[0 .. keep + marker.len];
}

// Tests

test "writer sink plain output" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, false);
    const l = Logger.writer(&ws, .debug, true);
    l.log(.info, "server", "listening on port {d}", .{8080});
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "INFO") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "[server]") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "8080") != null);
}

test "writer sink colored output" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, true);
    const l = Logger.writer(&ws, .debug, true);
    l.log(.err, "tls", "handshake failed", .{});
    try std.testing.expect(std.mem.indexOf(u8, w.buffered(), Level.err.colorCode().slice()) != null);
}

test "level filtering happens before formatting" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, false);
    const l = Logger.writer(&ws, .warn, true);
    l.log(.debug, "t", "suppressed {d} {d} {d}", .{ 1, 2, 3 });
    try std.testing.expectEqual(@as(usize, 0), w.end);
}

test "disabled logger swallows everything" {
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, false);
    const l = Logger.writer(&ws, .debug, false);
    l.log(.fatal, "t", "nothing {d}", .{1});
    try std.testing.expectEqual(@as(usize, 0), w.end);
}

test "custom external logger receives structured records" {
    const Capture = struct {
        seen: usize = 0,
        lastComponent: []const u8 = "",
        lastMessage: []const u8 = "",
        lastLevel: Level = .debug,

        fn logImpl(ptr: *anyopaque, record: Record) void {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.seen += 1;
            self.lastComponent = record.component;
            self.lastMessage = record.message;
            self.lastLevel = record.level;
        }

        fn sink(self: *@This()) Sink {
            return .{ .ptr = self, .logFn = &logImpl };
        }
    };
    var cap = Capture{};
    const l = Logger.custom(cap.sink(), .debug, true);
    l.log(.warn, "http", "{s} {s} -> {d}", .{ "GET", "/x", 404 });
    try std.testing.expectEqual(@as(usize, 1), cap.seen);
    try std.testing.expectEqualStrings("http", cap.lastComponent);
    try std.testing.expectEqualStrings("GET /x -> 404", cap.lastMessage);
    try std.testing.expectEqual(Level.warn, cap.lastLevel);
}

test "fields render as key=value" {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, false);
    const l = Logger.writer(&ws, .debug, true);
    l.logFields(.info, "request", &.{
        .{ .name = "status", .value = "200" },
        .{ .name = "ms", .value = "3.2" },
    }, "{s} {s}", .{ "GET", "/users" });
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "GET /users status=200 ms=3.2") != null);
}

test "redaction list" {
    try std.testing.expect(isSensitiveHeader("Authorization"));
    try std.testing.expect(isSensitiveHeader("set-COOKIE"));
    try std.testing.expect(isSensitiveHeader("X-API-Key"));
    try std.testing.expect(isSensitiveHeader("X-Secret"));
    try std.testing.expect(isSensitiveHeader("X-Internal-Token"));
    try std.testing.expect(isSensitiveHeader("X-CSRF-Token"));
    try std.testing.expect(isSensitiveHeader("X-Amz-Security-Token"));
    try std.testing.expect(isSensitiveHeader("Refresh-Token"));
    try std.testing.expect(!isSensitiveHeader("Content-Type"));
    try std.testing.expect(!isSensitiveHeader("Accept"));
}

test "writer sink escapes control characters to prevent log injection" {
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, false);
    const l = Logger.writer(&ws, .debug, true);
    l.log(.warn, "http", "bad\r\nFAKE\x1b[31m", .{});
    const out = w.buffered();
    try std.testing.expect(std.mem.indexOf(u8, out, "\r") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\\r\\nFAKE\\x1b[31m") != null);
    try std.testing.expect(!resolveColor(.auto, false, false));
    try std.testing.expect(!resolveColor(.auto, true, true));
    try std.testing.expect(resolveColor(.auto, true, false));
    try std.testing.expect(resolveColor(.always, false, true));
    try std.testing.expect(!resolveColor(.never, true, false));
    try std.testing.expectEqualStrings("a", trimIncompleteUtf8(&[_]u8{ 'a', 0xC3 }));
    try std.testing.expectEqualStrings("aé", trimIncompleteUtf8("aé"));
}

test "ServerEvent callback receives structured data" {
    const Capture = struct {
        threadlocal var seen: usize = 0;
        threadlocal var lastKind: ServerEventKind = .serverStarted;
        threadlocal var lastStatus: u16 = 0;
        threadlocal var lastMethod: []const u8 = "";

        fn cb(event: ServerEvent) void {
            seen += 1;
            lastKind = event.kind;
            lastStatus = event.status;
            lastMethod = event.method;
        }
    };
    Capture.seen = 0;
    const ev = ServerEvent{
        .kind = .requestCompleted,
        .level = .info,
        .method = "GET",
        .path = "/health",
        .status = 200,
        .durationMs = 3,
        .bytesIn = 0,
        .bytesOut = 64,
    };
    const callback: ServerEventCallback = Capture.cb;
    callback(ev);
    try std.testing.expectEqual(@as(usize, 1), Capture.seen);
    try std.testing.expectEqual(ServerEventKind.requestCompleted, Capture.lastKind);
    try std.testing.expectEqualStrings("GET", Capture.lastMethod);
    try std.testing.expectEqual(@as(u16, 200), Capture.lastStatus);
    try std.testing.expectEqualStrings("GET", ev.methodName());
    try std.testing.expectEqual(@as(u16, 200), ev.statusCode());
    try std.testing.expectEqual(@as(i64, 3), ev.durationMs);
}

test "ClientEvent callback receives structured data" {
    const ev = ClientEvent{
        .kind = .requestCompleted,
        .level = .info,
        .method = "POST",
        .url = "https://example.com/api",
        .status = 201,
        .durationMs = 42,
        .bytesSent = 128,
        .bytesReceived = 512,
    };
    try std.testing.expectEqualStrings("POST", ev.methodName());
    try std.testing.expectEqual(@as(u16, 201), ev.statusCode());
    try std.testing.expectEqual(@as(i64, 42), ev.durationMs);
}

test "null callback produces no overhead path" {
    // Simulates what HTTPX does internally: check once before constructing event.
    const callback: ?ServerEventCallback = null;
    var called = false;
    if (callback) |cb| {
        called = true;
        cb(.{ .kind = .requestCompleted, .level = .info });
    }
    try std.testing.expect(!called);
}

test "redactUrl strips userinfo and sensitive query params" {
    var buf: [256]u8 = undefined;
    const out = redactUrl("https://alice:hunter2@api.example.com/v1?page=2&token=secret123&api_key=abc#frag", &buf);
    try std.testing.expectEqualStrings("https://[REDACTED]@api.example.com/v1?page=2&token=[REDACTED]&api_key=[REDACTED]#frag", out);
    try std.testing.expect(isSensitiveHeader("cookie2"));
    try std.testing.expect(isSensitiveHeader("Sec-WebSocket-Key"));
    try std.testing.expect(isSensitiveHeader("Proxy-Auth"));
    try std.testing.expect(isSensitiveHeader("X-XSRF"));
}

test "Logger truncates long messages with explicit marker and avoids reentrant deadlock" {
    var buf: [1200]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    var ws = WriterSink.init(&w, false);
    const l = Logger.writer(&ws, .info, true);
    const big: [1100]u8 = @splat('x');
    l.log(.info, "test", "{s}", .{&big});
    try std.testing.expect(std.mem.indexOf(u8, w.buffered(), "...[truncated]") != null);

    // Reentrant invocation on the same thread must drop cleanly instead of deadlocking.
    WriterSink.inWrite = true;
    defer WriterSink.inWrite = false;
    const before = w.end;
    ws.sink().deliver(.{ .level = .warn, .component = "re", .message = "nested" });
    try std.testing.expectEqual(before, w.end);
}

test "ServerEventHandler passes caller context without globals" {
    const State = struct {
        count: usize = 0,
        lastConn: u64 = 0,
        fn onEv(ctx: ?*anyopaque, ev: ServerEvent) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.count += 1;
            s.lastConn = ev.connectionId;
        }
    };
    var st = State{};
    const handler = ServerEventHandler{ .ctx = &st, .onEvent = State.onEv };
    handler.emit(.{ .kind = .requestCompleted, .level = .info, .connectionId = 42, .requestId = 7 });
    try std.testing.expectEqual(@as(usize, 1), st.count);
    try std.testing.expectEqual(@as(u64, 42), st.lastConn);
}
