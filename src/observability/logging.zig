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
const z = @import("zigantic");
const sync = @import("../common/sync.zig");
const tint = @import("tint");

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
    pub fn log(self: *const Logger, level: Level, comptime component: []const u8, comptime fmt: []const u8, args: anytype) void {
        if (!self.enabled) return;
        if (@backingInt(level) < @backingInt(self.minLevel)) return;

        var buf: [1024]u8 = undefined;
        var fbs = std.Io.Writer.fixed(&buf);
        fbs.print(fmt, args) catch {};
        const message = trimIncompleteUtf8(fbs.buffered());
        self.sink.deliver(.{
            .level = level,
            .component = component,
            .message = message,
        });
    }

    /// Log with structured fields appended after the message.
    pub fn logFields(self: *const Logger, level: Level, comptime component: []const u8, fields: []const Field, comptime fmt: []const u8, args: anytype) void {
        if (!self.enabled) return;
        if (@backingInt(level) < @backingInt(self.minLevel)) return;

        var buf: [1024]u8 = undefined;
        var fbs = std.Io.Writer.fixed(&buf);
        fbs.print(fmt, args) catch {};
        for (fields) |f| {
            fbs.print(" {s}={s}", .{ f.name, f.value }) catch break;
        }
        self.sink.deliver(.{
            .level = level,
            .component = component,
            .message = trimIncompleteUtf8(ffs(&fbs)),
        });
    }

    fn ffs(w: *std.Io.Writer) []const u8 {
        return w.buffered();
    }
};

fn noopLog(_: *anyopaque, _: Record) void {}

// WriterSink
// Application-use helper: writes "[LABEL] [component] message" to any writer.

/// Log sink that writes formatted records to a writer.
pub const WriterSink = struct {
    w: *std.Io.Writer,
    /// Lock protecting shared mutable state.
    mu: sync.Spinlock = .{},
    color: bool = false,

    /// Creates a new `WriterSink` from `w` and `color`.
    pub fn init(w: *std.Io.Writer, color: bool) WriterSink {
        return .{ .w = w, .color = color };
    }

    /// Returns a `Sink` that writes into this writer sink.
    pub fn sink(self: *WriterSink) Sink {
        return .{ .ptr = self, .logFn = &logImpl };
    }

    fn logImpl(ptr: *anyopaque, record: Record) void {
        const self: *WriterSink = @ptrCast(@alignCast(ptr));
        self.mu.lock();
        defer self.mu.unlock();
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
        "authorization",      "proxy-authorization",  "x-forwarded-authorization",
        "authentication",     "cookie",               "set-cookie",
        "x-api-key",          "api-key",              "private-key",
        "session-token",      "access-token",         "refresh-token",
        "id-token",           "x-auth-token",         "x-access-token",
        "x-refresh-token",    "x-session-id",         "x-csrf-token",
        "x-xsrf-token",       "csrf-token",           "x-secret",
        "x-internal-token",   "x-amz-security-token", "www-authenticate",
        "proxy-authenticate",
    };
    for (sensitive) |s| {
        if (std.ascii.eqlIgnoreCase(name, s)) return true;
    }
    return false;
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
