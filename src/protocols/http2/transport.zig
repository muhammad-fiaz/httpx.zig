//! HTTP/2 transport (RFC 9113): cleartext h2c prior knowledge plus TLS.
//!
//! Thin glue driving the Session engine over plain TCP or a native TLS
//! session for BOTH roles. The Session itself is transport-agnostic
//! (outbound buffer + feed()); this layer only moves bytes.
//!
//! The server side is fully multiplexed: every concurrent stream keeps
//! its own request state, responses are emitted per stream, and a body
//! larger than the flow-control window is drained as WINDOW_UPDATE
//! frames arrive. The client keeps a per-stream response registry, so
//! several requests can be in flight on one connection.
//!
//! References:
//!   - RFC 9113 Section 3.4 — HTTP/2 Connection Preface (h2c)
//!   - RFC 9113 Section 3.3 — Starting HTTP/2 for Prior Knowledge
//!   - RFC 9113 Section 8.1 — Field Requirements (lowercase names)

const std = @import("std");
const builtin = @import("builtin");
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

const Allocator = std.mem.Allocator;
const tcp = @import("../../sockets/root.zig").tcp;
const clock = @import("../../common/root.zig").clock;
const sessionMod = @import("connection.zig");
const Session = sessionMod.Session;
const hpack = @import("hpack.zig");
const tlsClientMod = @import("../tls/root.zig").client;
const tls12ClientMod = @import("../tls/root.zig").tls12.client;
const tlsServerMod = @import("../tls/root.zig").server;
const tlsSessionMod = @import("../tls/root.zig").session;
const semanticsMod = @import("../http1/common/semantics.zig");
const parseMod = @import("../../common/root.zig").parse;
const headersMod = @import("../../common/http/root.zig").headers;
pub const BodySource = @import("../../common/http/root.zig").bodySource.BodySource;
pub const SliceReader = @import("../../common/http/root.zig").bodySource.SliceReader;
/// HTTP/2 transport errors.
pub const Error = error{
    ProtocolViolation,
    HandshakeFailed,
    WriteFailed,
    ReadFailed,
    StreamClosed,
    WindowExhausted,
    ResponseTooLarge,
    RequestTooLarge,
    OutOfMemory,
} || sessionMod.Error;

pub const maxResponseBodySize: usize = 64 * 1024 * 1024;
pub const MAX_REQUEST_BODY_SIZE: usize = 16 * 1024 * 1024;

pub const HeaderSchema = headersMod.HeaderSchema;
pub const Header = headersMod.Header;

/// Byte mover used by the server loop. Keeping it abstract lets the
/// high-level server reuse the same multiplexing logic over its own
/// socket wrapper (which adds read/write timeouts).
pub const ByteStream = struct {
    /// Opaque pointer passed through to callbacks.
    ctx: ?*anyopaque = null,
    /// Read callback for the body source.
    readFn: *const fn (ctx: ?*anyopaque, buf: []u8) anyerror!usize,
    /// Write-all callback for the byte stream.
    writeAllFn: *const fn (ctx: ?*anyopaque, bytes: []const u8) anyerror!void,

    /// Reads bytes into the destination buffer.
    pub fn read(self: ByteStream, buf: []u8) anyerror!usize {
        return self.readFn(self.ctx, buf);
    }

    /// Writes all bytes from the source buffer.
    pub fn writeAll(self: ByteStream, bytes: []const u8) anyerror!void {
        return self.writeAllFn(self.ctx, bytes);
    }
};

/// Transport stream: plain TCP or an established native TLS session.
/// Both expose read/writeAll/close with identical ownership (the Client
/// or serve loop owns the underlying socket through the stream).
pub const Stream = union(enum) {
    /// Plain TCP socket stream.
    tcp: tcp.Socket,
    /// Client-side TLS connection.
    tls: *tlsClientMod.Client.Connection,
    /// Server-side TLS connection.
    tlsServer: *tlsServerMod.Server.Connection,
    fn read(self: *Stream, buf: []u8) !usize {
        return switch (self.*) {
            .tcp => |*s| try s.read(buf),
            .tls => |t| try t.read(buf),
            .tlsServer => |t| try t.read(buf),
        };
    }
    fn writeAll(self: *Stream, bytes: []const u8) !void {
        switch (self.*) {
            .tcp => |*s| try s.writeAll(bytes),
            .tls => |t| try t.writeAll(bytes),
            .tlsServer => |t| try t.writeAll(bytes),
        }
    }
    fn close(self: *Stream) void {
        switch (self.*) {
            .tcp => |*s| s.close(),
            .tls => |t| t.deinit(),
            .tlsServer => |t| {
                t.deinit();
                t.socket.close();
            },
        }
    }
    fn byteStream(self: *Stream) ByteStream {
        return .{ .ctx = self, .readFn = streamRead, .writeAllFn = streamWriteAll };
    }
};

fn streamRead(ctx: ?*anyopaque, buf: []u8) anyerror!usize {
    const s: *Stream = @ptrCast(@alignCast(ctx.?));
    return s.read(buf);
}

fn streamWriteAll(ctx: ?*anyopaque, bytes: []const u8) anyerror!void {
    const s: *Stream = @ptrCast(@alignCast(ctx.?));
    return s.writeAll(bytes);
}

// Client

/// One complete exchange result.
pub const Response = struct {
    status: u16,
    headers: []Header,
    body: []u8,
    allocator: Allocator,
    trailers: []Header = &.{},

    /// Releases resources owned by this instance.
    pub fn deinit(self: Response) void {
        for (self.headers) |h| {
            self.allocator.free(h.name);
            self.allocator.free(h.value);
        }
        freeHeaderSlice(self.allocator, self.trailers);
        self.allocator.free(self.headers);
        self.allocator.free(self.body);
    }
};

fn freeHeaderSlice(allocator: Allocator, headers: []const Header) void {
    freeHeaderValues(allocator, headers);
    allocator.free(headers);
}

fn freeHeaderValues(allocator: Allocator, headers: []const Header) void {
    for (headers) |header| {
        allocator.free(header.name);
        allocator.free(header.value);
    }
}

/// Per-stream response accumulator. The session callbacks dispatch by
/// stream id, so several requests may be in flight at once.
/// Duplicates a header field into `list`, freeing the copies if either
/// allocation or the append fails. The caller owns the appended field.
fn appendCopiedHeader(a: Allocator, list: *std.ArrayList(Header), name: []const u8, value: []const u8) !void {
    const ownedName = try a.dupe(u8, name);
    errdefer a.free(ownedName);
    const ownedValue = try a.dupe(u8, value);
    errdefer a.free(ownedValue);
    try list.append(a, .{ .name = ownedName, .value = ownedValue });
}

const RequestState = struct {
    sid: u31,
    allocator: Allocator,
    status: u16 = 500,
    headers: std.ArrayList(Header) = .empty,
    trailers: std.ArrayList(Header) = .empty,
    body: std.ArrayList(u8) = .empty,
    /// The final response header block was consumed; later blocks are
    /// trailers and must not be merged into response headers.
    headersSeen: bool = false,
    /// Response fully received (END_STREAM seen).
    done: bool = false,
    /// Body exceeded the configured limit.
    tooLarge: bool = false,
    /// The peer reset the stream.
    reset: bool = false,
    resetCode: u32 = 0,
    /// Maximum bytes.
    maxBytes: usize,

    fn deinit(self: *RequestState) void {
        freeHeaderValues(self.allocator, self.headers.items);
        freeHeaderValues(self.allocator, self.trailers.items);
        self.headers.deinit(self.allocator);
        self.trailers.deinit(self.allocator);
        self.body.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn onHeaders(self: *RequestState, flds: []hpack.HeaderField, endStream: bool) !void {
        var status: u16 = 0;
        for (flds) |f| {
            if (std.mem.eql(u8, f.name, ":status")) {
                status = parseMod.parse3DigitStatus(f.value) orelse 0;
            }
        }
        // Informational blocks precede the final response; later blocks
        // are trailers. Neither may overwrite response headers, in
        // particular Content-Encoding (RFC 9110 Section 6.5). Trailers
        // still carry END_STREAM, so they complete the response.
        if (self.headersSeen) {
            for (flds) |field| {
                if (field.name.len > 0 and field.name[0] == ':') continue;
                try appendCopiedHeader(self.allocator, &self.trailers, field.name, field.value);
            }
            if (endStream) self.done = true;
            return;
        }
        if (status < 200) return;
        self.status = status;
        self.headersSeen = true;
        for (flds) |f| {
            if (f.name.len > 0 and f.name[0] == ':') continue;
            try appendCopiedHeader(self.allocator, &self.headers, f.name, f.value);
        }
        if (endStream) self.done = true;
    }

    fn onData(self: *RequestState, data: []const u8) !void {
        if (data.len > self.maxBytes -| self.body.items.len) {
            self.tooLarge = true;
            return error.ResponseTooLarge;
        }
        try self.body.appendSlice(self.allocator, data);
    }
};

fn parseContentLength(value: []const u8) !u64 {
    if (value.len == 0) return error.InvalidContentLength;
    for (value) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidContentLength;
    }
    return std.fmt.parseInt(u64, value, 10) catch error.InvalidContentLength;
}

/// Returns the representation length a handler declared via a single
/// strictly-decimal `Content-Length` header, used for HEAD metadata.
fn declaredContentLength(headers: []const Header) ?usize {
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

/// HTTP/2 client over a supplied byte stream.
pub const Client = struct {
    allocator: Allocator,
    stream: Stream,
    session: *Session,
    /// In-flight requests keyed by stream id (multiplexing support).
    pending: std.AutoHashMap(u31, *RequestState),
    /// Optional callback invoked when a 1xx informational response arrives.
    onInformational: ?*const fn (ctx: ?*anyopaque, sid: u31, status: u16, fields: []hpack.HeaderField) anyerror!void = null,
    /// Opaque context pointer passed to `onInformational`.
    informationalCtx: ?*anyopaque = null,

    /// Handshakes (magic + SETTINGS) and flushes over plain TCP.
    pub fn connect(allocator: Allocator, sock: tcp.Socket) !*Client {
        return connectStream(allocator, .{ .tcp = sock });
    }

    /// Handshakes (magic + SETTINGS) and flushes over an established
    /// native TLS session (h2 negotiated via ALPN).
    pub fn connectTls(allocator: Allocator, tlsConn: *tlsClientMod.Client.Connection) !*Client {
        return connectStream(allocator, .{ .tls = tlsConn });
    }

    fn connectStream(allocator: Allocator, stream: Stream) !*Client {
        var ownedStream = stream;
        errdefer ownedStream.close();

        const c = try allocator.create(Client);
        errdefer allocator.destroy(c);

        const sess = try allocator.create(Session);
        errdefer allocator.destroy(sess);
        sess.* = try Session.init(allocator, .client, .{});
        errdefer sess.deinit();

        c.* = .{
            .allocator = allocator,
            .stream = ownedStream,
            .session = sess,
            .pending = std.AutoHashMap(u31, *RequestState).init(allocator),
        };
        errdefer c.pending.deinit();
        sess.cbs = .{
            .ctx = c,
            .onHeaders = clientOnHeaders,
            .onInformational = clientOnInformational,
            .onData = clientOnData,
            .onStreamEnd = clientOnStreamEnd,
            .onReset = clientOnReset,
        };
        try sess.startHandshake();
        try c.flush();
        return c;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Client) void {
        var it = self.pending.valueIterator();
        while (it.next()) |sp| sp.*.deinit();
        self.pending.deinit();
        self.session.deinit();
        self.allocator.destroy(self.session);
        self.stream.close();
        self.allocator.destroy(self);
    }

    fn clientOnInformational(ctx: ?*anyopaque, sid: u31, status: u16, flds: []hpack.HeaderField) anyerror!void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        if (self.onInformational) |cb| {
            try cb(self.informationalCtx, sid, status, flds);
        }
    }

    fn clientOnHeaders(ctx: ?*anyopaque, sid: u31, flds: []hpack.HeaderField, endStream: bool) anyerror!void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const st = self.pending.get(sid) orelse return;
        try st.onHeaders(flds, endStream);
    }

    fn clientOnData(ctx: ?*anyopaque, sid: u31, data: []const u8) anyerror!void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const st = self.pending.get(sid) orelse return;
        try st.onData(data);
    }

    fn clientOnStreamEnd(ctx: ?*anyopaque, sid: u31) anyerror!void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const st = self.pending.get(sid) orelse return;
        st.done = true;
    }

    fn clientOnReset(ctx: ?*anyopaque, sid: u31, code: u32) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const st = self.pending.get(sid) orelse return;
        st.reset = true;
        st.resetCode = code;
        st.done = true;
    }

    /// Reads one chunk from the transport and feeds it to the session.
    /// Public so callers can drive a connection whose flow-control window
    /// is exhausted without consuming a response.
    pub fn pump(self: *Client) Error!void {
        var buf: [16 * 1024]u8 = undefined;
        const n = self.stream.read(&buf) catch return error.ReadFailed;
        if (n == 0) return error.StreamClosed;
        self.session.feed(buf[0..n]) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                // A protocol violation queues a GOAWAY: flush it so the
                // peer learns why the connection ended.
                self.flush() catch {};
                return error.ProtocolViolation;
            },
        };
        try self.flush();
    }

    fn flush(self: *Client) Error!void {
        if (self.session.outbound.items.len > 0) {
            self.stream.writeAll(self.session.outbound.items) catch return error.WriteFailed;
            self.session.outbound.clearRetainingCapacity();
        }
    }

    /// Starts a request on a fresh stream without waiting for the
    /// response. Several requests may be in flight at the same time.
    pub fn beginRequest(
        self: *Client,
        method: []const u8,
        path: []const u8,
        extra: []const Header,
        scheme: []const u8,
        authority: []const u8,
        reqBody: ?[]const u8,
        maxBytes: usize,
    ) !u31 {
        const a = self.allocator;
        const isConnect = std.mem.eql(u8, method, "CONNECT");
        const bodyLen: ?u64 = if (reqBody) |body| body.len else null;
        // RFC 9110 Section 9.3.6: a client must not send content in a CONNECT
        // request; any tunnel bytes come after a successful response.
        if (isConnect and bodyLen != null and bodyLen.? != 0) return error.ProtocolViolation;

        const sid = try self.session.nextClientStreamId();

        const rstate = try a.create(RequestState);
        rstate.* = .{
            .sid = sid,
            .allocator = a,
            .maxBytes = @min(maxBytes, maxResponseBodySize),
        };
        errdefer rstate.deinit();
        try self.pending.put(sid, rstate);
        errdefer _ = self.pending.remove(sid);

        var clBuf: [20]u8 = undefined;
        var clValue: ?[]const u8 = null;
        if (bodyLen) |n| {
            clValue = clBuf[0..std.fmt.printInt(&clBuf, n, 10, .lower, .{})];
        }
        var explicitZeroLength = false;

        var protocolValue: ?[]const u8 = null;
        for (extra) |h| {
            if (std.mem.eql(u8, h.name, ":protocol")) {
                protocolValue = h.value;
                break;
            }
        }

        var fields = std.ArrayList(hpack.HeaderField).empty;
        defer fields.deinit(a);
        try fields.append(a, .{ .name = ":method", .value = method });
        if (protocolValue) |pv| {
            // RFC 8441 Extended CONNECT: requires :protocol, :scheme, and :path
            try fields.append(a, .{ .name = ":protocol", .value = pv });
            try fields.append(a, .{ .name = ":scheme", .value = scheme });
            try fields.append(a, .{ .name = ":path", .value = path });
        } else if (!isConnect) {
            try fields.append(a, .{ .name = ":path", .value = path });
            try fields.append(a, .{ .name = ":scheme", .value = scheme });
        }
        try fields.append(a, .{ .name = ":authority", .value = authority });
        for (extra) |h| {
            if (std.mem.eql(u8, h.name, ":protocol")) continue;
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                const declared = parseContentLength(h.value) catch return error.ProtocolViolation;
                if (bodyLen) |actual| {
                    if (declared != actual) return error.ProtocolViolation;
                } else if (declared == 0) {
                    // A body-less request may explicitly declare zero length,
                    // but a non-zero declaration would frame a missing body.
                    explicitZeroLength = true;
                } else {
                    return error.ProtocolViolation;
                }
                // The transport emits the authoritative value below.
                continue;
            }
            try fields.append(a, .{ .name = h.name, .value = h.value });
        }
        if (clValue) |cl| {
            try fields.append(a, .{ .name = "content-length", .value = cl });
        } else if (explicitZeroLength) {
            try fields.append(a, .{ .name = "content-length", .value = "0" });
        }

        const hasReqBody = bodyLen != null and bodyLen.? > 0;

        try self.session.sendHeaders(sid, fields.items, !hasReqBody);
        try self.flush();
        return sid;
    }
    /// Sends the remaining request body of a stream started with
    /// `beginRequest`. Returns true when the body is fully written.
    pub fn sendRequestBody(self: *Client, sid: u31, body: []const u8, sent: *usize) Error!bool {
        while (sent.* < body.len) {
            const n = try self.session.sendData(sid, body[sent.*..], true);
            sent.* += n;
            try self.flush();
            if (n == 0) return false; // flow-control blocked
            if (self.state(sid)) |st| {
                if (st.done) return true; // peer answered early
            }
        }
        return true;
    }

    /// Starts a streaming HTTP/2 request and returns a response handle.
    pub fn beginRequestStreaming(
        self: *Client,
        method: []const u8,
        path: []const u8,
        extra: []const Header,
        scheme: []const u8,
        authority: []const u8,
        bodySource: BodySource,
        maxBytes: usize,
    ) !u31 {
        const a = self.allocator;
        const isConnect = std.mem.eql(u8, method, "CONNECT");
        if (isConnect and bodySource.contentLength != null and bodySource.contentLength.? != 0) {
            return error.ProtocolViolation;
        }
        const sid = try self.session.nextClientStreamId();

        const rstate = try a.create(RequestState);
        rstate.* = .{
            .sid = sid,
            .allocator = a,
            .maxBytes = @min(maxBytes, maxResponseBodySize),
        };
        errdefer rstate.deinit();
        try self.pending.put(sid, rstate);
        errdefer _ = self.pending.remove(sid);

        var clBuf: [20]u8 = undefined;
        var clValue: ?[]const u8 = null;
        if (bodySource.contentLength) |n| {
            clValue = clBuf[0..std.fmt.printInt(&clBuf, n, 10, .lower, .{})];
        }

        var protocolValue: ?[]const u8 = null;
        for (extra) |h| {
            if (std.mem.eql(u8, h.name, ":protocol")) {
                protocolValue = h.value;
                break;
            }
        }

        var fields = std.ArrayList(hpack.HeaderField).empty;
        defer fields.deinit(a);
        try fields.append(a, .{ .name = ":method", .value = method });
        if (protocolValue) |pv| {
            try fields.append(a, .{ .name = ":protocol", .value = pv });
            try fields.append(a, .{ .name = ":scheme", .value = scheme });
            try fields.append(a, .{ .name = ":path", .value = path });
        } else if (!isConnect) {
            try fields.append(a, .{ .name = ":path", .value = path });
            try fields.append(a, .{ .name = ":scheme", .value = scheme });
        }
        try fields.append(a, .{ .name = ":authority", .value = authority });
        for (extra) |h| {
            if (std.mem.eql(u8, h.name, ":protocol")) continue;
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                const declared = parseContentLength(h.value) catch return error.ProtocolViolation;
                if (bodySource.contentLength) |actual| {
                    if (declared != actual) return error.ProtocolViolation;
                } else if (declared == 0) {
                    // OK
                } else {
                    return error.ProtocolViolation;
                }
                continue;
            }
            try fields.append(a, .{ .name = h.name, .value = h.value });
        }
        if (clValue) |cl| {
            try fields.append(a, .{ .name = "content-length", .value = cl });
        }

        // Keep the request side open until sendRequestBodyStreaming verifies
        // the source is actually empty and emits its single END_STREAM frame.
        try self.session.sendHeaders(sid, fields.items, false);
        try self.flush();
        return sid;
    }

    /// Sends request Body Streaming.
    pub fn sendRequestBodyStreaming(self: *Client, sid: u31, bodySource: BodySource) !bool {
        var bs = bodySource;
        var readBuf: [16 * 1024]u8 = undefined;
        var totalSent: u64 = 0;

        while (true) {
            const n = bs.read(&readBuf) catch |e| switch (e) {
                error.OutOfMemory => return Error.OutOfMemory,
                else => return Error.ProtocolViolation,
            };
            if (n > readBuf.len) return Error.ProtocolViolation;
            if (n > 0) {
                const nextTotal = std.math.add(u64, totalSent, n) catch return Error.ProtocolViolation;
                if (bs.contentLength) |expected| {
                    if (nextTotal > expected) return Error.ProtocolViolation;
                }
                var chunkSent: usize = 0;
                while (chunkSent < n) {
                    const sentNow = try self.session.sendData(sid, readBuf[chunkSent..n], false);
                    chunkSent += sentNow;
                    try self.flush();
                    if (sentNow == 0) {
                        if (self.state(sid)) |st| {
                            if (st.done) return false;
                        }
                        try self.pump();
                    }
                }
                totalSent = nextTotal;
            } else {
                if (bs.contentLength) |expected| {
                    if (totalSent != expected) return Error.ProtocolViolation;
                }
                const rawTrailers = bs.getTrailers(self.allocator) catch return Error.ProtocolViolation;
                defer if (rawTrailers) |t| self.allocator.free(t);
                if (rawTrailers != null and rawTrailers.?.len > 0) {
                    var tfields = std.ArrayList(hpack.HeaderField).empty;
                    defer tfields.deinit(self.allocator);
                    for (rawTrailers.?) |th| {
                        if (!semanticsMod.trailerAllowed(th.name)) return Error.ProtocolViolation;
                        try tfields.append(self.allocator, .{ .name = th.name, .value = th.value });
                    }
                    if (tfields.items.len > 0) {
                        try self.session.sendHeaders(sid, tfields.items, true);
                        try self.flush();
                    } else {
                        _ = try self.session.sendData(sid, "", true);
                        try self.flush();
                    }
                } else {
                    _ = try self.session.sendData(sid, "", true);
                    try self.flush();
                }
                break;
            }
        }
        return true;
    }

    fn state(self: *Client, sid: u31) ?*RequestState {
        return self.pending.get(sid);
    }

    /// Waits until the response for `sid` completes and returns it.
    pub fn awaitResponse(self: *Client, sid: u31) !Response {
        errdefer self.abandonStream(sid);
        const a = self.allocator;
        while (true) {
            const st = self.pending.get(sid) orelse return error.StreamClosed;
            if (st.done) break;
            if (st.tooLarge) {
                return error.ResponseTooLarge;
            }
            if (self.session.closed) {
                return error.StreamClosed;
            }
            if (self.session.goawayReceived) {
                // The peer will not process streams above its last id.
                if (self.session.goawayLastStream) |last| {
                    if (sid > last) {
                        return error.StreamClosed;
                    }
                }
            }
            try self.pump();
        }

        const st = self.pending.get(sid) orelse return error.StreamClosed;
        if (st.tooLarge) {
            return error.ResponseTooLarge;
        }
        if (st.reset) {
            return error.StreamClosed;
        }
        const status = st.status;
        const headers = try st.headers.toOwnedSlice(a);
        errdefer freeHeaderSlice(a, headers);
        const body = try st.body.toOwnedSlice(a);
        errdefer a.free(body);
        const trailers = try st.trailers.toOwnedSlice(a);
        st.headers = .empty;
        st.trailers = .empty;
        st.body = .empty;
        self.dropStream(sid);
        return .{
            .status = status,
            .headers = headers,
            .body = body,
            .allocator = a,
            .trailers = trailers,
        };
    }

    fn dropStream(self: *Client, sid: u31) void {
        if (self.pending.fetchRemove(sid)) |kv| kv.value.deinit();
    }

    fn abandonStream(self: *Client, sid: u31) void {
        if (self.pending.contains(sid)) {
            self.cancelStream(sid);
            self.dropStream(sid);
        }
    }

    fn cancelStream(self: *Client, sid: u31) void {
        self.session.sendRstStream(sid, .cancel) catch return;
        self.flush() catch {};
    }

    /// One full request/response exchange on a fresh stream.
    /// `scheme`/`authority` are caller-supplied (:scheme https and the
    /// real host for TLS; http/localhost for cleartext loopback tests).
    /// `body`: optional request payload. If non-empty, transmitted via DATA frames.
    pub fn request(
        self: *Client,
        method: []const u8,
        path: []const u8,
        extra: []const Header,
        scheme: []const u8,
        authority: []const u8,
        reqBody: ?[]const u8,
        maxBytes: usize,
    ) !Response {
        const sid = try self.beginRequest(method, path, extra, scheme, authority, reqBody, maxBytes);
        return self.exchange(sid, reqBody) catch |e| {
            // Every error path abandons this exchange; release the
            // per-stream buffers even if the failure predates awaitResponse.
            self.abandonStream(sid);
            return e;
        };
    }

    fn exchange(self: *Client, sid: u31, reqBody: ?[]const u8) !Response {
        var bodyComplete = true;
        if (reqBody) |body| {
            if (body.len > 0) {
                var sent: usize = 0;
                while (true) {
                    const complete = try self.sendRequestBody(sid, body, &sent);
                    if (complete) {
                        bodyComplete = sent == body.len;
                        break;
                    }
                    // Flow control blocked: read until the peer opens the
                    // window (or answers early).
                    const st = self.state(sid);
                    if (st != null and st.?.done) {
                        bodyComplete = false;
                        break;
                    }
                    try self.pump();
                }
            }
        }
        const resp = try self.awaitResponse(sid);
        if (!bodyComplete) {
            // The peer answered before consuming the upload. Cancel the
            // half-closed request side so the stream can be reaped instead
            // of staying open for the connection lifetime.
            self.cancelStream(sid);
        }
        return resp;
    }

    /// Starts a streaming HTTP/2 request exchange.
    pub fn requestStreaming(
        self: *Client,
        method: []const u8,
        path: []const u8,
        extra: []const Header,
        scheme: []const u8,
        authority: []const u8,
        bodySource: BodySource,
        maxBytes: usize,
    ) !Response {
        const sid = try self.beginRequestStreaming(method, path, extra, scheme, authority, bodySource, maxBytes);
        const complete = self.sendRequestBodyStreaming(sid, bodySource) catch |e| {
            self.abandonStream(sid);
            return e;
        };
        const resp = self.awaitResponse(sid) catch |e| {
            self.abandonStream(sid);
            return e;
        };
        if (!complete) self.cancelStream(sid);
        return resp;
    }
};

/// Heap box for a TLS-backed H2 session. The TLS connection borrows
/// its socket, and pooled connections outlive any stack frame, so both
/// live together on the heap with a stable address.
pub const TlsBox = struct {
    sock: tcp.Socket,
    conn: tlsClientMod.Client.Connection,
};

/// A pool-owned H2 connection: heap-stable transport boxes plus the
/// session client. At most one borrower uses it at a time (the pool
/// transfers exclusive ownership on acquire/release), so no per-request
/// locking is needed inside the session. Free with `deinit()`.
pub const PooledConn = struct {
    allocator: Allocator,
    tlsBox: ?*TlsBox,
    client: *Client,
    /// Wall-clock creation time: the pool measures H2 lifetime from
    /// here (connection-lifetime ledger), not from parking.
    createdAtMs: i64,

    /// Wrap a connected cleartext socket (takes ownership).
    pub fn wrapPlain(allocator: Allocator, sock: tcp.Socket) !*PooledConn {
        const self = try allocator.create(PooledConn);
        errdefer allocator.destroy(self);
        const hc = try Client.connect(allocator, sock);
        self.* = .{ .allocator = allocator, .tlsBox = null, .client = hc, .createdAtMs = clock.monotonicMillis(sock.io) };
        return self;
    }

    /// Wrap a completed TLS box (takes ownership). The box must already
    /// hold a handshaked connection whose socket borrow points at
    /// `box.sock`.
    pub fn wrapTls(allocator: Allocator, box: *TlsBox) !*PooledConn {
        const self = try allocator.create(PooledConn);
        errdefer allocator.destroy(self);
        const hc = Client.connectTls(allocator, &box.conn) catch |err| {
            // `Client.connectTls` -> `connectStream` already closed `box.conn`
            // via its `errdefer ownedStream.close()`; only destroy the box.
            allocator.destroy(box);
            return err;
        };
        self.* = .{ .allocator = allocator, .tlsBox = box, .client = hc, .createdAtMs = clock.monotonicMillis(box.sock.io) };
        return self;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *PooledConn) void {
        // Client.deinit closes the stream exactly once (plain socket, or
        // TLS session + its borrowed socket); only the boxes remain.
        self.client.deinit();
        if (self.tlsBox) |box| self.allocator.destroy(box);
        self.allocator.destroy(self);
    }

    /// True when another request may run on this session: transport
    /// open, no GOAWAY either way. HPACK tables are connection-scoped
    /// per RFC 9113, so reuse is also compression-correct.
    pub fn isReusable(self: *const PooledConn) bool {
        const s = self.client.session;
        if (s.closed or s.goawayReceived or s.goawaySent) return false;
        return true;
    }

    /// One full request/response exchange on a fresh stream. Exclusive
    /// use is the caller's contract (enforced by pool ownership).
    pub fn request(
        self: *PooledConn,
        method: []const u8,
        path: []const u8,
        extra: []const Header,
        scheme: []const u8,
        authority: []const u8,
        reqBody: ?[]const u8,
        maxBytes: usize,
    ) !Response {
        return self.client.request(method, path, extra, scheme, authority, reqBody, maxBytes);
    }

    /// Starts a streaming HTTP/2 request exchange.
    pub fn requestStreaming(
        self: *PooledConn,
        method: []const u8,
        path: []const u8,
        extra: []const Header,
        scheme: []const u8,
        authority: []const u8,
        bodySource: BodySource,
        maxBytes: usize,
    ) !Response {
        return self.client.requestStreaming(method, path, extra, scheme, authority, bodySource, maxBytes);
    }

    /// Takes ownership of a captured resumption session from the
    /// underlying TLS connection, if any (null for cleartext or when
    /// capture is disabled). Call before parking to feed the client's
    /// session cache. Caller owns the result.
    pub fn takeSession(self: *PooledConn) ?tlsSessionMod.ClientSession {
        const box = self.tlsBox orelse return null;
        return box.conn.takeCapturedSession();
    }

    /// Takes the captured TLS 1.2 session, if any.
    pub fn takeTls12Session(self: *PooledConn) ?tls12ClientMod.ClientSession {
        const box = self.tlsBox orelse return null;
        return box.conn.takeCapturedTls12Session();
    }
};

// Server: maps HTTP/2 streams onto a handler over ONE connection (h2c).

/// Validation schema for `HandlerResponse`.
const HandlerResponseSchema = z.objectOf(.{
    .status = z.withDefault(z.integer(u16, .{}), 200),
    .headers = z.withDefault(z.array(HeaderSchema, .{}), &.{}),
    .body = z.withDefault(z.string(.{}), ""),
}, .{});
/// Handler output for one request.
/// Ownership: `headers`/`body` must remain valid until the caller finishes
/// sending the response (the server loop consumes them synchronously before
/// invoking the handler again). Handlers backed by a per-request arena must
/// duplicate response data into a longer-lived allocator.
pub const HandlerResponse = HandlerResponseSchema.Value;

/// HTTP handler function type.
pub const HandlerFn = *const fn (
    ctx: ?*anyopaque,
    method: []const u8,
    path: []const u8,
    headers: []const Header,
    trailers: []const Header,
    body: []const u8,
) anyerror!HandlerResponse;

/// Optional response transformation applied after the handler returns
/// (content coding, HEAD handling, ...).
///
/// The hook may:
///   * append header fields to `extra` (the strings must stay valid
///     until the response is written, e.g. connection-lifetime arena),
///   * return a replacement body allocated with `allocator`; the
///     transport takes ownership and releases it.
pub const ResponseHook = *const fn (
    ctx: ?*anyopaque,
    allocator: Allocator,
    resp: *HandlerResponse,
    method: []const u8,
    reqHeaders: []const Header,
    extra: *std.ArrayList(Header),
) anyerror!?[]u8;

const ServerOptionsSchema = z.objectOf(.{
    .handler = typedSchema(HandlerFn),
    .handlerCtx = z.withDefault(typedSchema(?*anyopaque), null),
    .maxBodySize = z.withDefault(z.positiveInt(usize, .{}), MAX_REQUEST_BODY_SIZE),
    .decorate = z.withDefault(typedSchema(?ResponseHook), null),
}, .{});
/// HTTP/2 server handler and body limits.
pub const ServerOptions = ServerOptionsSchema.Value;

/// Per-stream server state. One entry per concurrent request.
const ServerStream = struct {
    sid: u31,
    allocator: Allocator,
    method: std.ArrayList(u8) = .empty,
    path: std.ArrayList(u8) = .empty,
    /// `:authority`, exposed to handlers as `host` when no host field
    /// was sent explicitly (RFC 9113 Section 8.3.1).
    authority: std.ArrayList(u8) = .empty,
    hdrs: std.ArrayList(Header) = .empty,
    trailers: std.ArrayList(Header) = .empty,
    body: std.ArrayList(u8) = .empty,
    /// The initial request header block was received.
    headersSeen: bool = false,
    /// The request side ended (END_STREAM).
    requestEnded: bool = false,
    /// The request body exceeded `maxBodySize`.
    tooLarge: bool = false,
    /// A response is queued (headers sent, body pending).
    responsePending: bool = false,
    /// Owned copy of the response body still to be written.
    respBody: ?[]u8 = null,
    respOffset: usize = 0,

    fn deinit(self: *ServerStream) void {
        self.method.deinit(self.allocator);
        self.path.deinit(self.allocator);
        self.authority.deinit(self.allocator);
        for (self.hdrs.items) |h| {
            self.allocator.free(h.name);
            self.allocator.free(h.value);
        }
        self.hdrs.deinit(self.allocator);
        freeHeaderValues(self.allocator, self.trailers.items);
        self.trailers.deinit(self.allocator);
        self.body.deinit(self.allocator);
        if (self.respBody) |b| self.allocator.free(b);
        self.allocator.destroy(self);
    }
};

/// Connection-wide server bookkeeping.
const ServerCtx = struct {
    allocator: Allocator,
    session: *Session,
    options: ServerOptions,
    streams: std.AutoHashMap(u31, *ServerStream),
    /// Streams whose request side completed and need a response.
    ready: std.ArrayList(u31) = .empty,
    /// FIFO round-robin queue of stream IDs with unsent response body bytes.
    pendingQueue: std.ArrayList(u31) = .empty,
    pendingHead: usize = 0,
    /// Number of streams currently waiting in `drainResponses`.
    pendingResponses: usize = 0,

    fn deinit(self: *ServerCtx) void {
        var it = self.streams.valueIterator();
        while (it.next()) |sp| sp.*.deinit();
        self.streams.deinit();
        self.ready.deinit(self.allocator);
        self.pendingQueue.deinit(self.allocator);
    }

    fn enqueuePending(self: *ServerCtx, sid: u31) !void {
        if (self.pendingHead > 0 and self.pendingHead == self.pendingQueue.items.len) {
            self.pendingQueue.clearRetainingCapacity();
            self.pendingHead = 0;
        }
        try self.pendingQueue.append(self.allocator, sid);
    }

    fn getOrCreate(self: *ServerCtx, sid: u31) !*ServerStream {
        if (self.streams.get(sid)) |st| return st;
        const st = try self.allocator.create(ServerStream);
        errdefer self.allocator.destroy(st);
        st.* = .{ .sid = sid, .allocator = self.allocator };
        try self.streams.put(sid, st);
        return st;
    }

    fn remove(self: *ServerCtx, sid: u31) void {
        if (self.streams.fetchRemove(sid)) |kv| {
            if (kv.value.responsePending and self.pendingResponses > 0) self.pendingResponses -= 1;
            kv.value.deinit();
        }
    }
};

fn svrOnHeaders(ctx: ?*anyopaque, sid: u31, flds: []hpack.HeaderField, endStream: bool) anyerror!void {
    const s: *ServerCtx = @ptrCast(@alignCast(ctx.?));
    const st = try s.getOrCreate(sid);
    if (st.headersSeen) {
        for (flds) |field| {
            if (field.name.len > 0 and field.name[0] == ':') return error.ProtocolViolation;
            try appendCopiedHeader(s.allocator, &st.trailers, field.name, field.value);
        }
        return;
    }
    st.headersSeen = true;
    for (flds) |f| {
        if (std.mem.eql(u8, f.name, ":method")) {
            try st.method.appendSlice(s.allocator, f.value);
        } else if (std.mem.eql(u8, f.name, ":path")) {
            try st.path.appendSlice(s.allocator, f.value);
        } else if (std.mem.eql(u8, f.name, ":authority")) {
            try st.authority.appendSlice(s.allocator, f.value);
        } else if (f.name.len > 0 and f.name[0] == ':') {
            // :scheme is implied by the transport.
        } else {
            try appendCopiedHeader(s.allocator, &st.hdrs, f.name, f.value);
        }
    }
    // HTTP/2 carries the request target authority in `:authority`, but
    // handlers expect HTTP/1-style `host`. Expose it only when the client
    // did not also send a regular host field.
    if (st.authority.items.len > 0) {
        var hasHost = false;
        for (st.hdrs.items) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "host")) {
                hasHost = true;
                break;
            }
        }
        if (!hasHost) try appendCopiedHeader(s.allocator, &st.hdrs, "host", st.authority.items);
    }
    if (endStream) try markReady(s, sid);
}

fn svrOnData(ctx: ?*anyopaque, sid: u31, data: []const u8) anyerror!void {
    const s: *ServerCtx = @ptrCast(@alignCast(ctx.?));
    const st = try s.getOrCreate(sid);
    if (st.tooLarge) return;
    if (data.len > s.options.maxBodySize -| st.body.items.len) {
        st.tooLarge = true;
        st.body.clearRetainingCapacity();
        return;
    }
    try st.body.appendSlice(s.allocator, data);
}

fn svrOnStreamEnd(ctx: ?*anyopaque, sid: u31) anyerror!void {
    const s: *ServerCtx = @ptrCast(@alignCast(ctx.?));
    const st = try s.getOrCreate(sid);
    st.requestEnded = true;
    try markReady(s, sid);
}

fn svrOnReset(ctx: ?*anyopaque, sid: u31, _: u32) void {
    const s: *ServerCtx = @ptrCast(@alignCast(ctx.?));
    s.remove(sid);
}

fn markReady(s: *ServerCtx, sid: u31) !void {
    const st = try s.getOrCreate(sid);
    if (!st.requestEnded) return;
    for (s.ready.items) |existing| {
        if (existing == sid) return;
    }
    try s.ready.append(s.allocator, sid);
}

/// Serves h2 requests on an established native TLS session until
/// close/GOAWAY. Same dispatch as serveConnection; only the byte mover
/// differs (TLS records instead of TCP).
pub fn serveTlsConnection(
    allocator: Allocator,
    tlsConn: *tlsServerMod.Server.Connection,
    handler: HandlerFn,
    handlerCtx: ?*anyopaque,
) !void {
    var stream = Stream{ .tlsServer = tlsConn };
    try serveStream(allocator, stream.byteStream(), .{ .handler = handler, .handlerCtx = handlerCtx }, &.{});
}

/// Serves h2c requests on an accepted socket until close/GOAWAY.
pub fn serveConnection(
    allocator: Allocator,
    sock: *tcp.Socket,
    handler: HandlerFn,
    handlerCtx: ?*anyopaque,
) !void {
    var stream = Stream{ .tcp = sock.* };
    try serveStream(allocator, stream.byteStream(), .{ .handler = handler, .handlerCtx = handlerCtx }, &.{});
}

/// Multiplexed HTTP/2 server loop over an abstract byte stream.
/// `initial` carries bytes already read from the transport (for example
/// the connection preface sniffed by the HTTP server).
pub fn serveStream(allocator: Allocator, io: ByteStream, options: ServerOptions, initial: []const u8) !void {
    var session = try Session.init(allocator, .server, .{});
    defer session.deinit();
    try session.startHandshake();
    io.writeAll(session.outbound.items) catch return error.WriteFailed;
    session.outbound.clearRetainingCapacity();

    var ctx = ServerCtx{
        .allocator = allocator,
        .session = &session,
        .options = options,
        .streams = std.AutoHashMap(u31, *ServerStream).init(allocator),
    };
    defer ctx.deinit();
    session.cbs = .{
        .ctx = &ctx,
        .onHeaders = svrOnHeaders,
        .onData = svrOnData,
        .onStreamEnd = svrOnStreamEnd,
        .onReset = svrOnReset,
    };

    if (initial.len > 0) {
        session.feed(initial) catch |err| {
            if (session.outbound.items.len > 0) {
                io.writeAll(session.outbound.items) catch {};
                session.outbound.clearRetainingCapacity();
            }
            return err;
        };
    }

    var buf: [16 * 1024]u8 = undefined;
    while (!session.closed) {
        // 1. Answer every request whose input side is complete.
        try dispatchReady(&ctx);
        // 2. Push out queued response bodies as the windows allow.
        try drainResponses(&ctx);
        // 3. Flush control frames (SETTINGS ACK, WINDOW_UPDATE, RST, ...).
        if (session.outbound.items.len > 0) {
            io.writeAll(session.outbound.items) catch return error.WriteFailed;
            session.outbound.clearRetainingCapacity();
        }
        // 4. Read more input.
        const n = io.read(&buf) catch break;
        if (n == 0) break;
        session.feed(buf[0..n]) catch |err| {
            // A protocol violation queues a GOAWAY: send it before the
            // socket goes away so the peer learns the reason.
            if (session.outbound.items.len > 0) {
                io.writeAll(session.outbound.items) catch {};
                session.outbound.clearRetainingCapacity();
            }
            return err;
        };
    }
}

/// Builds and sends the response for every completed request.
fn dispatchReady(ctx: *ServerCtx) !void {
    if (ctx.ready.items.len == 0) return;
    defer ctx.ready.clearRetainingCapacity();
    for (ctx.ready.items) |sid| {
        const st = ctx.streams.get(sid) orelse continue;
        if (st.responsePending) continue;

        var resp: HandlerResponse = undefined;
        if (st.tooLarge) {
            resp = .{ .status = 413 };
        } else {
            resp = ctx.options.handler(
                ctx.options.handlerCtx,
                st.method.items,
                st.path.items,
                st.hdrs.items,
                st.trailers.items,
                st.body.items,
            ) catch HandlerResponse{ .status = 500 };
        }

        const isHead = std.mem.eql(u8, st.method.items, "HEAD");
        const isConnect = std.mem.eql(u8, st.method.items, "CONNECT");

        var fieldsBuf: [512]u8 = undefined;
        var fieldsFb = std.heap.BufferFirstAllocator.init(&fieldsBuf, ctx.allocator);
        const fieldsAlloc = fieldsFb.allocator();
        var fields = std.ArrayList(hpack.HeaderField).empty;
        defer fields.deinit(fieldsAlloc);
        var extra = std.ArrayList(Header).empty;
        defer extra.deinit(ctx.allocator);

        var ownedBody: ?[]u8 = null;
        defer if (ownedBody) |b| ctx.allocator.free(b);
        if (ctx.options.decorate) |hook| {
            const owned = hook(ctx.options.handlerCtx, ctx.allocator, &resp, st.method.items, st.hdrs.items, &extra) catch null;
            if (owned) |b| {
                // The transport owns the replacement body until after it is sent.
                ownedBody = b;
                resp.body = b;
            }
        }

        // The decorator may change the status, so the body rules are
        // evaluated after it ran. A final response cannot be informational
        // or carry a body for 204/205/304.
        if (resp.status < 200 or resp.status > 599) resp.status = 500;
        const statusAllowsBody = resp.status != 204 and resp.status != 205 and resp.status != 304;
        // Successful CONNECT establishes a tunnel; a Content-Length on
        // that response is forbidden (RFC 9110 Section 9.3.6).
        const connectTunnel = isConnect and resp.status < 300;

        var stBuf: [8]u8 = undefined;
        const statusStr = std.fmt.bufPrint(&stBuf, "{d}", .{resp.status}) catch "500";
        try fields.append(fieldsAlloc, .{ .name = ":status", .value = statusStr });
        if (statusAllowsBody and !connectTunnel) {
            const declaredLength: usize = (if (isHead and resp.body.len == 0) declaredContentLength(resp.headers) else null) orelse resp.body.len;
            var clBuf: [20]u8 = undefined;
            const cl = clBuf[0..std.fmt.printInt(&clBuf, declaredLength, 10, .lower, .{})];
            try fields.append(fieldsAlloc, .{ .name = "content-length", .value = cl });
        }
        for (resp.headers) |h| try appendResponseHeader(fieldsAlloc, &fields, h);
        for (extra.items) |h| try appendResponseHeader(fieldsAlloc, &fields, h);

        const sendBody = statusAllowsBody and !isHead and resp.body.len > 0;
        if (!sendBody) {
            // HEAD/204/205/304: the headers carry the length, the stream
            // ends immediately and needs no body-drain bookkeeping.
            try ctx.session.sendHeaders(sid, fields.items, true);
            ctx.remove(sid);
            continue;
        }

        try ctx.session.sendHeaders(sid, fields.items, false);
        // Fair round-robin scheduling when multiple streams are active: emit
        // at most one frame quantum initially so concurrent streams share the
        // connection window evenly instead of head-of-line blocking each other.
        // Keep the full-body fast path when this is the sole active stream.
        const multiStream = ctx.ready.items.len > 1 or ctx.pendingResponses > 0;
        const maxFrame: usize = @max(@as(usize, 1), @as(usize, ctx.session.peerSettings.maxFrameSize));
        const firstSlice = if (multiStream and resp.body.len > maxFrame) resp.body[0..maxFrame] else resp.body;
        const firstFin = firstSlice.len == resp.body.len;
        const sent = try ctx.session.sendData(sid, firstSlice, firstFin);
        if (sent >= resp.body.len) {
            ctx.remove(sid);
            continue;
        }
        // The handler's buffer may be arena-backed, so copy only the unsent
        // tail before mutating pending bookkeeping or returning to the loop.
        const owned = try ctx.allocator.dupe(u8, resp.body[sent..]);
        errdefer ctx.allocator.free(owned);
        try ctx.enqueuePending(sid);
        st.respBody = owned;
        st.respOffset = 0;
        st.responsePending = true;
        ctx.pendingResponses += 1;
    }
}

/// Appends one response header, dropping the fields the server owns
/// (pseudo-headers and content-length are generated above).
fn appendResponseHeader(alloc: Allocator, fields: *std.ArrayList(hpack.HeaderField), h: Header) !void {
    if (h.name.len == 0) return;
    if (h.name[0] == ':') return;
    if (std.ascii.eqlIgnoreCase(h.name, "content-length")) return;
    if (std.ascii.eqlIgnoreCase(h.name, "connection")) return;
    if (std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) return;
    if (std.ascii.eqlIgnoreCase(h.name, "te")) return;
    if (std.ascii.eqlIgnoreCase(h.name, "keep-alive")) return;
    if (std.ascii.eqlIgnoreCase(h.name, "upgrade")) return;
    if (std.ascii.eqlIgnoreCase(h.name, "proxy-connection")) return;
    try fields.append(alloc, .{ .name = h.name, .value = h.value });
}

/// Writes queued response bodies in FIFO round-robin frame quanta,
/// respecting connection and stream flow-control windows without heap
/// allocations per loop iteration.
fn drainResponses(ctx: *ServerCtx) !void {
    if (ctx.pendingResponses == 0) return;
    const maxFrame: usize = @max(@as(usize, 1), @as(usize, ctx.session.peerSettings.maxFrameSize));
    while (ctx.pendingResponses > 0 and ctx.session.connSendWindow > 0 and ctx.pendingHead < ctx.pendingQueue.items.len) {
        const roundCount = ctx.pendingQueue.items.len - ctx.pendingHead;
        var madeProgress = false;
        var processed: usize = 0;
        while (processed < roundCount and ctx.session.connSendWindow > 0 and ctx.pendingHead < ctx.pendingQueue.items.len) : (processed += 1) {
            const sid = ctx.pendingQueue.items[ctx.pendingHead];
            ctx.pendingHead += 1;
            const st = ctx.streams.get(sid) orelse continue;
            if (!st.responsePending) continue;
            const body = st.respBody orelse continue;
            if (st.respOffset >= body.len) {
                ctx.allocator.free(body);
                st.respBody = null;
                ctx.remove(sid);
                madeProgress = true;
                continue;
            }
            const rem = body.len - st.respOffset;
            const take = @min(rem, maxFrame);
            const isFin = take == rem;
            const n = try ctx.session.sendData(sid, body[st.respOffset .. st.respOffset + take], isFin);
            st.respOffset += n;
            if (n > 0) madeProgress = true;
            if (st.respOffset >= body.len) {
                ctx.allocator.free(body);
                st.respBody = null;
                ctx.remove(sid);
            } else {
                try ctx.enqueuePending(sid);
            }
        }
        if (!madeProgress) break;
    }
    if (ctx.pendingHead == ctx.pendingQueue.items.len) {
        ctx.pendingQueue.clearRetainingCapacity();
        ctx.pendingHead = 0;
    } else if (ctx.pendingHead >= 64 and ctx.pendingHead * 2 >= ctx.pendingQueue.items.len) {
        const live = ctx.pendingQueue.items.len - ctx.pendingHead;
        std.mem.copyForwards(u31, ctx.pendingQueue.items[0..live], ctx.pendingQueue.items[ctx.pendingHead..]);
        ctx.pendingQueue.items.len = live;
        ctx.pendingHead = 0;
    }
}

// Tests: real client <-> server over loopback TCP

test "http2 client and server exchange over real tcp (h2c)" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, headers: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/h2")) {
                // `:authority` is surfaced as `host` for HTTP/1-style
                // handlers.
                for (headers) |h| {
                    if (std.ascii.eqlIgnoreCase(h.name, "host") and std.mem.eql(u8, h.value, "localhost")) {
                        return .{ .status = 200, .body = "hello-h2" };
                    }
                }
                return .{ .status = 400, .body = "missing-host" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);

    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const r = try hc.request("GET", "/h2", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    defer r.deinit();

    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqualStrings("hello-h2", r.body);

    // A body-less request may explicitly declare content-length 0, but a
    // non-zero declaration without a body is rejected before the wire.
    const cl0 = [_]Header{.{ .name = "content-length", .value = "0" }};
    const rcl = try hc.request("GET", "/h2", cl0[0..], "http", "localhost", null, maxResponseBodySize);
    defer rcl.deinit();
    try std.testing.expectEqual(@as(u16, 200), rcl.status);
    const cl5 = [_]Header{.{ .name = "content-length", .value = "5" }};
    try std.testing.expectError(Error.ProtocolViolation, hc.request("GET", "/h2", cl5[0..], "http", "localhost", null, maxResponseBodySize));

    // Second request on the SAME connection proves multiplexing-ready reuse.
    const r404 = try hc.request("GET", "/missing", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    defer r404.deinit();
    try std.testing.expectEqual(@as(u16, 404), r404.status);
}

test "http2 client and server exchange with request body (POST)" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const Header, _: []const Header, reqBody: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, path, "/echo")) {
                return .{ .status = 200, .body = reqBody };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);

    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const payload = "Hello HTTP/2 request payload body!";
    const r = try hc.request("POST", "/echo", &[_]Header{}, "http", "localhost", payload, maxResponseBodySize);
    defer r.deinit();

    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqualStrings(payload, r.body);
}

test "http2 over native tls loopback negotiates h2 via alpn" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const certPem = @embedFile("../tls/testdata/localhostCert.pem");
    const keyPem = @embedFile("../tls/testdata/localhostKey.pem");

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, path, "/h2s")) {
                return .{ .status = 200, .body = "hello-h2-tls" };
            }
            return .{ .status = 404, .body = "nope" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io2: std.Io, out: *?anyerror) void {
            var conn = lst.accept(io2) catch {
                out.* = error.AcceptFailed;
                return;
            };
            defer conn.close();
            var srv = tlsServerMod.Server.init(std.heap.page_allocator, io2, .{
                .certificatePem = certPem,
                .privateKeyPem = keyPem,
            }) catch |e| {
                out.* = e;
                return;
            };
            defer srv.deinit();
            var tlsConn = srv.accept(&conn) catch |e| {
                out.* = e;
                return;
            };
            defer tlsConn.deinit();
            if (tlsConn.alpn != .h2) {
                out.* = error.AlpnMismatch;
                return;
            }
            serveTlsConnection(std.heap.page_allocator, &tlsConn, H.handle, null) catch |e| {
                out.* = e;
                return;
            };
            out.* = null;
        }
    };
    var result: ?anyerror = error.NotRun;
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io, &result }) catch |err| return err;

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    errdefer sock.close();
    var tlsCli = try tlsClientMod.Client.init(a, ctx.io, .{});
    defer tlsCli.deinit();
    var tlsConn = try tlsCli.connect(&sock, "127.0.0.1", .{
        .verify = .caBundle,
        .caPem = certPem,
        .alpn = &.{.h2},
    });
    {
        // The TLS connection borrows the socket; the block scope ends the
        // session (and closes the socket) before joining below, so the
        // serve loop observes EOF and exits instead of deadlocking.
        var hc = try Client.connectTls(a, &tlsConn);
        defer hc.deinit();

        const negotiated = tlsConn.alpn() orelse return error.AlpnMissing;
        try std.testing.expect(negotiated == .h2);
        const r = try hc.request("GET", "/h2s", &[_]Header{}, "https", "127.0.0.1", null, maxResponseBodySize);
        defer r.deinit();
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expectEqualStrings("hello-h2-tls", r.body);
    }

    thread.join();
    try std.testing.expect(result == null);
}

test "two requests are multiplexed over one connection" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, path: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (!std.mem.eql(u8, method, "GET")) return .{ .status = 405 };
            if (std.mem.eql(u8, path, "/slow")) return .{ .status = 200, .body = "slow-response" };
            if (std.mem.eql(u8, path, "/fast")) return .{ .status = 200, .body = "fast-response" };
            return .{ .status = 404 };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    // Both requests are in flight before either response is read.
    const slow = try hc.beginRequest("GET", "/slow", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    const fast = try hc.beginRequest("GET", "/fast", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    try std.testing.expect(slow != fast);

    const r1 = try hc.awaitResponse(slow);
    defer r1.deinit();
    const r2 = try hc.awaitResponse(fast);
    defer r2.deinit();

    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("slow-response", r1.body);
    try std.testing.expectEqual(@as(u16, 200), r2.status);
    try std.testing.expectEqualStrings("fast-response", r2.body);
}

test "streaming request drops its stream when the body producer fails" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, _: []const u8, _: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            return .{ .status = 200 };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    var producerState: u8 = 0;
    const source = BodySource{
        .ptr = &producerState,
        .readFn = struct {
            fn read(_: *anyopaque, _: []u8) anyerror!usize {
                return error.TestProducerFailed;
            }
        }.read,
    };
    try std.testing.expectError(error.ProtocolViolation, hc.requestStreaming(
        "POST",
        "/upload",
        &.{},
        "http",
        "localhost",
        source,
        maxResponseBodySize,
    ));
    try std.testing.expectEqual(@as(usize, 0), hc.pending.count());
}

test "a response larger than the flow-control window is delivered completely" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const payload_len = 200 * 1024;
    // The response body must stay valid until the transport copied it,
    // so it lives in a static buffer.
    const H = struct {
        var body: [payload_len]u8 = undefined;
        fn handle(_: ?*anyopaque, _: []const u8, _: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            // A body larger than the 65535-byte window: the server has to
            // wait for WINDOW_UPDATE frames.
            @memset(&body, 'z');
            return .{ .status = 200, .body = &body };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const r = try hc.request("GET", "/big", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    defer r.deinit();
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqual(@as(usize, payload_len), r.body.len);
    for (r.body) |c| try std.testing.expectEqual(@as(u8, 'z'), c);
}

test "an empty response body ends the stream" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, _: []const u8, path: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, path, "/empty")) return .{ .status = 204 };
            return .{ .status = 200, .body = "x" };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const r = try hc.request("GET", "/empty", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    defer r.deinit();
    try std.testing.expectEqual(@as(u16, 204), r.status);
    try std.testing.expectEqual(@as(usize, 0), r.body.len);
}

test "a HEAD request returns the headers without a body" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, _: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, method, "HEAD")) return .{ .status = 200, .body = "0123456789" };
            return .{ .status = 405 };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const r = try hc.request("HEAD", "/doc", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    defer r.deinit();
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqual(@as(usize, 0), r.body.len);
    var sawLength = false;
    for (r.headers) |h| {
        if (std.mem.eql(u8, h.name, "content-length")) {
            sawLength = true;
            try std.testing.expectEqualStrings("10", h.value);
        }
    }
    try std.testing.expect(sawLength);
}

test "a lowercase head method is not treated as HEAD" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, _: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, method, "head")) return .{ .status = 200, .body = "lowercase-body" };
            return .{ .status = 405 };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const r = try hc.request("head", "/doc", &[_]Header{}, "http", "localhost", null, maxResponseBodySize);
    defer r.deinit();
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqualStrings("lowercase-body", r.body);
}

test "a 2xx CONNECT response is tunneled without content-length" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, method: []const u8, _: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            if (std.mem.eql(u8, method, "CONNECT")) return .{ .status = 200, .body = "tunnel-data" };
            return .{ .status = 405 };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const r = try hc.request("CONNECT", "/", &[_]Header{}, "http", "localhost:443", null, maxResponseBodySize);
    defer r.deinit();
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqualStrings("tunnel-data", r.body);
    for (r.headers) |h| {
        try std.testing.expect(!std.mem.eql(u8, h.name, "content-length"));
    }
}

test "a request body larger than the flow-control window is sent completely" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    var l = tcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const port = l.localPort();

    const H = struct {
        fn handle(_: ?*anyopaque, _: []const u8, _: []const u8, _: []const Header, _: []const Header, body: []const u8) anyerror!HandlerResponse {
            return .{ .status = 200, .body = body };
        }
    };
    const Acceptor = struct {
        fn run(lst: *tcp.Listener, io: std.Io) void {
            var conn = lst.accept(io) catch return;
            defer conn.close();
            serveConnection(std.heap.page_allocator, &conn, H.handle, null) catch {};
        }
    };
    const thread = std.Thread.spawn(.{}, Acceptor.run, .{ &l, ctx.io }) catch |err| return err;
    defer thread.join();

    var sock = try tcp.connect(ctx.io, "127.0.0.1", port);
    var hc = Client.connect(a, sock) catch |err| {
        sock.close();
        return err;
    };
    defer hc.deinit();

    const payload = try a.alloc(u8, 150 * 1024);
    defer a.free(payload);
    @memset(payload, 'q');

    const r = try hc.request("POST", "/echo", &[_]Header{}, "http", "localhost", payload, maxResponseBodySize);
    defer r.deinit();
    try std.testing.expectEqual(@as(usize, payload.len), r.body.len);
    for (r.body) |c| try std.testing.expectEqual(@as(u8, 'q'), c);
}

test "response trailers remain separate from response headers" {
    const a = std.testing.allocator;
    const st = try a.create(RequestState);
    st.* = .{ .sid = 1, .allocator = a, .maxBytes = 1024 };
    defer st.deinit();

    var informational = [_]hpack.HeaderField{.{ .name = ":status", .value = "103" }};
    try st.onHeaders(&informational, false);
    try std.testing.expect(!st.headersSeen);

    var final = [_]hpack.HeaderField{
        .{ .name = ":status", .value = "200" },
        .{ .name = "content-encoding", .value = "gzip" },
    };
    try st.onHeaders(&final, false);
    try std.testing.expectEqual(@as(u16, 200), st.status);
    try std.testing.expectEqual(@as(usize, 1), st.headers.items.len);

    var trailers = [_]hpack.HeaderField{.{ .name = "x-checksum", .value = "abc" }};
    try st.onHeaders(&trailers, true);
    try std.testing.expect(st.done);
    try std.testing.expectEqual(@as(usize, 1), st.headers.items.len);
    try std.testing.expectEqualStrings("gzip", st.headers.items[0].value);
    try std.testing.expectEqual(@as(usize, 1), st.trailers.items.len);
    try std.testing.expectEqualStrings("x-checksum", st.trailers.items[0].name);
    try std.testing.expectEqualStrings("abc", st.trailers.items[0].value);
}

test "HTTP/2 server retains request trailers independently" {
    const a = std.testing.allocator;
    var session: Session = undefined;
    var server = ServerCtx{
        .allocator = a,
        .session = &session,
        .options = .{ .handler = undefined },
        .streams = std.AutoHashMap(u31, *ServerStream).init(a),
    };
    defer server.deinit();

    var headers = [_]hpack.HeaderField{
        .{ .name = ":method", .value = "POST" },
        .{ .name = ":path", .value = "/upload" },
        .{ .name = "content-type", .value = "application/octet-stream" },
    };
    try svrOnHeaders(&server, 1, &headers, false);
    var trailers = [_]hpack.HeaderField{.{ .name = "x-checksum", .value = "abc" }};
    try svrOnHeaders(&server, 1, &trailers, true);

    const stream = server.streams.get(1) orelse return error.MissingStream;
    try std.testing.expectEqual(@as(usize, 1), stream.hdrs.items.len);
    try std.testing.expectEqual(@as(usize, 1), stream.trailers.items.len);
    try std.testing.expectEqualStrings("content-type", stream.hdrs.items[0].name);
    try std.testing.expectEqualStrings("x-checksum", stream.trailers.items[0].name);
}

test "HTTP/2 decorate replacement body stays alive until DATA frames are emitted" {
    const a = std.testing.allocator;
    const expected = "decorated-body-must-survive-until-send";
    const Mock = struct {
        fn handle(_: ?*anyopaque, _: []const u8, _: []const u8, _: []const Header, _: []const Header, _: []const u8) anyerror!HandlerResponse {
            return .{ .status = 200, .body = "original" };
        }
        fn decorate(_: ?*anyopaque, alloc: Allocator, _: *HandlerResponse, _: []const u8, _: []const Header, _: *std.ArrayList(Header)) anyerror!?[]u8 {
            return try alloc.dupe(u8, expected);
        }
    };

    var session = try Session.init(a, .server, .{});
    defer session.deinit();
    try session.startHandshake();
    session.outbound.clearRetainingCapacity();

    var server = ServerCtx{
        .allocator = a,
        .session = &session,
        .options = .{ .handler = Mock.handle, .decorate = Mock.decorate },
        .streams = std.AutoHashMap(u31, *ServerStream).init(a),
    };
    defer server.deinit();

    // Feed a minimal client connection preface + empty SETTINGS + GET /test HEADERS (END_STREAM|END_HEADERS).
    var clientSess = try Session.init(a, .client, .{});
    defer clientSess.deinit();
    try clientSess.startHandshake();
    var reqHdrs = [_]hpack.HeaderField{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/test" },
    };
    try clientSess.sendHeaders(1, &reqHdrs, true);

    session.cbs = .{
        .ctx = &server,
        .onHeaders = svrOnHeaders,
        .onData = svrOnData,
        .onStreamEnd = svrOnStreamEnd,
        .onReset = svrOnReset,
    };
    try session.feed(clientSess.outbound.items);
    try dispatchReady(&server);
    try drainResponses(&server);
    try std.testing.expect(std.mem.indexOf(u8, session.outbound.items, expected) != null);
}
