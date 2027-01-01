//! HTTP/3 client transport over live QUIC (RFC 9114).
//!
//! Runs request/response exchanges over an established QUIC connection.
//! All inbound stream bytes are routed through
//! `connection.Connection`, so control/QPACK streams, SETTINGS,
//! multi-section responses, trailers, and QPACK blocking are handled by
//! the same state machine the server uses.
//!
//! Scope (documented, not hidden):
//!   * Connection pooling is provided via `PooledConn` and `client.pool`
//!     (`acquireH3`/`releaseH3`), reusing live QUIC connections across
//!     requests.
//!   * Streaming request uploads are supported via `startRequestStreaming`
//!     and `requestStreaming` with flow control, backpressure, and trailers.
//!   * A GOAWAY before opening a stream fails new requests. A GOAWAY that
//!     arrives after streams are open marks every exchange above its
//!     last-stream identifier as rejected; it is never retried on a new
//!     connection implicitly.
//!
//! Pumping: `request` drives our endpoint and, when `peer` is set, an
//! in-process peer endpoint too (loopback tests/examples). Against an
//! external server `peer` is null and only our socket is pumped.

const std = @import("std");
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

const Allocator = std.mem.Allocator;
const quicConn = @import("../quic/connection.zig");
const quicEp = @import("../quic/transport.zig");
const quicHs = @import("../quic/handshake.zig");
const h3conn = @import("connection.zig");
const h3qpack = @import("qpack.zig");
const h3frame = @import("frame.zig");
const clockMod = @import("../../common/root.zig").clock;
const transportTls = @import("../tls/root.zig").transport;
const tlsSession = @import("../tls/root.zig").session;
const bodySourceMod = @import("../../common/http/root.zig").bodySource;
const semanticsMod = @import("../http1/common/semantics.zig");
const headersMod = @import("../../common/http/root.zig").headers;
pub const BodySource = bodySourceMod.BodySource;
pub const SliceReader = bodySourceMod.SliceReader;
pub const CallbackReader = bodySourceMod.CallbackReader;

/// HTTP/3 transport errors.
pub const Error = error{
    HandshakeFailed,
    AlpnMismatch,
    TlsCertificateNotVerified,
    TlsHandshakeFailed,
    Timeout,
    TruncatedResponse,
    ResponseTooLarge,
    ProtocolViolation,
    OutOfMemory,
};

pub const Header = headersMod.Header;

/// Represents HTTP/3 Response.
pub const H3Response = struct {
    status: u16,
    headers: []Header,
    trailers: []Header,
    body: []u8,
    allocator: Allocator,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *H3Response) void {
        freeHeaders(self.allocator, self.headers);
        freeHeaders(self.allocator, self.trailers);
        self.allocator.free(self.body);
    }
};

fn freeHeaders(allocator: Allocator, headers: []Header) void {
    for (headers) |h| {
        allocator.free(h.name);
        allocator.free(h.value);
    }
    allocator.free(headers);
}

/// Streaming response sink for HTTP/3 requests. When attached to a request,
/// response headers, chunks, trailers, and informational responses are delivered
/// incrementally without buffering the body in memory.
pub const ResponseSink = struct {
    ctx: ?*anyopaque = null,
    onInformational: ?*const fn (ctx: ?*anyopaque, sid: u64, status: u16, fields: []const h3qpack.FieldLine) void = null,
    onHeaders: ?*const fn (ctx: ?*anyopaque, sid: u64, status: u16, fields: []const h3qpack.FieldLine) anyerror!void = null,
    onData: ?*const fn (ctx: ?*anyopaque, sid: u64, data: []const u8) anyerror!void = null,
    onTrailers: ?*const fn (ctx: ?*anyopaque, sid: u64, fields: []const h3qpack.FieldLine) anyerror!void = null,
    onComplete: ?*const fn (ctx: ?*anyopaque, sid: u64) void = null,
};

/// Accumulates one response stream's events. Field strings and body
/// bytes are copied because the H3 callback slices are borrowed.
const RespState = struct {
    sid: u64 = std.math.maxInt(u64),
    status: u16 = 0,
    headers: std.ArrayList(Header) = .empty,
    trailers: std.ArrayList(Header) = .empty,
    body: std.ArrayList(u8) = .empty,
    headerBytes: usize = 0,
    /// Maximum bytes. Defaults to `64 * 1024 * 1024`.
    maxBytes: usize = 64 * 1024 * 1024,
    /// Maximum header. Defaults to `1024 * 1024`.
    maxHeader: usize = 1024 * 1024,
    done: bool = false,
    failed: bool = false,
    overflow: bool = false,
    oom: bool = false,
    resetCode: ?u64 = null,
    /// Optional HTTP/3 Error. Defaults to `null`.
    h3Error: ?h3frame.H3Error = null,
    goawayRejected: bool = false,
    /// Optional incremental sink; when set, body bytes bypass `body`.
    sink: ?ResponseSink = null,
    /// Error returned by a streaming sink callback (triggers cancellation).
    sinkError: ?anyerror = null,

    fn deinit(self: *RespState, allocator: Allocator) void {
        for (self.headers.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        self.headers.deinit(allocator);
        for (self.trailers.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        self.trailers.deinit(allocator);
        self.body.deinit(allocator);
    }
};
/// HTTP/3 client over an established QUIC connection.
pub const Client = struct {
    allocator: Allocator,
    ep: *quicEp.Endpoint,
    /// HTTP/3.
    h3: h3conn.Connection,
    controlDone: bool = false,
    /// Responses keyed by stream ID.
    responses: std.AutoHashMap(u64, RespState),
    /// Maximum bytes. Defaults to `64 * 1024 * 1024`.
    maxBytes: usize = 64 * 1024 * 1024,
    /// Maximum header. Defaults to `1024 * 1024`.
    maxHeader: usize = 1024 * 1024,
    ioError: ?anyerror = null,
    /// Optional callback invoked when a 1xx informational response arrives.
    onInformational: ?*const fn (ctx: ?*anyopaque, sid: u64, status: u16, fields: []const h3qpack.FieldLine) void = null,
    /// Opaque context pointer passed to `onInformational`.
    informationalCtx: ?*anyopaque = null,

    /// Creates a new `Client` from `ep`.
    pub fn init(allocator: Allocator, ep: *quicEp.Endpoint) Client {
        return .{
            .allocator = allocator,
            .ep = ep,
            .h3 = h3conn.Connection.init(allocator, .{ .role = .client }),
            .responses = std.AutoHashMap(u64, RespState).init(allocator),
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Client) void {
        var it = self.responses.valueIterator();
        while (it.next()) |r| r.deinit(self.allocator);
        self.responses.deinit();
        self.h3.deinit();
    }

    /// Connects HTTP/3 client callbacks to the QUIC connection.
    pub fn wireCallbacks(self: *Client) void {
        self.h3.cbs = .{
            .ctx = self,
            .onHeaders = onHeaders,
            .onData = onData,
            .onTrailers = onTrailers,
            .onMessageEnd = onMessageEnd,
            .onStreamReset = onQuicReset,
            .onH3Error = onH3Error,
            .onGoaway = onGoaway,
        };
        self.ep.conn.cbs = .{
            .ctx = self,
            .onStreamData = onQuicStream,
            .onStreamReset = onQuicReset,
        };
    }

    fn onQuicStream(ctx: ?*anyopaque, sid: u64, data: []const u8, fin: bool) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        self.h3.feedQuic(sid, data, fin) catch {
            if (self.h3.takeStreamError()) |se| self.failStream(se.sid, se.code);
            if (self.h3.fatalError != null) self.ioError = error.ProtocolViolation;
            return;
        };
        if (self.h3.takeStreamError()) |se| self.failStream(se.sid, se.code);
        // Encoder-stream inserts may have unblocked request sections.
        self.h3.retryBlockedStreams();
        if (self.h3.fatalError != null) self.ioError = error.ProtocolViolation;
    }

    fn failStream(self: *Client, sid: u64, code: h3frame.H3Error) void {
        if (self.responses.getPtr(sid)) |r| {
            r.failed = true;
            r.h3Error = code;
        }
    }

    fn onQuicReset(ctx: ?*anyopaque, sid: u64, code: u64) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        self.h3.onQuicReset(sid, code);
        if (self.responses.getPtr(sid)) |r| {
            r.failed = true;
            r.resetCode = code;
        }
    }

    fn onHeaders(ctx: ?*anyopaque, sid: u64, fields: []const h3qpack.FieldLine, interim: bool) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const r = self.responses.getPtr(sid) orelse return;
        if (r.failed) return;
        if (interim) {
            var infoStatus: u16 = 0;
            for (fields) |f| {
                if (std.mem.eql(u8, f.name, ":status")) {
                    infoStatus = std.fmt.parseInt(u16, f.value, 10) catch 0;
                    break;
                }
            }
            if (infoStatus >= 100 and infoStatus < 200) {
                if (r.sink) |s| {
                    if (s.onInformational) |cb| cb(s.ctx, sid, infoStatus, fields);
                }
                if (self.onInformational) |cb| cb(self.informationalCtx, sid, infoStatus, fields);
            }
            return;
        }

        var status: ?[]const u8 = null;
        for (fields) |f| {
            if (std.mem.eql(u8, f.name, ":status")) status = f.value;
        }
        const raw = status orelse {
            r.failed = true;
            return;
        };
        r.status = std.fmt.parseInt(u16, raw, 10) catch {
            r.failed = true;
            return;
        };
        if (r.sink) |s| {
            if (s.onHeaders) |cb| {
                cb(s.ctx, sid, r.status, fields) catch |err| {
                    r.failed = true;
                    r.sinkError = err;
                };
            }
            return;
        }
        self.copyFields(r, &r.headers, fields);
    }

    fn onData(ctx: ?*anyopaque, sid: u64, data: []const u8) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const r = self.responses.getPtr(sid) orelse return;
        if (r.failed) return;
        if (r.sink) |s| {
            if (s.onData) |cb| {
                cb(s.ctx, sid, data) catch |err| {
                    r.failed = true;
                    r.sinkError = err;
                };
            }
            return;
        }
        if (data.len > r.maxBytes -| r.body.items.len) {
            r.overflow = true;
            return;
        }
        r.body.appendSlice(self.allocator, data) catch {
            r.oom = true;
        };
    }

    fn onTrailers(ctx: ?*anyopaque, sid: u64, fields: []const h3qpack.FieldLine) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const r = self.responses.getPtr(sid) orelse return;
        if (r.failed) return;
        if (r.sink) |s| {
            if (s.onTrailers) |cb| {
                cb(s.ctx, sid, fields) catch |err| {
                    r.failed = true;
                    r.sinkError = err;
                };
            }
            return;
        }
        self.copyFields(r, &r.trailers, fields);
    }

    fn onMessageEnd(ctx: ?*anyopaque, sid: u64) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const r = self.responses.getPtr(sid) orelse return;
        r.done = true;
        if (r.sink) |s| {
            if (s.onComplete) |cb| cb(s.ctx, sid);
        }
    }

    fn onH3Error(ctx: ?*anyopaque, sid: u64, code: h3frame.H3Error) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        const r = self.responses.getPtr(sid) orelse return;
        r.failed = true;
        r.h3Error = code;
    }

    fn onGoaway(ctx: ?*anyopaque, lastSid: u64) void {
        const self: *Client = @ptrCast(@alignCast(ctx.?));
        var it = self.responses.valueIterator();
        while (it.next()) |r| {
            if (r.sid <= lastSid or r.done) continue;
            r.failed = true;
            r.goawayRejected = true;
        }
    }
    fn copyFields(self: *Client, r: *RespState, list: *std.ArrayList(Header), fields: []const h3qpack.FieldLine) void {
        for (fields) |f| {
            if (f.name.len > 0 and f.name[0] == ':') continue;
            r.headerBytes +|= f.name.len +| f.value.len;
            if (r.headerBytes > r.maxHeader) {
                r.overflow = true;
                return;
            }
            const name = self.allocator.dupe(u8, f.name) catch {
                r.oom = true;
                return;
            };
            const value = self.allocator.dupe(u8, f.value) catch {
                self.allocator.free(name);
                r.oom = true;
                return;
            };
            list.append(self.allocator, .{ .name = name, .value = value }) catch {
                self.allocator.free(name);
                self.allocator.free(value);
                r.oom = true;
                return;
            };
        }
    }

    /// Sends our control + QPACK unidirectional streams (once per conn).
    fn setupStreams(self: *Client, nowMs: u64) !void {
        if (self.controlDone) return;
        self.wireCallbacks();
        try self.h3.sendControl(self.ep.conn, nowMs);
        try self.h3.sendQpackPrefixes(self.ep.conn, nowMs);
        self.controlDone = true;
    }

    fn pumpQpack(self: *Client, nowMs: u64) !void {
        try self.h3.pumpQpack(self.ep.conn, nowMs);
    }

    fn sendStreamCheckedWithPump(
        self: *Client,
        sid: u64,
        offset: *u64,
        bytes: []const u8,
        fin: bool,
        pump: ?*quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
    ) !void {
        const conn = self.ep.conn;
        const startMs: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));

        if (bytes.len == 0) {
            while (true) {
                const nowMs: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));
                if (nowMs -| startMs > deadlineMs) return error.Timeout;
                conn.sendStreamChecked(sid, offset.*, "", fin, nowMs) catch |e| switch (e) {
                    error.SendBlocked => {
                        _ = try self.ep.flush(dest);
                        if (pump) |p| {
                            try quicHs.feedPumped(.{ .ep = self.ep, .pump = p, .dest = dest, .quantumMs = 50, .nowMs = nowMs });
                            try self.pumpQpack(nowMs);
                        } else {
                            return error.SendBlocked;
                        }
                        continue;
                    },
                    else => return e,
                };
                _ = try self.ep.flush(dest);
                return;
            }
        }

        var cursor: usize = 0;
        while (cursor < bytes.len) {
            const nowMs: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));
            if (nowMs -| startMs > deadlineMs) return error.Timeout;

            const streamLim = conn.maxStreamData.get(sid) orelse conn.initialSendWindowForStream(sid);
            const streamAvail = if (streamLim > offset.*) streamLim - offset.* else 0;
            const connAvail = if (conn.maxDataRemote > conn.dataSent) conn.maxDataRemote - conn.dataSent else 0;
            const ccLimit = conn.cc.bytesInFlightLimit();
            const ccAvail = if (ccLimit > conn.bytesInFlight + 128) ccLimit - (conn.bytesInFlight + 128) else 0;
            const credit = @min(streamAvail, @min(connAvail, ccAvail));

            if (credit == 0) {
                _ = try self.ep.flush(dest);
                if (pump) |p| {
                    try quicHs.feedPumped(.{ .ep = self.ep, .pump = p, .dest = dest, .quantumMs = 50, .nowMs = nowMs });
                    try self.pumpQpack(nowMs);
                    if (conn.state == .closed or conn.state == .draining) return error.ConnectionClosed;
                    continue;
                } else {
                    return error.SendBlocked;
                }
            }

            const toSend = @min(bytes.len - cursor, @min(credit, 1200));
            const chunk = bytes[cursor .. cursor + toSend];
            const isLastChunk = (cursor + toSend == bytes.len) and fin;

            conn.sendStreamChecked(sid, offset.*, chunk, isLastChunk, nowMs) catch |e| switch (e) {
                error.SendBlocked => {
                    _ = try self.ep.flush(dest);
                    if (pump) |p| {
                        try quicHs.feedPumped(.{ .ep = self.ep, .pump = p, .dest = dest, .quantumMs = 50, .nowMs = nowMs });
                        try self.pumpQpack(nowMs);
                        if (conn.state == .closed or conn.state == .draining) return error.ConnectionClosed;
                        continue;
                    } else {
                        return error.SendBlocked;
                    }
                },
                else => return e,
            };

            offset.* += toSend;
            cursor += toSend;
            _ = try self.ep.flush(dest);
        }
    }

    /// Starts one request/response exchange with streaming body upload support
    /// over live QUIC, respecting flow control, backpressure, Content-Length, and trailers.
    pub fn startRequestStreaming(
        self: *Client,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        bodySource: ?BodySource,
        pump: ?*quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
        maxBytes: usize,
    ) !u64 {
        return self.startRequestStreamingInner(method, scheme, authority, path, extra, bodySource, null, pump, dest, deadlineMs, maxBytes);
    }

    fn startRequestStreamingInner(
        self: *Client,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        bodySource: ?BodySource,
        sink: ?ResponseSink,
        pump: ?*quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
        maxBytes: usize,
    ) !u64 {
        const a = self.allocator;
        if (self.responses.count() == 0) self.ioError = null;

        if (std.mem.eql(u8, method, "CONNECT") and bodySource != null and (bodySource.?.contentLength == null or bodySource.?.contentLength.? != 0)) {
            return error.ProtocolViolation;
        }

        self.ep.conn.cbs = .{
            .ctx = self,
            .onStreamData = onQuicStream,
            .onStreamReset = onQuicReset,
        };

        const now0: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));
        try self.setupStreams(now0);
        _ = try self.ep.flush(dest);

        const sid = try self.h3.openRequestStream();
        errdefer self.cancelRequest(sid, dest);
        try self.responses.put(sid, .{
            .sid = sid,
            .sink = sink,
            .maxBytes = @min(maxBytes, 64 * 1024 * 1024),
            .maxHeader = self.maxHeader,
        });

        var qextra = std.ArrayList(h3qpack.FieldLine).empty;
        defer {
            for (qextra.items) |f| a.free(f.name);
            qextra.deinit(a);
        }

        const bodyLen: ?u64 = if (bodySource) |bs| bs.contentLength else null;
        for (extra) |h| {
            if (h.name.len == 0 or h.name[0] == ':') continue;
            if (std.ascii.eqlIgnoreCase(h.name, "connection") or
                std.ascii.eqlIgnoreCase(h.name, "keep-alive") or
                std.ascii.eqlIgnoreCase(h.name, "proxy-connection") or
                std.ascii.eqlIgnoreCase(h.name, "transfer-encoding") or
                std.ascii.eqlIgnoreCase(h.name, "upgrade"))
            {
                continue;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "te") and
                !std.ascii.eqlIgnoreCase(h.value, "trailers"))
            {
                continue;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
                const declared = std.fmt.parseInt(u64, h.value, 10) catch return error.ProtocolViolation;
                if (bodyLen) |actual| {
                    if (declared != actual) return error.ProtocolViolation;
                } else if (declared != 0) {
                    return error.ProtocolViolation;
                }
                continue;
            }
            const lower = try std.ascii.allocLowerString(a, h.name);
            errdefer a.free(lower);
            try qextra.append(a, .{ .name = lower, .value = h.value });
        }
        if (bodyLen) |n| {
            var clBuf: [20]u8 = undefined;
            const cl = clBuf[0..std.fmt.printInt(&clBuf, n, 10, .lower, .{})];
            const name = try a.dupe(u8, "content-length");
            errdefer a.free(name);
            try qextra.append(a, .{ .name = name, .value = cl });
        }
        var rs = self.h3.createRequestStream(sid);
        if (std.mem.eql(u8, method, "HEAD")) self.h3.markRequestHead(sid);
        if (std.mem.eql(u8, method, "CONNECT")) self.h3.markRequestConnect(sid);
        const head = try rs.buildRequestHeaders(method, scheme, authority, path, qextra.items);
        defer a.free(head);

        try self.pumpQpack(now0);
        _ = try self.ep.flush(dest);

        var streamOff: u64 = 0;
        if (bodySource == null) {
            try self.sendStreamCheckedWithPump(sid, &streamOff, head, true, pump, dest, deadlineMs);
        } else {
            var bs = bodySource.?;
            const hasKnownZeroLen = bs.contentLength != null and bs.contentLength.? == 0;

            if (hasKnownZeroLen) {
                // A declared zero length is still a contract to verify. Do
                // not silently discard bytes from a faulty or adversarial
                // source just because this path can send HEADERS immediately.
                var probe: [1]u8 = undefined;
                const produced = bs.read(&probe) catch |e| return e;
                if (produced != 0) return error.ProtocolViolation;
                const rawTrailers = try bs.getTrailers(a);
                defer if (rawTrailers) |t| a.free(t);
                if (rawTrailers != null and rawTrailers.?.len > 0) {
                    try self.sendStreamCheckedWithPump(sid, &streamOff, head, false, pump, dest, deadlineMs);
                    var qtrailers = std.ArrayList(h3qpack.FieldLine).empty;
                    defer {
                        for (qtrailers.items) |f| a.free(f.name);
                        qtrailers.deinit(a);
                    }
                    for (rawTrailers.?) |th| {
                        if (!semanticsMod.trailerAllowed(th.name)) return error.ProtocolViolation;
                        const lower = try a.alloc(u8, th.name.len);
                        errdefer a.free(lower);
                        for (th.name, 0..) |c, i| lower[i] = std.ascii.toLower(c);
                        try qtrailers.append(a, .{ .name = lower, .value = th.value });
                    }
                    if (qtrailers.items.len > 0) {
                        const thead = try rs.buildTrailers(qtrailers.items);
                        defer a.free(thead);
                        try self.pumpQpack(now0);
                        try self.sendStreamCheckedWithPump(sid, &streamOff, thead, true, pump, dest, deadlineMs);
                    } else {
                        try self.sendStreamCheckedWithPump(sid, &streamOff, "", true, pump, dest, deadlineMs);
                    }
                } else {
                    try self.sendStreamCheckedWithPump(sid, &streamOff, head, true, pump, dest, deadlineMs);
                }
            } else {
                try self.sendStreamCheckedWithPump(sid, &streamOff, head, false, pump, dest, deadlineMs);

                var readBuf: [16 * 1024]u8 = undefined;
                var totalProduced: u64 = 0;

                while (true) {
                    const nRead = bs.read(&readBuf) catch |e| return e;
                    if (nRead > readBuf.len) return error.ProtocolViolation;
                    if (nRead > 0) {
                        const nextTotal = std.math.add(u64, totalProduced, nRead) catch return error.ProtocolViolation;
                        if (bs.contentLength) |expected| {
                            if (nextTotal > expected) return error.ProtocolViolation;
                        }
                        totalProduced = nextTotal;

                        var fh: [16]u8 = undefined;
                        const fhLen = try h3frame.encodeFrameHeader(&fh, @backingInt(h3frame.FrameType.data), nRead);
                        try self.sendStreamCheckedWithPump(sid, &streamOff, fh[0..fhLen], false, pump, dest, deadlineMs);
                        try self.sendStreamCheckedWithPump(sid, &streamOff, readBuf[0..nRead], false, pump, dest, deadlineMs);
                    } else {
                        if (bs.contentLength) |expected| {
                            if (totalProduced != expected) {
                                return error.ProtocolViolation;
                            }
                        }
                        const rawTrailers = try bs.getTrailers(a);
                        defer if (rawTrailers) |t| a.free(t);
                        if (rawTrailers != null and rawTrailers.?.len > 0) {
                            var qtrailers = std.ArrayList(h3qpack.FieldLine).empty;
                            defer {
                                for (qtrailers.items) |f| a.free(f.name);
                                qtrailers.deinit(a);
                            }
                            for (rawTrailers.?) |th| {
                                if (!semanticsMod.trailerAllowed(th.name)) return error.ProtocolViolation;
                                const lower = try a.alloc(u8, th.name.len);
                                errdefer a.free(lower);
                                for (th.name, 0..) |c, i| lower[i] = std.ascii.toLower(c);
                                try qtrailers.append(a, .{ .name = lower, .value = th.value });
                            }
                            if (qtrailers.items.len > 0) {
                                const thead = try rs.buildTrailers(qtrailers.items);
                                defer a.free(thead);
                                try self.pumpQpack(now0);
                                try self.sendStreamCheckedWithPump(sid, &streamOff, thead, true, pump, dest, deadlineMs);
                            } else {
                                try self.sendStreamCheckedWithPump(sid, &streamOff, "", true, pump, dest, deadlineMs);
                            }
                        } else {
                            try self.sendStreamCheckedWithPump(sid, &streamOff, "", true, pump, dest, deadlineMs);
                        }
                        break;
                    }
                }
            }
        }
        return sid;
    }

    /// Starts one request/response exchange over an already-started pump and
    /// returns its QUIC stream ID. Supports in-memory or empty bodies.
    pub fn startRequest(
        self: *Client,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        body: ?[]const u8,
        dest: std.Io.net.IpAddress,
        maxBytes: usize,
    ) !u64 {
        if (body) |b| {
            var sr = SliceReader.init(b);
            return self.startRequestStreaming(method, scheme, authority, path, extra, sr.source(), null, dest, 30_000, maxBytes);
        } else {
            return self.startRequestStreaming(method, scheme, authority, path, extra, null, null, dest, 30_000, maxBytes);
        }
    }

    /// Waits for one started request and returns its response. On error the
    /// per-stream response state is discarded; other multiplexed requests
    /// remain collectible.
    pub fn waitResponse(
        self: *Client,
        sid: u64,
        pump: *quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
    ) !H3Response {
        errdefer self.cancelRequest(sid, dest);
        const start: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));
        while (true) {
            if (self.h3.fatalError != null) return error.ProtocolViolation;
            if (self.ioError) |e| return e;
            const r = self.responses.getPtr(sid) orelse return error.ProtocolViolation;
            if (r.oom) return error.OutOfMemory;
            if (r.overflow) return error.ResponseTooLarge;
            if (r.sinkError) |err| return err;
            if (r.failed) {
                return error.ProtocolViolation;
            }
            if (r.done) break;

            const now: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));
            if (now -| start > deadlineMs) return error.Timeout;
            const remain = deadlineMs -| (now -| start);
            try quicHs.feedPumped(.{ .ep = self.ep, .pump = pump, .dest = dest, .quantumMs = @min(remain, 100), .nowMs = now });

            // Flush encoder instructions and decoder acknowledgments
            // produced by the bytes just fed, then put them on the wire.
            try self.pumpQpack(@intCast(clockMod.monotonicMillis(self.ep.io)));
            _ = try self.ep.flush(dest);

            if (self.ep.conn.state == .closed or self.ep.conn.state == .draining) {
                return error.TruncatedResponse;
            }
        }
        // A response can complete inside a feed that already happened
        // before this call; drain any decoder acknowledgments it staged
        // before releasing the request stream state.
        try self.pumpQpack(@intCast(clockMod.monotonicMillis(self.ep.io)));
        _ = try self.ep.flush(dest);
        return self.toResponse(sid);
    }

    /// Waits for several started requests. The returned slice and each
    /// response are caller-owned; free it with `freeResponses`.
    pub fn waitAll(
        self: *Client,
        sids: []const u64,
        pump: *quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
    ) ![]H3Response {
        const out = try self.allocator.alloc(H3Response, sids.len);
        var filled: usize = 0;
        errdefer {
            for (out[0..filled]) |*r| r.deinit();
            self.allocator.free(out);
        }
        for (sids) |sid| {
            out[filled] = try self.waitResponse(sid, pump, dest, deadlineMs);
            filled += 1;
        }
        return out;
    }

    /// Frees responses.
    pub fn freeResponses(self: *Client, responses: []H3Response) void {
        for (responses) |*r| r.deinit();
        self.allocator.free(responses);
    }

    /// One request/response exchange over an already-started pump.
    pub fn request(
        self: *Client,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        body: ?[]const u8,
        pump: *quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
        maxBytes: usize,
    ) !H3Response {
        if (body) |b| {
            var sr = SliceReader.init(b);
            return self.requestStreaming(method, scheme, authority, path, extra, sr.source(), pump, dest, deadlineMs, maxBytes);
        } else {
            return self.requestStreaming(method, scheme, authority, path, extra, null, pump, dest, deadlineMs, maxBytes);
        }
    }

    /// One streaming request/response exchange over an already-started pump.
    pub fn requestStreaming(
        self: *Client,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        bodySource: ?BodySource,
        pump: *quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
        maxBytes: usize,
    ) !H3Response {
        const sid = try self.startRequestStreamingInner(
            method,
            scheme,
            authority,
            path,
            extra,
            bodySource,
            null,
            pump,
            dest,
            deadlineMs,
            maxBytes,
        );
        return self.waitResponse(sid, pump, dest, deadlineMs);
    }

    /// Executes a bidirectional streaming HTTP/3 exchange where response
    /// informational headers, final headers, body chunks, and trailers are
    /// delivered directly to `sink` without buffering the response body.
    /// Returns the final HTTP status code once the stream completes.
    pub fn requestStreamed(
        self: *Client,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        bodySource: ?BodySource,
        sink: ResponseSink,
        pump: *quicEp.Pump,
        dest: std.Io.net.IpAddress,
        deadlineMs: u64,
    ) !u16 {
        const sid = try self.startRequestStreamingInner(
            method,
            scheme,
            authority,
            path,
            extra,
            bodySource,
            sink,
            pump,
            dest,
            deadlineMs,
            0,
        );
        var resp = try self.waitResponse(sid, pump, dest, deadlineMs);
        defer resp.deinit();
        return resp.status;
    }

    fn discardResponse(self: *Client, sid: u64) void {
        if (self.responses.fetchRemove(sid)) |kv| {
            var r = kv.value;
            r.deinit(self.allocator);
        }
        self.h3.discardRequestStream(sid);
    }

    /// Resets an unfinished request before releasing its protocol state. A
    /// timeout, body producer error, or invalid trailer must not leave a
    /// partially sent request stream open on a reusable QUIC connection.
    fn cancelRequest(self: *Client, sid: u64, dest: std.Io.net.IpAddress) void {
        const isComplete = if (self.responses.get(sid)) |response| response.done else true;
        if (!isComplete) {
            const now: u64 = @intCast(clockMod.monotonicMillis(self.ep.io));
            self.h3.resetStream(self.ep.conn, sid, .requestCancelled, now) catch {};
            self.h3.pumpQpack(self.ep.conn, now) catch {};
            _ = self.ep.flush(dest) catch {};
        }
        self.discardResponse(sid);
    }

    fn toResponse(self: *Client, sid: u64) !H3Response {
        const r = self.responses.getPtr(sid) orelse return error.ProtocolViolation;
        if (r.status == 0) return error.TruncatedResponse;
        const a = self.allocator;
        const headers = try r.headers.toOwnedSlice(a);
        errdefer freeHeaders(a, headers);
        const trailers = try r.trailers.toOwnedSlice(a);
        errdefer freeHeaders(a, trailers);
        const body = try r.body.toOwnedSlice(a);
        const status = r.status;
        _ = self.responses.remove(sid);
        self.h3.discardRequestStream(sid);
        return .{
            .status = status,
            .headers = headers,
            .trailers = trailers,
            .body = body,
            .allocator = a,
        };
    }
};

var nextPooledConnId: std.atomic.Value(usize) = .init(1);

/// A long-lived, reusable HTTP/3 connection managed by the client connection pool.
/// Holds the underlying QUIC connection, TLS handshake driver, background datagram pump,
/// and HTTP/3 client protocol state.
pub const PooledConn = struct {
    allocator: Allocator,
    io: std.Io,
    conn: *quicConn.Connection,
    ep: quicEp.Endpoint,
    driver: *quicHs.Handshake,
    pump: quicEp.Pump,
    client: *Client,
    dest: std.Io.net.IpAddress,
    /// Time the connection was created, in milliseconds.
    createdAtMs: i64,
    id: usize,
    handshakeCount: u32 = 1,
    ownedHost: []u8,
    capturedSession: tlsSession.ClientSession = .{
        .ticket = "",
        .psk = undefined,
        .ageAdd = 0,
        .createdMs = 0,
        .lifetimeSecs = 0,
        .suite = undefined,
        .host = "",
    },

    const ConnectOptionsSchema = z.objectOf(.{
        .verify = z.withDefault(z.enumType(transportTls.VerifyMode, .{}), .caBundle),
        .caPem = z.optional(z.string(.{ .min = 1 })),
        .session = z.optional(typedSchema(*const tlsSession.ClientSession)),
        .earlyData = z.withDefault(z.boolean(.{}), false),
        .sessionOut = z.optional(typedSchema(*tlsSession.ClientSession)),
        .timeoutMs = z.withDefault(z.integer(u64, .{}), 30_000),
        // QUIC transport parameters. `.{}` uses the protocol defaults
        // supplied by `quic.Connection.Config`.
        .quic = z.withDefault(quicConn.ConfigSchema, .{}),
    }, .{});
    /// HTTP/3 connection verification and session options.
    pub const ConnectOptions = ConnectOptionsSchema.Value;

    /// Opens a connection.
    pub fn connect(
        allocator: Allocator,
        io: std.Io,
        host: []const u8,
        port: u16,
        dest: std.Io.net.IpAddress,
        opts: ConnectOptions,
    ) !*PooledConn {
        {
            var scratch: [4096]u8 = undefined;
            const issue = z.checkFirst(ConnectOptionsSchema, opts, &scratch, .{}) catch return error.InvalidConfig;
            if (issue != null) return error.InvalidConfig;
        }
        _ = port;
        const self = try allocator.create(PooledConn);
        errdefer allocator.destroy(self);

        const conn = try quicConn.Connection.init(allocator, io, opts.quic);
        errdefer conn.deinit();

        var ep = try quicEp.Endpoint.init(allocator, io, conn, .{ .ipv6 = (dest == .ip6) });
        var epMoved = false;
        errdefer if (!epMoved) ep.deinit();

        const ownedHost = try allocator.dupe(u8, host);
        errdefer allocator.free(ownedHost);

        const driver = try allocator.create(quicHs.Handshake);
        errdefer allocator.destroy(driver);
        driver.* = quicHs.Handshake.init(allocator, io, .{
            .role = .client,
            .host = ownedHost,
            .verify = opts.verify,
            .caPem = opts.caPem,
            .session = opts.session,
            .earlyData = opts.earlyData,
        });
        errdefer driver.deinit();

        driver.attach(conn);

        const client = try allocator.create(Client);
        errdefer allocator.destroy(client);

        const now = clockMod.monotonicMillis(io);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .conn = conn,
            .ep = ep,
            .driver = driver,
            .pump = .{},
            .client = client,
            .dest = dest,
            .createdAtMs = now,
            .id = nextPooledConnId.fetchAdd(1, .monotonic),
            .handshakeCount = 1,
            .ownedHost = ownedHost,
        };
        epMoved = true;
        errdefer self.ep.deinit();
        self.driver.sessionOut = &self.capturedSession;
        errdefer if (self.capturedSession.ticket.len > 0) self.capturedSession.deinit(allocator);

        self.client.* = Client.init(allocator, &self.ep);
        errdefer self.client.deinit();

        self.client.wireCallbacks();

        try self.pump.start(&self.ep, allocator);
        errdefer self.pump.stop();

        quicHs.performHandshake(&self.ep, &self.pump, self.driver, null, null, null, dest, opts.timeoutMs) catch |e| {
            return mapHandshakeError(e, self.driver.detail);
        };
        // Borrowed handshake inputs must not outlive `connect()`.
        self.driver.session = null;
        self.driver.caPem = null;
        if (opts.sessionOut) |out| {
            if (self.takeSession()) |s| {
                if (out.ticket.len > 0) out.deinit(allocator);
                out.* = s;
            }
        }

        const now0: u64 = @intCast(clockMod.monotonicMillis(io));
        try self.client.setupStreams(now0);
        _ = try self.ep.flush(dest);

        return self;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *PooledConn) void {
        // Tell the peer this session is ending instead of vanishing at the
        // transport layer: a UDP peer otherwise has to wait out its idle
        // timeout before it can accept the next connection.
        const nowMs: u64 = @intCast(clockMod.monotonicMillis(self.io));
        self.conn.sendConnectionClose(0x100, "client closing", true, nowMs) catch {};
        _ = self.ep.flush(self.dest) catch {};
        self.pump.stop();
        self.client.deinit();
        self.allocator.destroy(self.client);
        self.ep.deinit();
        if (self.capturedSession.ticket.len > 0) self.capturedSession.deinit(self.allocator);
        self.driver.deinit();
        self.allocator.destroy(self.driver);
        self.allocator.free(self.ownedHost);
        self.conn.deinit();
        self.allocator.destroy(self);
    }

    /// Takes ownership of the latest captured resumption session, if any.
    /// Matches `http2.transport.PooledConn.takeSession`.
    pub fn takeSession(self: *PooledConn) ?tlsSession.ClientSession {
        if (self.capturedSession.ticket.len == 0) return null;
        const s = self.capturedSession;
        self.capturedSession.ticket = "";
        self.capturedSession.host = "";
        return s;
    }

    /// Reports whether reusable.
    pub fn isReusable(self: *PooledConn) bool {
        // Drain any incoming datagrams with zero timeout to catch peer CONNECTION_CLOSE
        const nowMs: u64 = @intCast(clockMod.monotonicMillis(self.io));
        while (true) {
            const rx = self.pump.next(0) catch break;
            if (rx) |d| {
                defer self.pump.allocator.free(d.data);
                self.ep.peer = d.from;
                self.conn.receiveDatagram(d.data, nowMs) catch {};
            } else break;
        }

        if (self.conn.state == .closed or self.conn.state == .closing or self.conn.state == .draining) return false;
        // Do not hand out a session that is within one second of its QUIC
        // idle timeout: the next pump would transition it to draining
        // mid-request. The pool's own idle sweep uses the same 30s scale.
        const idleMs = self.conn.effectiveIdleTimeoutMs();
        if (idleMs != 0) {
            const margin = @min(idleMs, 1_000);
            if (nowMs -| self.conn.lastActivityMs >= idleMs - margin) return false;
        }
        if (self.client.h3.fatalError != null) return false;
        if (self.client.h3.goawayReceived or self.client.h3.goawaySent) return false;
        if (self.client.ioError != null) return false;
        if (self.conn.maxStreamsBidiRemote > 0 and (self.client.h3.nextBidiId / 4) >= self.conn.maxStreamsBidiRemote) return false;
        return true;
    }

    /// Sends a complete HTTP/3 request and returns the decoded response.
    pub fn request(
        self: *PooledConn,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        body: ?[]const u8,
        deadlineMs: u64,
        maxBytes: usize,
    ) !H3Response {
        return self.client.request(
            method,
            scheme,
            authority,
            path,
            extra,
            body,
            &self.pump,
            self.dest,
            deadlineMs,
            maxBytes,
        );
    }

    /// Starts a streaming HTTP/3 request and returns a response handle.
    pub fn requestStreaming(
        self: *PooledConn,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        bodySource: ?BodySource,
        deadlineMs: u64,
        maxBytes: usize,
    ) !H3Response {
        return self.client.requestStreaming(
            method,
            scheme,
            authority,
            path,
            extra,
            bodySource,
            &self.pump,
            self.dest,
            deadlineMs,
            maxBytes,
        );
    }

    /// Executes a bidirectional streaming HTTP/3 exchange over this pooled
    /// QUIC connection, delivering response chunks directly to `sink` without
    /// buffering the entire body.
    pub fn requestStreamed(
        self: *PooledConn,
        method: []const u8,
        scheme: []const u8,
        authority: []const u8,
        path: []const u8,
        extra: []const Header,
        bodySource: ?BodySource,
        sink: ResponseSink,
        deadlineMs: u64,
    ) !u16 {
        return self.client.requestStreamed(
            method,
            scheme,
            authority,
            path,
            extra,
            bodySource,
            sink,
            &self.pump,
            self.dest,
            deadlineMs,
        );
    }
};
test "http3 response collector rejects a chunk beyond its configured limit" {
    const a = std.testing.allocator;
    var endpoint: quicEp.Endpoint = undefined;
    var client = Client.init(a, &endpoint);
    defer client.deinit();
    try client.responses.put(0, .{ .sid = 0, .maxBytes = 3 });

    Client.onData(&client, 0, "data");

    const r = client.responses.getPtr(0).?;
    try std.testing.expect(r.overflow);
    try std.testing.expectEqual(@as(usize, 0), r.body.items.len);
}

test "http3 response collector caps header bytes and copies fields" {
    const a = std.testing.allocator;
    var endpoint: quicEp.Endpoint = undefined;
    var client = Client.init(a, &endpoint);
    defer client.deinit();
    try client.responses.put(0, .{ .sid = 0, .maxHeader = 8 });

    const fields = [_]h3qpack.FieldLine{
        .{ .name = ":status", .value = "200" },
        .{ .name = "x-a", .value = "1234" },
    };
    Client.onHeaders(&client, 0, &fields, false);
    const r = client.responses.getPtr(0).?;
    try std.testing.expectEqual(@as(u16, 200), r.status);
    try std.testing.expectEqual(@as(usize, 1), r.headers.items.len);
    try std.testing.expectEqualStrings("x-a", r.headers.items[0].name);
    try std.testing.expectEqualStrings("1234", r.headers.items[0].value);

    const more = [_]h3qpack.FieldLine{
        .{ .name = ":status", .value = "200" },
        .{ .name = "x-b", .value = "12345" },
    };
    Client.onHeaders(&client, 0, &more, false);
    try std.testing.expect(r.overflow);
}

test "http3 client delivers multiple 1xx informational responses before final response" {
    const a = std.testing.allocator;
    const Tracker = struct {
        infos: [4]u16 = .{ 0, 0, 0, 0 },
        count: usize = 0,
        fn onInfo(ctx: ?*anyopaque, _: u64, status: u16, _: []const h3qpack.FieldLine) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.count < self.infos.len) self.infos[self.count] = status;
            self.count += 1;
        }
    };
    var tracker = Tracker{};
    var endpoint: quicEp.Endpoint = undefined;
    var client = Client.init(a, &endpoint);
    defer client.deinit();
    client.onInformational = Tracker.onInfo;
    client.informationalCtx = &tracker;
    try client.responses.put(0, .{ .sid = 0 });

    const info100 = [_]h3qpack.FieldLine{.{ .name = ":status", .value = "100" }};
    const info103 = [_]h3qpack.FieldLine{
        .{ .name = ":status", .value = "103" },
        .{ .name = "link", .value = "</style.css>; rel=preload; as=style" },
    };
    const final200 = [_]h3qpack.FieldLine{.{ .name = ":status", .value = "200" }};

    Client.onHeaders(&client, 0, &info100, true);
    Client.onHeaders(&client, 0, &info103, true);
    try std.testing.expectEqual(@as(u16, 0), client.responses.getPtr(0).?.status);
    Client.onHeaders(&client, 0, &final200, false);

    try std.testing.expectEqual(@as(usize, 2), tracker.count);
    try std.testing.expectEqual(@as(u16, 100), tracker.infos[0]);
    try std.testing.expectEqual(@as(u16, 103), tracker.infos[1]);
    try std.testing.expectEqual(@as(u16, 200), client.responses.getPtr(0).?.status);
}

test "http3 response sink streams chunks incrementally without buffering body" {
    const a = std.testing.allocator;
    const SinkCtx = struct {
        infos: usize = 0,
        status: u16 = 0,
        bytes: usize = 0,
        chunks: usize = 0,
        trailers: usize = 0,
        completed: bool = false,
        fn onInfo(ctx: ?*anyopaque, _: u64, st: u16, _: []const h3qpack.FieldLine) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (st == 103) self.infos += 1;
        }
        fn onHdrs(ctx: ?*anyopaque, _: u64, st: u16, _: []const h3qpack.FieldLine) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.status = st;
        }
        fn onData(ctx: ?*anyopaque, _: u64, data: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.bytes += data.len;
            self.chunks += 1;
        }
        fn onTrl(ctx: ?*anyopaque, _: u64, fields: []const h3qpack.FieldLine) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.trailers += fields.len;
        }
        fn onDone(ctx: ?*anyopaque, _: u64) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.completed = true;
        }
    };
    var sc = SinkCtx{};
    var endpoint: quicEp.Endpoint = undefined;
    var client = Client.init(a, &endpoint);
    defer client.deinit();
    try client.responses.put(0, .{
        .sid = 0,
        .maxBytes = 0,
        .sink = .{
            .ctx = &sc,
            .onInformational = SinkCtx.onInfo,
            .onHeaders = SinkCtx.onHdrs,
            .onData = SinkCtx.onData,
            .onTrailers = SinkCtx.onTrl,
            .onComplete = SinkCtx.onDone,
        },
    });

    const info103 = [_]h3qpack.FieldLine{.{ .name = ":status", .value = "103" }};
    const final200 = [_]h3qpack.FieldLine{.{ .name = ":status", .value = "200" }};
    const trls = [_]h3qpack.FieldLine{.{ .name = "x-digest", .value = "abc" }};

    Client.onHeaders(&client, 0, &info103, true);
    Client.onHeaders(&client, 0, &final200, false);
    Client.onData(&client, 0, "hello ");
    Client.onData(&client, 0, "streaming world");
    Client.onTrailers(&client, 0, &trls);
    Client.onMessageEnd(&client, 0);

    const r = client.responses.getPtr(0).?;
    try std.testing.expectEqual(@as(usize, 0), r.body.items.len);
    try std.testing.expectEqual(@as(usize, 0), r.headers.items.len);
    try std.testing.expectEqual(@as(usize, 0), r.trailers.items.len);
    try std.testing.expectEqual(@as(usize, 1), sc.infos);
    try std.testing.expectEqual(@as(u16, 200), sc.status);
    try std.testing.expectEqual(@as(usize, 21), sc.bytes);
    try std.testing.expectEqual(@as(usize, 2), sc.chunks);
    try std.testing.expectEqual(@as(usize, 1), sc.trailers);
    try std.testing.expect(sc.completed);
}

test "http3 response sink error cancels stream cleanly" {
    const a = std.testing.allocator;
    const FailCtx = struct {
        fn onData(_: ?*anyopaque, _: u64, _: []const u8) anyerror!void {
            return error.StreamCancelled;
        }
    };
    var endpoint: quicEp.Endpoint = undefined;
    var client = Client.init(a, &endpoint);
    defer client.deinit();
    try client.responses.put(0, .{
        .sid = 0,
        .sink = .{ .onData = FailCtx.onData },
    });
    Client.onData(&client, 0, "payload");
    const r = client.responses.getPtr(0).?;
    try std.testing.expect(r.failed);
    try std.testing.expectEqual(@as(?anyerror, error.StreamCancelled), r.sinkError);
}

/// Maps QUIC/driver failures onto the H3 error set, preserving the
/// driver's precise cause (ALPN vs certificate vs generic).
pub fn mapHandshakeError(err: anyerror, detail: quicHs.Detail) Error {
    return switch (err) {
        error.OutOfMemory => Error.OutOfMemory,
        error.HandshakeTimeout => Error.Timeout,
        else => switch (detail) {
            .alpnMismatch => Error.AlpnMismatch,
            .certFailed => Error.TlsCertificateNotVerified,
            else => Error.TlsHandshakeFailed,
        },
    };
}
