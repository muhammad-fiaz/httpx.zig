//! Native Zig RPC protocol modules built on HTTPX's shared HTTP, router,
//! JSON, compression, and QUIC varint primitives.
//!
//! Includes:
//! - `jsonrpc`: JSON-RPC 2.0 server dispatcher (single, notification, batch) and HTTP client
//! - `grpc`: gRPC & gRPC-Web envelope framing (binary + base64 text + trailer frames), status codes, and health check
//! - `connect`: ConnectRPC v1 unary JSON/proto and streaming end-of-stream (`flag=0x02`) protocol support
//! - `trpc`: tRPC v10/v11 HTTP query/mutation envelopes, server dispatcher, and HTTP client
//! - `xmlrpc`: XML-RPC request/response/fault encoder and parser
//! - `webtransport`: WebTransport extended-CONNECT validation and HTTP Datagram capsule framing

const std = @import("std");
const Allocator = std.mem.Allocator;
const routerMod = @import("../http/router/root.zig");
const clientMod = @import("../../client/http/root.zig");
const compression = @import("../../compression/root.zig");
const varint = @import("../../protocols/quic/varint.zig");

/// JSON-RPC 2.0 protocol support (https://www.jsonrpc.org/specification).
pub const jsonrpc = struct {
    /// Standard JSON-RPC 2.0 error codes.
    pub const ErrorCode = enum(i32) {
        parseError = -32700,
        invalidRequest = -32600,
        methodNotFound = -32601,
        invalidParams = -32602,
        internalError = -32603,
        _,
    };

    /// Handler function invoked for a registered JSON-RPC 2.0 method.
    /// Returns an owned valid JSON value fragment allocated with `ctx.allocator`.
    pub const Handler = *const fn (ctx: *routerMod.Context, params: ?std.json.Value) anyerror![]u8;

    /// Server-side JSON-RPC 2.0 method dispatcher.
    pub const Dispatcher = struct {
        methods: std.StringHashMap(Handler),

        pub fn init(allocator: Allocator) Dispatcher {
            return .{ .methods = std.StringHashMap(Handler).init(allocator) };
        }

        pub fn deinit(self: *Dispatcher) void {
            self.methods.deinit();
        }

        pub fn register(self: *Dispatcher, name: []const u8, handler: Handler) !void {
            try self.methods.put(name, handler);
        }

        /// Formats a JSON-RPC 2.0 success response object.
        pub fn formatResult(allocator: Allocator, id: std.json.Value, resultJson: []const u8) ![]u8 {
            var out: std.Io.Writer.Allocating = .init(allocator);
            errdefer out.deinit();
            try out.writer.writeAll("{\"jsonrpc\":\"2.0\",\"result\":");
            try out.writer.writeAll(resultJson);
            try out.writer.writeAll(",\"id\":");
            try writeJsonId(&out.writer, id);
            try out.writer.writeByte('}');
            return out.toOwnedSlice();
        }

        /// Formats a JSON-RPC 2.0 error response object.
        pub fn formatError(allocator: Allocator, id: std.json.Value, code: ErrorCode, message: []const u8) ![]u8 {
            var out: std.Io.Writer.Allocating = .init(allocator);
            errdefer out.deinit();
            var j: std.json.Stringify = .{ .writer = &out.writer };
            try out.writer.print("{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{d},\"message\":", .{@backingInt(code)});
            try j.write(message);
            try out.writer.writeAll("},\"id\":");
            try writeJsonId(&out.writer, id);
            try out.writer.writeByte('}');
            return out.toOwnedSlice();
        }

        /// Handles a raw JSON-RPC 2.0 payload (single call, notification, or batch).
        /// Returns `null` for notifications (no response body should be sent).
        pub fn dispatch(self: *const Dispatcher, ctx: *routerMod.Context, body: []const u8) !?[]u8 {
            const parsed = std.json.parseFromSlice(std.json.Value, ctx.allocator, body, .{}) catch {
                return try formatError(ctx.allocator, .null, .parseError, "Parse error");
            };
            defer parsed.deinit();

            switch (parsed.value) {
                .object => |obj| return try self.dispatchOne(ctx, obj),
                .array => |arr| {
                    if (arr.items.len == 0 or arr.items.len > 256) {
                        return try formatError(ctx.allocator, .null, .invalidRequest, "Invalid Request");
                    }
                    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
                    errdefer out.deinit();
                    try out.writer.writeByte('[');
                    var count: usize = 0;
                    for (arr.items) |item| {
                        const resp = switch (item) {
                            .object => |obj| try self.dispatchOne(ctx, obj),
                            else => try formatError(ctx.allocator, .null, .invalidRequest, "Invalid Request"),
                        };
                        if (resp) |bytes| {
                            defer ctx.allocator.free(bytes);
                            if (count > 0) try out.writer.writeByte(',');
                            try out.writer.writeAll(bytes);
                            count += 1;
                        }
                    }
                    if (count == 0) {
                        out.deinit();
                        return null;
                    }
                    try out.writer.writeByte(']');
                    return try out.toOwnedSlice();
                },
                else => return try formatError(ctx.allocator, .null, .invalidRequest, "Invalid Request"),
            }
        }

        /// HTTP handler adapter for `httpx.Router` (expects `ctx.userData` to be `*Dispatcher`).
        pub fn handleHttp(self: *const Dispatcher, ctx: *routerMod.Context) !routerMod.Response {
            const maybeBody = try self.dispatch(ctx, ctx.body);
            if (maybeBody) |body| {
                return .{
                    .status = 200,
                    .body = body,
                    .contentType = "application/json",
                };
            }
            return .{ .status = 204, .body = "" };
        }

        fn dispatchOne(self: *const Dispatcher, ctx: *routerMod.Context, obj: std.json.ObjectMap) !?[]u8 {
            const idVal = obj.get("id");
            const isNotification = idVal == null;
            const id = idVal orelse .null;

            const version = obj.get("jsonrpc") orelse {
                return if (isNotification) null else try formatError(ctx.allocator, id, .invalidRequest, "Invalid Request");
            };
            if (version != .string or !std.mem.eql(u8, version.string, "2.0")) {
                return if (isNotification) null else try formatError(ctx.allocator, id, .invalidRequest, "Invalid Request");
            }
            const methodVal = obj.get("method") orelse {
                return if (isNotification) null else try formatError(ctx.allocator, id, .invalidRequest, "Invalid Request");
            };
            if (methodVal != .string or methodVal.string.len == 0) {
                return if (isNotification) null else try formatError(ctx.allocator, id, .invalidRequest, "Invalid Request");
            }
            const handler = self.methods.get(methodVal.string) orelse {
                return if (isNotification) null else try formatError(ctx.allocator, id, .methodNotFound, "Method not found");
            };
            const params = obj.get("params");
            const resultJson = handler(ctx, params) catch |err| {
                return if (isNotification) null else try formatError(ctx.allocator, id, .internalError, @errorName(err));
            };
            defer ctx.allocator.free(resultJson);
            if (isNotification) return null;
            return try formatResult(ctx.allocator, id, resultJson);
        }
    };

    /// HTTP JSON-RPC 2.0 client reusing `httpx.Client`.
    pub const Client = struct {
        http: *clientMod.Client,
        url: []const u8,
        nextId: std.atomic.Value(i64) = .init(1),

        pub fn init(http: *clientMod.Client, url: []const u8) Client {
            return .{ .http = http, .url = url };
        }

        /// Calls `method` with raw JSON `paramsJson` (e.g. `"[2,3]"` or `null`).
        /// Verifies the returned response `id` matches the request `id`.
        /// Caller owns the returned `Response`.
        pub fn call(self: *Client, allocator: Allocator, method: []const u8, paramsJson: ?[]const u8) !clientMod.Response {
            const id = self.nextId.fetchAdd(1, .monotonic);
            var out: std.Io.Writer.Allocating = .init(allocator);
            defer out.deinit();
            var j: std.json.Stringify = .{ .writer = &out.writer };
            try out.writer.writeAll("{\"jsonrpc\":\"2.0\",\"method\":");
            try j.write(method);
            if (paramsJson) |p| {
                try out.writer.writeAll(",\"params\":");
                try out.writer.writeAll(p);
            }
            try out.writer.print(",\"id\":{d}}}", .{id});

            var res = try self.http.post(self.url, .{
                .body = out.written(),
                .contentType = "application/json",
            });
            errdefer res.deinit();

            const parsed = std.json.parseFromSlice(std.json.Value, allocator, res.body, .{}) catch {
                return error.InvalidRpcResponse;
            };
            defer parsed.deinit();
            if (parsed.value != .object) return error.InvalidRpcResponse;
            const respId = parsed.value.object.get("id") orelse return error.InvalidRpcResponse;
            if (respId != .integer or respId.integer != id) return error.MismatchedRpcId;
            if (parsed.value.object.get("error") != null) return error.RpcError;
            return res;
        }

        /// Sends a JSON-RPC 2.0 notification (no `id`, expects 204 or empty body).
        pub fn notify(self: *Client, allocator: Allocator, method: []const u8, paramsJson: ?[]const u8) !void {
            var out: std.Io.Writer.Allocating = .init(allocator);
            defer out.deinit();
            var j: std.json.Stringify = .{ .writer = &out.writer };
            try out.writer.writeAll("{\"jsonrpc\":\"2.0\",\"method\":");
            try j.write(method);
            if (paramsJson) |p| {
                try out.writer.writeAll(",\"params\":");
                try out.writer.writeAll(p);
            }
            try out.writer.writeByte('}');

            var res = try self.http.post(self.url, .{
                .body = out.written(),
                .contentType = "application/json",
            });
            defer res.deinit();
        }
    };

    fn writeJsonId(writer: *std.Io.Writer, id: std.json.Value) !void {
        var j: std.json.Stringify = .{ .writer = writer };
        switch (id) {
            .null => try writer.writeAll("null"),
            .integer => |n| try writer.print("{d}", .{n}),
            .string => |s| try j.write(s),
            else => try writer.writeAll("null"),
        }
    }
};

/// gRPC and gRPC-Web wire framing, status codes, base64 text mode,
/// trailer frames, and Health Checking (`grpc.health.v1.Health/Check`).
pub const grpc = struct {
    /// Standard gRPC status codes (0..16).
    pub const StatusCode = enum(u8) {
        ok = 0,
        cancelled = 1,
        unknown = 2,
        invalidArgument = 3,
        deadlineExceeded = 4,
        notFound = 5,
        alreadyExists = 6,
        permissionDenied = 7,
        resourceExhausted = 8,
        failedPrecondition = 9,
        aborted = 10,
        outOfRange = 11,
        unimplemented = 12,
        internal = 13,
        unavailable = 14,
        dataLoss = 15,
        unauthenticated = 16,
    };

    /// Classified RPC wire content type.
    pub const ContentType = enum {
        grpc,
        grpcWeb,
        grpcWebText,
        connectJson,
        connectProto,
        unknown,
    };

    pub const statusHeaderName = "grpc-status";
    pub const messageHeaderName = "grpc-message";
    pub const encodingHeaderName = "grpc-encoding";
    pub const envelopeHeaderLen = 5;
    pub const trailerFlag: u8 = 0x80;

    pub fn classifyContentType(value: []const u8) ContentType {
        const semi = std.mem.indexOfScalar(u8, value, ';') orelse value.len;
        const mime = std.mem.trim(u8, value[0..semi], " \t");
        if (std.ascii.eqlIgnoreCase(mime, "application/grpc-web-text") or std.ascii.startsWithIgnoreCase(mime, "application/grpc-web-text+")) return .grpcWebText;
        if (std.ascii.eqlIgnoreCase(mime, "application/grpc-web") or std.ascii.startsWithIgnoreCase(mime, "application/grpc-web+")) return .grpcWeb;
        if (std.ascii.eqlIgnoreCase(mime, "application/grpc") or std.ascii.startsWithIgnoreCase(mime, "application/grpc+")) return .grpc;
        if (std.ascii.eqlIgnoreCase(mime, "application/connect+json")) return .connectJson;
        if (std.ascii.eqlIgnoreCase(mime, "application/connect+proto")) return .connectProto;
        return .unknown;
    }

    pub const Envelope = struct {
        flags: u8 = 0,
        compressed: bool,
        isTrailer: bool = false,
        payload: []const u8,
    };

    pub const FrameError = error{
        TruncatedFrame,
        InvalidCompressionFlag,
        FrameTooLarge,
        OutOfMemory,
    };

    /// Encodes a single 5-byte length-prefixed gRPC / ConnectRPC envelope.
    /// Optionally compresses `payload` with gzip via `httpx.compression`.
    pub fn encodeEnvelope(allocator: Allocator, payload: []const u8, useGzip: bool) ![]u8 {
        var body: []const u8 = payload;
        var owned: ?[]u8 = null;
        defer if (owned) |buf| allocator.free(buf);

        if (useGzip) {
            owned = (try compression.compress(allocator, .gzip, payload, .{ .preferSmaller = false })).bytes;
            body = owned.?;
        }
        if (body.len > std.math.maxInt(u32)) return FrameError.FrameTooLarge;

        var out = try allocator.alloc(u8, envelopeHeaderLen + body.len);
        out[0] = if (useGzip) 1 else 0;
        std.mem.writeInt(u32, out[1..5], @intCast(body.len), .big);
        @memcpy(out[5..], body);
        return out;
    }

    /// Encodes a gRPC-Web trailer frame (`flag = 0x80`) containing CRLF-separated headers.
    pub fn encodeTrailerFrame(allocator: Allocator, status: StatusCode, message: ?[]const u8) ![]u8 {
        var txt: std.Io.Writer.Allocating = .init(allocator);
        defer txt.deinit();
        try txt.writer.print("grpc-status:{d}\r\n", .{@backingInt(status)});
        if (message) |msg| {
            if (msg.len > 0) {
                try txt.writer.writeAll("grpc-message:");
                for (msg) |ch| {
                    if (ch == '\r' or ch == '\n' or ch == 0) {
                        try txt.writer.writeByte(' ');
                    } else {
                        try txt.writer.writeByte(ch);
                    }
                }
                try txt.writer.writeAll("\r\n");
            }
        }
        const payload = txt.written();
        if (payload.len > std.math.maxInt(u32)) return FrameError.FrameTooLarge;
        var out = try allocator.alloc(u8, envelopeHeaderLen + payload.len);
        out[0] = trailerFlag;
        std.mem.writeInt(u32, out[1..5], @intCast(payload.len), .big);
        @memcpy(out[5..], payload);
        return out;
    }

    /// Encodes binary gRPC-Web frames as base64 for `application/grpc-web-text`.
    pub fn encodeWebText(allocator: Allocator, binaryFrames: []const u8) ![]u8 {
        const len = std.base64.standard.Encoder.calcSize(binaryFrames.len);
        const out = try allocator.alloc(u8, len);
        _ = std.base64.standard.Encoder.encode(out, binaryFrames);
        return out;
    }

    /// Decodes a base64 `application/grpc-web-text` body into binary frames.
    pub fn decodeWebText(allocator: Allocator, textBody: []const u8) ![]u8 {
        const len = try std.base64.standard.Decoder.calcSizeForSlice(textBody);
        const out = try allocator.alloc(u8, len);
        errdefer allocator.free(out);
        try std.base64.standard.Decoder.decode(out, textBody);
        return out;
    }

    /// Zero-copy iterator over concatenated gRPC / gRPC-Web / ConnectRPC envelopes.
    pub const EnvelopeIterator = struct {
        buf: []const u8,
        offset: usize = 0,

        pub fn next(self: *EnvelopeIterator) FrameError!?Envelope {
            if (self.offset == self.buf.len) return null;
            if (self.buf.len - self.offset < envelopeHeaderLen) return FrameError.TruncatedFrame;
            const flag = self.buf[self.offset];
            if (flag != 0 and flag != 1 and flag != 0x02 and flag != trailerFlag) return FrameError.InvalidCompressionFlag;
            const len: usize = std.mem.readInt(u32, self.buf[self.offset + 1 ..][0..4], .big);
            const start = self.offset + envelopeHeaderLen;
            if (len > self.buf.len - start) return FrameError.TruncatedFrame;
            self.offset = start + len;
            return .{
                .flags = flag,
                .compressed = flag == 1,
                .isTrailer = flag == trailerFlag,
                .payload = self.buf[start .. start + len],
            };
        }
    };

    /// Decompresses a gzip-compressed gRPC envelope payload when `env.compressed` is true.
    pub fn decodePayload(allocator: Allocator, env: Envelope) ![]u8 {
        if (!env.compressed) return allocator.dupe(u8, env.payload);
        return compression.decompress(allocator, .gzip, env.payload);
    }

    /// gRPC Health Checking v1 status values.
    pub const HealthStatus = enum(u8) {
        unknown = 0,
        serving = 1,
        notServing = 2,
        serviceUnknown = 3,
    };

    /// Encodes a minimal protobuf `HealthCheckResponse` (`field 1 = varint status`).
    pub fn encodeHealthCheckResponse(allocator: Allocator, status: HealthStatus) ![]u8 {
        var buf: [2]u8 = .{ 0x08, @backingInt(status) };
        return encodeEnvelope(allocator, &buf, false);
    }

    /// Encodes a gRPC Server Reflection v1 `ServerReflectionResponse`
    /// (`field 6 = list_services_response { repeated ServiceResponse service = 1 { string name = 1; } }`)
    /// inside a 5-byte gRPC envelope.
    pub fn encodeListServicesResponse(allocator: Allocator, serviceNames: []const []const u8) ![]u8 {
        var listBody = std.ArrayList(u8).empty;
        defer listBody.deinit(allocator);
        for (serviceNames) |name| {
            // ServiceResponse { string name = 1; } -> tag 0x0A, len(name), name
            // Outer repeated field 1 -> tag 0x0A, len(inner), inner
            const innerLen = 1 + varintLen(name.len) + name.len;
            try listBody.append(allocator, 0x0A);
            try appendProtoVarint(allocator, &listBody, innerLen);
            try listBody.append(allocator, 0x0A);
            try appendProtoVarint(allocator, &listBody, name.len);
            try listBody.appendSlice(allocator, name);
        }
        var respBody = std.ArrayList(u8).empty;
        defer respBody.deinit(allocator);
        // field 6 (wire type 2 = length-delimited) -> (6 << 3) | 2 = 0x32
        try respBody.append(allocator, 0x32);
        try appendProtoVarint(allocator, &respBody, listBody.items.len);
        try respBody.appendSlice(allocator, listBody.items);
        return encodeEnvelope(allocator, respBody.items, false);
    }

    fn varintLen(v: usize) usize {
        var n = v;
        var count: usize = 1;
        while (n >= 0x80) : (count += 1) n >>= 7;
        return count;
    }

    fn appendProtoVarint(allocator: Allocator, out: *std.ArrayList(u8), v: usize) !void {
        var n = v;
        while (n >= 0x80) {
            try out.append(allocator, @intCast((n & 0x7F) | 0x80));
            n >>= 7;
        }
        try out.append(allocator, @intCast(n));
    }

    /// Unary gRPC / gRPC-Web handler returning owned serialized message bytes.
    pub const UnaryHandler = *const fn (ctx: *routerMod.Context, requestPayload: []const u8) anyerror![]u8;

    /// Instance-owned gRPC / gRPC-Web server dispatcher (inject via `ctx.userData`).
    pub const Dispatcher = struct {
        methods: std.StringHashMap(UnaryHandler),

        pub fn init(allocator: Allocator) Dispatcher {
            return .{ .methods = std.StringHashMap(UnaryHandler).init(allocator) };
        }

        pub fn deinit(self: *Dispatcher) void {
            self.methods.deinit();
        }

        pub fn register(self: *Dispatcher, fullPath: []const u8, handler: UnaryHandler) !void {
            try self.methods.put(fullPath, handler);
        }

        /// Handles unary `application/grpc`, `application/grpc-web`, and
        /// `application/grpc-web-text` HTTP POST requests.
        pub fn handleHttp(self: *const Dispatcher, ctx: *routerMod.Context) !routerMod.Response {
            const ctRaw = ctx.header("content-type") orelse "application/grpc";
            const ct = classifyContentType(ctRaw);
            const isWebText = ct == .grpcWebText;
            const isWeb = ct == .grpcWeb or isWebText;

            const wireBody = if (isWebText)
                decodeWebText(ctx.allocator, ctx.body) catch {
                    return errorResponse(ctx.allocator, isWeb, isWebText, .invalidArgument, "invalid base64");
                }
            else
                ctx.body;
            defer if (isWebText) ctx.allocator.free(wireBody);

            var it = EnvelopeIterator{ .buf = wireBody };
            const first = (it.next() catch {
                return errorResponse(ctx.allocator, isWeb, isWebText, .invalidArgument, "malformed envelope");
            }) orelse {
                return errorResponse(ctx.allocator, isWeb, isWebText, .invalidArgument, "empty request");
            };
            if (first.isTrailer) {
                return errorResponse(ctx.allocator, isWeb, isWebText, .invalidArgument, "unexpected trailer frame");
            }
            const reqPayload = decodePayload(ctx.allocator, first) catch {
                return errorResponse(ctx.allocator, isWeb, isWebText, .internal, "decompression failed");
            };
            defer ctx.allocator.free(reqPayload);

            const handler = self.methods.get(ctx.path) orelse {
                return errorResponse(ctx.allocator, isWeb, isWebText, .unimplemented, "method not found");
            };
            const respPayload = handler(ctx, reqPayload) catch |err| {
                return errorResponse(ctx.allocator, isWeb, isWebText, .internal, @errorName(err));
            };
            defer ctx.allocator.free(respPayload);

            const respEnv = try encodeEnvelope(ctx.allocator, respPayload, false);
            defer ctx.allocator.free(respEnv);

            if (!isWeb) {
                return .{
                    .status = 200,
                    .body = try ctx.allocator.dupe(u8, respEnv),
                    .contentType = "application/grpc+proto",
                    .headers = &.{.{ .name = statusHeaderName, .value = "0" }},
                };
            }

            const trl = try encodeTrailerFrame(ctx.allocator, .ok, null);
            defer ctx.allocator.free(trl);
            const combined = try ctx.allocator.alloc(u8, respEnv.len + trl.len);
            defer ctx.allocator.free(combined);
            @memcpy(combined[0..respEnv.len], respEnv);
            @memcpy(combined[respEnv.len..], trl);

            if (isWebText) {
                return .{
                    .status = 200,
                    .body = try encodeWebText(ctx.allocator, combined),
                    .contentType = "application/grpc-web-text+proto",
                };
            }
            return .{
                .status = 200,
                .body = try ctx.allocator.dupe(u8, combined),
                .contentType = "application/grpc-web+proto",
            };
        }

        fn errorResponse(allocator: Allocator, isWeb: bool, isWebText: bool, code: StatusCode, msg: []const u8) !routerMod.Response {
            if (!isWeb) {
                var codeBuf: [4]u8 = undefined;
                const codeStr = try allocator.dupe(u8, try std.fmt.bufPrint(&codeBuf, "{d}", .{@backingInt(code)}));
                const hdrs = try allocator.alloc(routerMod.Header, 2);
                hdrs[0] = .{ .name = statusHeaderName, .value = codeStr };
                hdrs[1] = .{ .name = messageHeaderName, .value = msg };
                return .{ .status = 200, .body = "", .contentType = "application/grpc+proto", .headers = hdrs };
            }
            const trl = try encodeTrailerFrame(allocator, code, msg);
            if (isWebText) {
                defer allocator.free(trl);
                return .{ .status = 200, .body = try encodeWebText(allocator, trl), .contentType = "application/grpc-web-text+proto" };
            }
            return .{ .status = 200, .body = trl, .contentType = "application/grpc-web+proto" };
        }
    };

    /// Unary gRPC / gRPC-Web HTTP client reusing `httpx.Client`.
    pub const Client = struct {
        http: *clientMod.Client,
        baseUrl: []const u8,

        pub fn init(http: *clientMod.Client, baseUrl: []const u8) Client {
            return .{ .http = http, .baseUrl = baseUrl };
        }

        /// Calls a unary gRPC-Web endpoint (binary mode) and returns the decoded response payload.
        pub fn callWeb(self: *Client, allocator: Allocator, fullPath: []const u8, requestPayload: []const u8, useGzip: bool) ![]u8 {
            const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ self.baseUrl, fullPath });
            defer allocator.free(url);
            const body = try encodeEnvelope(allocator, requestPayload, useGzip);
            defer allocator.free(body);
            var res = try self.http.post(url, .{
                .body = body,
                .contentType = "application/grpc-web+proto",
                .headers = &.{.{ .name = "x-grpc-web", .value = "1" }},
            });
            defer res.deinit();
            var it = EnvelopeIterator{ .buf = res.body };
            const env = (try it.next()) orelse return error.MissingRpcMessage;
            if (env.isTrailer) return error.RpcError;
            return decodePayload(allocator, env);
        }

        /// Calls a unary gRPC-Web endpoint in base64 text mode (`application/grpc-web-text`).
        pub fn callWebText(self: *Client, allocator: Allocator, fullPath: []const u8, requestPayload: []const u8) ![]u8 {
            const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ self.baseUrl, fullPath });
            defer allocator.free(url);
            const raw = try encodeEnvelope(allocator, requestPayload, false);
            defer allocator.free(raw);
            const b64 = try encodeWebText(allocator, raw);
            defer allocator.free(b64);
            var res = try self.http.post(url, .{
                .body = b64,
                .contentType = "application/grpc-web-text+proto",
                .headers = &.{.{ .name = "x-grpc-web", .value = "1" }},
            });
            defer res.deinit();
            const decoded = try decodeWebText(allocator, res.body);
            defer allocator.free(decoded);
            var it = EnvelopeIterator{ .buf = decoded };
            const env = (try it.next()) orelse return error.MissingRpcMessage;
            if (env.isTrailer) return error.RpcError;
            return decodePayload(allocator, env);
        }
    };
};

/// ConnectRPC v1 protocol support (https://connectrpc.com/docs/protocol).
pub const connect = struct {
    pub const endStreamFlag: u8 = 0x02;

    pub const ErrorCode = enum {
        canceled,
        unknown,
        invalid_argument,
        deadline_exceeded,
        not_found,
        already_exists,
        permission_denied,
        resource_exhausted,
        failed_precondition,
        aborted,
        out_of_range,
        unimplemented,
        internal,
        unavailable,
        data_loss,
        unauthenticated,

        pub fn httpStatus(self: ErrorCode) u16 {
            return switch (self) {
                .canceled => 499,
                .unknown, .internal, .data_loss => 500,
                .invalid_argument, .out_of_range => 400,
                .deadline_exceeded => 504,
                .not_found => 404,
                .already_exists, .aborted => 409,
                .permission_denied => 403,
                .resource_exhausted => 429,
                .failed_precondition => 400,
                .unimplemented => 501,
                .unavailable => 503,
                .unauthenticated => 401,
            };
        }
    };

    /// Formats a ConnectRPC unary JSON error body: `{"code":"...","message":"..."}`.
    pub fn formatErrorBody(allocator: Allocator, code: ErrorCode, message: []const u8) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        errdefer out.deinit();
        var j: std.json.Stringify = .{ .writer = &out.writer };
        try j.beginObject();
        try j.objectField("code");
        try j.write(@tagName(code));
        try j.objectField("message");
        try j.write(message);
        try j.endObject();
        return out.toOwnedSlice();
    }

    /// Encodes a ConnectRPC streaming end-of-stream envelope (`flag = 0x02`).
    pub fn encodeEndStream(allocator: Allocator, errCode: ?ErrorCode, errMsg: ?[]const u8) ![]u8 {
        var jsonBuf: std.Io.Writer.Allocating = .init(allocator);
        defer jsonBuf.deinit();
        if (errCode) |code| {
            const errBody = try formatErrorBody(allocator, code, errMsg orelse @tagName(code));
            defer allocator.free(errBody);
            try jsonBuf.writer.writeAll("{\"error\":");
            try jsonBuf.writer.writeAll(errBody);
            try jsonBuf.writer.writeByte('}');
        } else {
            try jsonBuf.writer.writeAll("{}");
        }
        const payload = jsonBuf.written();
        var out = try allocator.alloc(u8, grpc.envelopeHeaderLen + payload.len);
        out[0] = endStreamFlag;
        std.mem.writeInt(u32, out[1..5], @intCast(payload.len), .big);
        @memcpy(out[5..], payload);
        return out;
    }

    /// ConnectRPC unary JSON handler returning owned JSON bytes allocated with `ctx.allocator`.
    pub const JsonHandler = *const fn (ctx: *routerMod.Context, body: []const u8) anyerror![]u8;

    /// Instance-owned ConnectRPC unary JSON server dispatcher (inject via `ctx.userData`).
    pub const Dispatcher = struct {
        methods: std.StringHashMap(JsonHandler),

        pub fn init(allocator: Allocator) Dispatcher {
            return .{ .methods = std.StringHashMap(JsonHandler).init(allocator) };
        }

        pub fn deinit(self: *Dispatcher) void {
            self.methods.deinit();
        }

        pub fn register(self: *Dispatcher, procedurePath: []const u8, handler: JsonHandler) !void {
            try self.methods.put(procedurePath, handler);
        }

        pub fn handleHttp(self: *const Dispatcher, ctx: *routerMod.Context) !routerMod.Response {
            const handler = self.methods.get(ctx.path) orelse {
                return .{
                    .status = ErrorCode.unimplemented.httpStatus(),
                    .body = try formatErrorBody(ctx.allocator, .unimplemented, "procedure not found"),
                    .contentType = "application/json",
                };
            };
            const resp = handler(ctx, ctx.body) catch |err| {
                return .{
                    .status = ErrorCode.internal.httpStatus(),
                    .body = try formatErrorBody(ctx.allocator, .internal, @errorName(err)),
                    .contentType = "application/json",
                };
            };
            return .{
                .status = 200,
                .body = resp,
                .contentType = "application/json",
            };
        }
    };

    /// ConnectRPC unary JSON client over `httpx.Client`.
    pub const Client = struct {
        http: *clientMod.Client,
        baseUrl: []const u8,

        pub fn init(http: *clientMod.Client, baseUrl: []const u8) Client {
            return .{ .http = http, .baseUrl = baseUrl };
        }

        pub fn callJson(self: *Client, allocator: Allocator, procedurePath: []const u8, jsonBody: []const u8) !clientMod.Response {
            const url = try std.fmt.allocPrint(allocator, "{s}{s}", .{ self.baseUrl, procedurePath });
            defer allocator.free(url);
            return self.http.post(url, .{
                .body = jsonBody,
                .contentType = "application/json",
                .headers = &.{.{ .name = "Connect-Protocol-Version", .value = "1" }},
            });
        }
    };
};

/// tRPC v10/v11 HTTP RPC protocol support (query via GET, mutation via POST).
pub const trpc = struct {
    pub fn formatResult(allocator: Allocator, dataJson: []const u8) ![]u8 {
        return std.fmt.allocPrint(allocator, "{{\"result\":{{\"data\":{s}}}}}", .{dataJson});
    }

    pub fn formatError(allocator: Allocator, httpStatus: u16, codeName: []const u8, message: []const u8) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        errdefer out.deinit();
        var j: std.json.Stringify = .{ .writer = &out.writer };
        try j.beginObject();
        try j.objectField("error");
        try j.beginObject();
        try j.objectField("message");
        try j.write(message);
        try j.objectField("code");
        try j.write(-32600);
        try j.objectField("data");
        try j.beginObject();
        try j.objectField("code");
        try j.write(codeName);
        try j.objectField("httpStatus");
        try j.write(httpStatus);
        try j.endObject();
        try j.endObject();
        try j.endObject();
        return out.toOwnedSlice();
    }

    /// tRPC procedure handler returning an owned JSON fragment allocated with `ctx.allocator`.
    pub const Handler = *const fn (ctx: *routerMod.Context, inputJson: ?[]const u8) anyerror![]u8;

    /// Instance-owned tRPC HTTP v10/v11 server dispatcher (inject via `ctx.userData`).
    pub const Dispatcher = struct {
        queries: std.StringHashMap(Handler),
        mutations: std.StringHashMap(Handler),

        pub fn init(allocator: Allocator) Dispatcher {
            return .{
                .queries = std.StringHashMap(Handler).init(allocator),
                .mutations = std.StringHashMap(Handler).init(allocator),
            };
        }

        pub fn deinit(self: *Dispatcher) void {
            self.queries.deinit();
            self.mutations.deinit();
        }

        pub fn registerQuery(self: *Dispatcher, procName: []const u8, handler: Handler) !void {
            try self.queries.put(procName, handler);
        }

        pub fn registerMutation(self: *Dispatcher, procName: []const u8, handler: Handler) !void {
            try self.mutations.put(procName, handler);
        }

        pub fn handleHttp(self: *const Dispatcher, ctx: *routerMod.Context) !routerMod.Response {
            const slash = std.mem.lastIndexOfScalar(u8, ctx.path, '/') orelse return .{
                .status = 404,
                .body = try formatError(ctx.allocator, 404, "NOT_FOUND", "invalid tRPC path"),
                .contentType = "application/json",
            };
            const procName = ctx.path[slash + 1 ..];
            const isQuery = ctx.method == .GET;
            const table = if (isQuery) &self.queries else &self.mutations;

            // tRPC HTTP batching: comma-separated procedure names with `?batch=1`.
            const isBatch = (ctx.queryParam("batch") != null) or (std.mem.indexOfScalar(u8, procName, ',') != null);
            if (isBatch) {
                var out: std.Io.Writer.Allocating = .init(ctx.allocator);
                errdefer out.deinit();
                try out.writer.writeByte('[');
                var count: usize = 0;
                var parts = std.mem.splitScalar(u8, procName, ',');
                while (parts.next()) |name| {
                    if (count >= 64) {
                        out.deinit();
                        return .{
                            .status = 400,
                            .body = try formatError(ctx.allocator, 400, "BAD_REQUEST", "tRPC batch exceeds limit"),
                            .contentType = "application/json",
                        };
                    }
                    if (count > 0) try out.writer.writeByte(',');
                    const handler = table.get(name) orelse {
                        const errJson = try formatError(ctx.allocator, 404, "NOT_FOUND", "procedure not found");
                        defer ctx.allocator.free(errJson);
                        try out.writer.writeAll(errJson);
                        count += 1;
                        continue;
                    };
                    const dataJson = handler(ctx, null) catch |err| {
                        const errJson = try formatError(ctx.allocator, 500, "INTERNAL_SERVER_ERROR", @errorName(err));
                        defer ctx.allocator.free(errJson);
                        try out.writer.writeAll(errJson);
                        count += 1;
                        continue;
                    };
                    defer ctx.allocator.free(dataJson);
                    const okJson = try formatResult(ctx.allocator, dataJson);
                    defer ctx.allocator.free(okJson);
                    try out.writer.writeAll(okJson);
                    count += 1;
                }
                try out.writer.writeByte(']');
                return .{
                    .status = 200,
                    .body = try out.toOwnedSlice(),
                    .contentType = "application/json",
                };
            }

            const handler = table.get(procName) orelse {
                return .{
                    .status = 404,
                    .body = try formatError(ctx.allocator, 404, "NOT_FOUND", "procedure not found"),
                    .contentType = "application/json",
                };
            };
            const input: ?[]const u8 = if (isQuery) ctx.queryParam("input") else if (ctx.body.len > 0) ctx.body else null;
            const dataJson = handler(ctx, input) catch |err| {
                return .{
                    .status = 500,
                    .body = try formatError(ctx.allocator, 500, "INTERNAL_SERVER_ERROR", @errorName(err)),
                    .contentType = "application/json",
                };
            };
            defer ctx.allocator.free(dataJson);
            return .{
                .status = 200,
                .body = try formatResult(ctx.allocator, dataJson),
                .contentType = "application/json",
            };
        }
    };

    pub const Client = struct {
        http: *clientMod.Client,
        baseUrl: []const u8,

        pub fn init(http: *clientMod.Client, baseUrl: []const u8) Client {
            return .{ .http = http, .baseUrl = baseUrl };
        }

        pub fn query(self: *Client, allocator: Allocator, procName: []const u8, inputJson: ?[]const u8) !clientMod.Response {
            const url = if (inputJson) |inp| blk: {
                var enc = std.Io.Writer.Allocating.init(allocator);
                defer enc.deinit();
                const hex = "0123456789ABCDEF";
                for (inp) |ch| {
                    if (std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_' or ch == '.' or ch == '~') {
                        try enc.writer.writeByte(ch);
                    } else {
                        try enc.writer.writeAll(&.{ '%', hex[ch >> 4], hex[ch & 0x0F] });
                    }
                }
                break :blk try std.fmt.allocPrint(allocator, "{s}/{s}?input={s}", .{ self.baseUrl, procName, enc.written() });
            } else try std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.baseUrl, procName });
            defer allocator.free(url);
            return self.http.get(url, .{});
        }

        pub fn mutate(self: *Client, allocator: Allocator, procName: []const u8, inputJson: []const u8) !clientMod.Response {
            const url = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ self.baseUrl, procName });
            defer allocator.free(url);
            return self.http.post(url, .{
                .body = inputJson,
                .contentType = "application/json",
            });
        }

        /// Calls multiple tRPC query procedures in one HTTP batch request (`?batch=1`).
        pub fn batchQuery(self: *Client, allocator: Allocator, procNames: []const []const u8) !clientMod.Response {
            var urlBuf: std.Io.Writer.Allocating = .init(allocator);
            defer urlBuf.deinit();
            try urlBuf.writer.writeAll(self.baseUrl);
            try urlBuf.writer.writeByte('/');
            for (procNames, 0..) |name, i| {
                if (i > 0) try urlBuf.writer.writeByte(',');
                try urlBuf.writer.writeAll(name);
            }
            try urlBuf.writer.writeAll("?batch=1");
            return self.http.get(urlBuf.written(), .{});
        }
    };
};

/// XML-RPC request/response/fault encoder and parser.
pub const xmlrpc = struct {
    pub const Member = struct {
        name: []const u8,
        value: Value,
    };

    pub const Value = union(enum) {
        int: i64,
        boolean: bool,
        string: []const u8,
        double: f64,
        array: []const Value,
        @"struct": []const Member,
    };

    /// Releases values allocated by `parseValue`.
    pub fn freeValue(allocator: Allocator, v: Value) void {
        switch (v) {
            .string => |s| allocator.free(s),
            .array => |items| {
                for (items) |item| freeValue(allocator, item);
                allocator.free(items);
            },
            .@"struct" => |members| {
                for (members) |m| {
                    allocator.free(m.name);
                    freeValue(allocator, m.value);
                }
                allocator.free(members);
            },
            else => {},
        }
    }

    fn writeEscaped(writer: *std.Io.Writer, s: []const u8) !void {
        for (s) |c| {
            switch (c) {
                '<' => try writer.writeAll("&lt;"),
                '>' => try writer.writeAll("&gt;"),
                '&' => try writer.writeAll("&amp;"),
                '"' => try writer.writeAll("&quot;"),
                else => try writer.writeByte(c),
            }
        }
    }

    fn writeValue(writer: *std.Io.Writer, v: Value) !void {
        try writer.writeAll("<value>");
        switch (v) {
            .int => |n| try writer.print("<int>{d}</int>", .{n}),
            .boolean => |b| try writer.print("<boolean>{d}</boolean>", .{@intFromBool(b)}),
            .string => |s| {
                try writer.writeAll("<string>");
                try writeEscaped(writer, s);
                try writer.writeAll("</string>");
            },
            .double => |d| try writer.print("<double>{d}</double>", .{d}),
            .array => |items| {
                try writer.writeAll("<array><data>");
                for (items) |item| try writeValue(writer, item);
                try writer.writeAll("</data></array>");
            },
            .@"struct" => |members| {
                try writer.writeAll("<struct>");
                for (members) |m| {
                    try writer.writeAll("<member><name>");
                    try writeEscaped(writer, m.name);
                    try writer.writeAll("</name>");
                    try writeValue(writer, m.value);
                    try writer.writeAll("</member>");
                }
                try writer.writeAll("</struct>");
            },
        }
        try writer.writeAll("</value>");
    }

    const maxParseDepth: usize = 32;

    /// Parses one `<value>...</value>` element recursively (supports `int`/`i4`,
    /// `boolean`, `string`, `double`, `array`, and `struct`). Caller frees with `freeValue`.
    pub fn parseValue(allocator: Allocator, xml: []const u8) !Value {
        return parseValueDepth(allocator, xml, 0);
    }

    fn parseValueDepth(allocator: Allocator, xml: []const u8, depth: usize) !Value {
        if (depth >= maxParseDepth) return error.InvalidXmlRpc;
        const start = (std.mem.indexOf(u8, xml, "<value>") orelse return error.InvalidXmlRpc) + "<value>".len;
        const inner = std.mem.trim(u8, xml[start..], " \t\r\n");

        if (std.mem.startsWith(u8, inner, "<int>") or std.mem.startsWith(u8, inner, "<i4>")) {
            const isI4 = std.mem.startsWith(u8, inner, "<i4>");
            const openTag = if (isI4) "<i4>" else "<int>";
            const closeTag = if (isI4) "</i4>" else "</int>";
            const end = std.mem.indexOf(u8, inner, closeTag) orelse return error.InvalidXmlRpc;
            return .{ .int = try std.fmt.parseInt(i64, std.mem.trim(u8, inner[openTag.len..end], " \t"), 10) };
        }
        if (std.mem.startsWith(u8, inner, "<boolean>")) {
            const end = std.mem.indexOf(u8, inner, "</boolean>") orelse return error.InvalidXmlRpc;
            const v = std.mem.trim(u8, inner["<boolean>".len..end], " \t");
            return .{ .boolean = std.mem.eql(u8, v, "1") or std.ascii.eqlIgnoreCase(v, "true") };
        }
        if (std.mem.startsWith(u8, inner, "<double>")) {
            const end = std.mem.indexOf(u8, inner, "</double>") orelse return error.InvalidXmlRpc;
            return .{ .double = try std.fmt.parseFloat(f64, std.mem.trim(u8, inner["<double>".len..end], " \t")) };
        }
        if (std.mem.startsWith(u8, inner, "<string>")) {
            const end = std.mem.indexOf(u8, inner, "</string>") orelse return error.InvalidXmlRpc;
            return .{ .string = try unescapeAlloc(allocator, inner["<string>".len..end]) };
        }
        if (std.mem.startsWith(u8, inner, "<array>")) {
            const dataStart = (std.mem.indexOf(u8, inner, "<data>") orelse return error.InvalidXmlRpc) + "<data>".len;
            const dataEnd = std.mem.indexOfPos(u8, inner, dataStart, "</data>") orelse return error.InvalidXmlRpc;
            var items = std.ArrayList(Value).empty;
            errdefer {
                for (items.items) |it| freeValue(allocator, it);
                items.deinit(allocator);
            }
            var pos: usize = dataStart;
            while (pos < dataEnd) {
                const vStart = std.mem.indexOfPos(u8, inner, pos, "<value>") orelse break;
                if (vStart >= dataEnd) break;
                const vEnd = try findMatchingValueClose(inner, vStart);
                if (vEnd > dataEnd) return error.InvalidXmlRpc;
                const val = try parseValueDepth(allocator, inner[vStart..vEnd], depth + 1);
                errdefer freeValue(allocator, val);
                try items.append(allocator, val);
                pos = vEnd;
            }
            return .{ .array = try items.toOwnedSlice(allocator) };
        }
        if (std.mem.startsWith(u8, inner, "<struct>")) {
            const sStart = "<struct>".len;
            const sEnd = findMatchingTagClose(inner, 0, "<struct>", "</struct>") catch return error.InvalidXmlRpc;
            var members = std.ArrayList(Member).empty;
            errdefer {
                for (members.items) |m| {
                    allocator.free(m.name);
                    freeValue(allocator, m.value);
                }
                members.deinit(allocator);
            }
            var pos: usize = sStart;
            while (pos < sEnd) {
                const mStart = std.mem.indexOfPos(u8, inner, pos, "<member>") orelse break;
                if (mStart >= sEnd) break;
                const nStart = (std.mem.indexOfPos(u8, inner, mStart, "<name>") orelse return error.InvalidXmlRpc) + "<name>".len;
                if (nStart > sEnd) return error.InvalidXmlRpc;
                const nEnd = std.mem.indexOfPos(u8, inner, nStart, "</name>") orelse return error.InvalidXmlRpc;
                if (nEnd > sEnd) return error.InvalidXmlRpc;
                const vStart = std.mem.indexOfPos(u8, inner, nEnd, "<value>") orelse return error.InvalidXmlRpc;
                if (vStart >= sEnd) return error.InvalidXmlRpc;
                const vEnd = try findMatchingValueClose(inner, vStart);
                if (vEnd > sEnd) return error.InvalidXmlRpc;
                const name = try unescapeAlloc(allocator, inner[nStart..nEnd]);
                errdefer allocator.free(name);
                const val = try parseValueDepth(allocator, inner[vStart..vEnd], depth + 1);
                errdefer freeValue(allocator, val);
                try members.append(allocator, .{ .name = name, .value = val });
                const mEnd = std.mem.indexOfPos(u8, inner, vEnd, "</member>") orelse return error.InvalidXmlRpc;
                if (mEnd > sEnd) return error.InvalidXmlRpc;
                pos = mEnd + "</member>".len;
            }
            return .{ .@"struct" = try members.toOwnedSlice(allocator) };
        }
        return error.InvalidXmlRpc;
    }

    fn findMatchingValueClose(xml: []const u8, start: usize) !usize {
        return (try findMatchingTagClose(xml, start, "<value>", "</value>")) + "</value>".len;
    }

    fn findMatchingTagClose(xml: []const u8, start: usize, openTag: []const u8, closeTag: []const u8) !usize {
        var depth: usize = 0;
        var pos: usize = start;
        while (pos < xml.len) {
            const nextOpen = std.mem.indexOfPos(u8, xml, pos, openTag);
            const nextClose = std.mem.indexOfPos(u8, xml, pos, closeTag) orelse return error.InvalidXmlRpc;
            if (nextOpen != null and nextOpen.? < nextClose) {
                depth += 1;
                pos = nextOpen.? + openTag.len;
            } else {
                depth -= 1;
                if (depth == 0) return nextClose;
                pos = nextClose + closeTag.len;
            }
        }
        return error.InvalidXmlRpc;
    }

    fn unescapeAlloc(allocator: Allocator, s: []const u8) ![]u8 {
        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(allocator);
        var i: usize = 0;
        while (i < s.len) {
            if (std.mem.startsWith(u8, s[i..], "&lt;")) {
                try out.append(allocator, '<');
                i += 4;
            } else if (std.mem.startsWith(u8, s[i..], "&gt;")) {
                try out.append(allocator, '>');
                i += 4;
            } else if (std.mem.startsWith(u8, s[i..], "&amp;")) {
                try out.append(allocator, '&');
                i += 5;
            } else if (std.mem.startsWith(u8, s[i..], "&quot;")) {
                try out.append(allocator, '"');
                i += 6;
            } else if (std.mem.startsWith(u8, s[i..], "&apos;")) {
                try out.append(allocator, '\'');
                i += 6;
            } else {
                try out.append(allocator, s[i]);
                i += 1;
            }
        }
        return out.toOwnedSlice(allocator);
    }

    pub fn formatCall(allocator: Allocator, methodName: []const u8, params: []const Value) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        errdefer out.deinit();
        try out.writer.writeAll("<?xml version=\"1.0\"?><methodCall><methodName>");
        try writeEscaped(&out.writer, methodName);
        try out.writer.writeAll("</methodName><params>");
        for (params) |p| {
            try out.writer.writeAll("<param>");
            try writeValue(&out.writer, p);
            try out.writer.writeAll("</param>");
        }
        try out.writer.writeAll("</params></methodCall>");
        return out.toOwnedSlice();
    }

    pub fn formatResponse(allocator: Allocator, value: Value) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        errdefer out.deinit();
        try out.writer.writeAll("<?xml version=\"1.0\"?><methodResponse><params><param>");
        try writeValue(&out.writer, value);
        try out.writer.writeAll("</param></params></methodResponse>");
        return out.toOwnedSlice();
    }

    pub fn formatFault(allocator: Allocator, faultCode: i32, faultString: []const u8) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(allocator);
        errdefer out.deinit();
        try out.writer.print(
            "<?xml version=\"1.0\"?><methodResponse><fault><value><struct>" ++
                "<member><name>faultCode</name><value><int>{d}</int></value></member>" ++
                "<member><name>faultString</name><value><string>",
            .{faultCode},
        );
        try writeEscaped(&out.writer, faultString);
        try out.writer.writeAll("</string></value></member></struct></value></fault></methodResponse>");
        return out.toOwnedSlice();
    }

    /// Extracts `<methodName>...</methodName>` from an XML-RPC call document.
    pub fn parseMethodName(xml: []const u8) ?[]const u8 {
        const startTag = "<methodName>";
        const endTag = "</methodName>";
        const s = (std.mem.indexOf(u8, xml, startTag) orelse return null) + startTag.len;
        const e = std.mem.indexOfPos(u8, xml, s, endTag) orelse return null;
        return xml[s..e];
    }

    pub fn isFault(xml: []const u8) bool {
        return std.mem.indexOf(u8, xml, "<fault>") != null;
    }

    /// XML-RPC method handler returning a typed `Value` (strings allocated with `ctx.allocator`).
    pub const Handler = *const fn (ctx: *routerMod.Context, callXml: []const u8) anyerror!Value;

    /// Instance-owned XML-RPC server dispatcher (inject via `ctx.userData`).
    pub const Dispatcher = struct {
        methods: std.StringHashMap(Handler),

        pub fn init(allocator: Allocator) Dispatcher {
            return .{ .methods = std.StringHashMap(Handler).init(allocator) };
        }

        pub fn deinit(self: *Dispatcher) void {
            self.methods.deinit();
        }

        pub fn register(self: *Dispatcher, methodName: []const u8, handler: Handler) !void {
            try self.methods.put(methodName, handler);
        }

        pub fn handleHttp(self: *const Dispatcher, ctx: *routerMod.Context) !routerMod.Response {
            const name = parseMethodName(ctx.body) orelse {
                return .{
                    .status = 200,
                    .body = try formatFault(ctx.allocator, -32700, "missing methodName"),
                    .contentType = "text/xml",
                };
            };
            const handler = self.methods.get(name) orelse {
                return .{
                    .status = 200,
                    .body = try formatFault(ctx.allocator, -32601, "method not found"),
                    .contentType = "text/xml",
                };
            };
            const val = handler(ctx, ctx.body) catch |err| {
                return .{
                    .status = 200,
                    .body = try formatFault(ctx.allocator, -32603, @errorName(err)),
                    .contentType = "text/xml",
                };
            };
            return .{
                .status = 200,
                .body = try formatResponse(ctx.allocator, val),
                .contentType = "text/xml",
            };
        }
    };

    pub const Client = struct {
        http: *clientMod.Client,
        url: []const u8,

        pub fn init(http: *clientMod.Client, url: []const u8) Client {
            return .{ .http = http, .url = url };
        }

        pub fn call(self: *Client, allocator: Allocator, methodName: []const u8, params: []const Value) !clientMod.Response {
            const body = try formatCall(allocator, methodName, params);
            defer allocator.free(body);
            return self.http.post(self.url, .{
                .body = body,
                .contentType = "text/xml",
            });
        }
    };
};

/// WebTransport extended-CONNECT validation and HTTP Datagram framing (RFC 9297).
/// Reuses `protocols.quic.varint`.
pub const webtransport = struct {
    pub const protocolToken = "webtransport";

    /// Returns true when headers represent a valid HTTP/3 extended-CONNECT WebTransport request.
    pub fn isSessionRequest(method: []const u8, protocol: ?[]const u8) bool {
        return std.mem.eql(u8, method, "CONNECT") and
            if (protocol) |p| std.ascii.eqlIgnoreCase(p, protocolToken) else false;
    }

    /// Encodes an HTTP Datagram carrying a quarter-stream-id varint prefix (RFC 9297 Section 2.1).
    pub fn encodeDatagram(allocator: Allocator, sessionStreamId: u64, payload: []const u8) ![]u8 {
        if ((sessionStreamId & 0x3) != 0) return error.InvalidSessionStreamId;
        const quarterId = sessionStreamId / 4;
        var qbuf: [8]u8 = undefined;
        const qlen = try varint.encode(&qbuf, quarterId);
        const out = try allocator.alloc(u8, qlen + payload.len);
        @memcpy(out[0..qlen], qbuf[0..qlen]);
        @memcpy(out[qlen..], payload);
        return out;
    }

    pub const DecodedDatagram = struct {
        sessionStreamId: u64,
        payload: []const u8,
    };

    /// Decodes an HTTP Datagram into its session stream ID and borrowed payload slice.
    pub fn decodeDatagram(datagram: []const u8) !DecodedDatagram {
        var off: usize = 0;
        const quarterId = try varint.decode(datagram, &off);
        const sessionStreamId = std.math.mul(u64, quarterId, 4) catch return error.InvalidQuarterStreamId;
        if (sessionStreamId >= (@as(u64, 1) << 62)) return error.InvalidQuarterStreamId;
        return .{
            .sessionStreamId = sessionStreamId,
            .payload = datagram[off..],
        };
    }
};

test "jsonrpc 2.0 dispatch handles call, notification, batch, and errors" {
    const a = std.testing.allocator;
    const Handlers = struct {
        fn add(ctx: *routerMod.Context, params: ?std.json.Value) anyerror![]u8 {
            const arr = (params orelse return error.MissingParams).array.items;
            const sum = arr[0].integer + arr[1].integer;
            return std.fmt.allocPrint(ctx.allocator, "{d}", .{sum});
        }
    };
    var d = jsonrpc.Dispatcher.init(a);
    defer d.deinit();
    try d.register("add", Handlers.add);

    var ctx = routerMod.Context{ .allocator = a, .io = std.Io.Threaded.global_single_threaded.io(), .method = .POST, .path = "/rpc" };

    const r1 = (try d.dispatch(&ctx, "{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":[2,3],\"id\":1}")).?;
    defer a.free(r1);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"result\":5,\"id\":1}", r1);

    try std.testing.expect((try d.dispatch(&ctx, "{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":[1,2]}")) == null);

    const r2 = (try d.dispatch(&ctx, "{\"jsonrpc\":\"2.0\",\"method\":\"nope\",\"id\":\"x\"}")).?;
    defer a.free(r2);
    try std.testing.expect(std.mem.indexOf(u8, r2, "-32601") != null);

    const batch = (try d.dispatch(&ctx, "[{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":[4,5],\"id\":2},{\"jsonrpc\":\"2.0\",\"method\":\"add\",\"params\":[1,1]}]")).?;
    defer a.free(batch);
    try std.testing.expectEqualStrings("[{\"jsonrpc\":\"2.0\",\"result\":9,\"id\":2}]", batch);
}

test "grpc and grpc-web binary, text, trailer, and health frames roundtrip" {
    const a = std.testing.allocator;
    const raw = try grpc.encodeEnvelope(a, "hello-grpc", false);
    defer a.free(raw);
    const gz = try grpc.encodeEnvelope(a, "hello-compressed-grpc-payload", true);
    defer a.free(gz);
    const trl = try grpc.encodeTrailerFrame(a, .ok, null);
    defer a.free(trl);

    var combined = std.ArrayList(u8).empty;
    defer combined.deinit(a);
    try combined.appendSlice(a, raw);
    try combined.appendSlice(a, gz);
    try combined.appendSlice(a, trl);

    const b64 = try grpc.encodeWebText(a, combined.items);
    defer a.free(b64);
    const decoded = try grpc.decodeWebText(a, b64);
    defer a.free(decoded);

    var it = grpc.EnvelopeIterator{ .buf = decoded };
    const e1 = (try it.next()).?;
    try std.testing.expect(!e1.compressed and !e1.isTrailer);
    const p1 = try grpc.decodePayload(a, e1);
    defer a.free(p1);
    try std.testing.expectEqualStrings("hello-grpc", p1);

    const e2 = (try it.next()).?;
    try std.testing.expect(e2.compressed);
    const p2 = try grpc.decodePayload(a, e2);
    defer a.free(p2);
    try std.testing.expectEqualStrings("hello-compressed-grpc-payload", p2);

    const e3 = (try it.next()).?;
    try std.testing.expect(e3.isTrailer);
    try std.testing.expect(std.mem.indexOf(u8, e3.payload, "grpc-status:0") != null);
    try std.testing.expect((try it.next()) == null);

    const health = try grpc.encodeHealthCheckResponse(a, .serving);
    defer a.free(health);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 2, 0x08, 0x01 }, health);
}

test "connect, trpc, xmlrpc, and webtransport codecs work end-to-end" {
    const a = std.testing.allocator;

    const eos = try connect.encodeEndStream(a, .not_found, "missing user");
    defer a.free(eos);
    try std.testing.expectEqual(@as(u8, 0x02), eos[0]);
    try std.testing.expect(std.mem.indexOf(u8, eos[5..], "not_found") != null);
    try std.testing.expectEqual(@as(u16, 404), connect.ErrorCode.not_found.httpStatus());

    const trpcOk = try trpc.formatResult(a, "{\"id\":1}");
    defer a.free(trpcOk);
    try std.testing.expectEqualStrings("{\"result\":{\"data\":{\"id\":1}}}", trpcOk);

    const callXml = try xmlrpc.formatCall(a, "math.add", &.{ .{ .int = 2 }, .{ .string = "a&b" } });
    defer a.free(callXml);
    try std.testing.expectEqualStrings("math.add", xmlrpc.parseMethodName(callXml).?);
    try std.testing.expect(std.mem.indexOf(u8, callXml, "a&amp;b") != null);
    const faultXml = try xmlrpc.formatFault(a, 42, "boom");
    defer a.free(faultXml);
    try std.testing.expect(xmlrpc.isFault(faultXml));

    try std.testing.expect(webtransport.isSessionRequest("CONNECT", "webtransport"));
    try std.testing.expect(!webtransport.isSessionRequest("GET", "webtransport"));
    const dgram = try webtransport.encodeDatagram(a, 8, "ping");
    defer a.free(dgram);
    const dec = try webtransport.decodeDatagram(dgram);
    try std.testing.expectEqual(@as(u64, 8), dec.sessionStreamId);
    try std.testing.expectEqualStrings("ping", dec.payload);
}

test "grpc reflection listServices, trpc batching, and xmlrpc nested struct/array roundtrip" {
    const a = std.testing.allocator;

    // gRPC Server Reflection v1 ListServicesResponse wire encoding
    const refl = try grpc.encodeListServicesResponse(a, &.{"demo.Echo"});
    defer a.free(refl);
    try std.testing.expectEqual(@as(u8, 0), refl[0]);
    try std.testing.expect(std.mem.indexOf(u8, refl[5..], "demo.Echo") != null);

    // tRPC batching (?batch=1 with comma-separated procedures + 404 entry)
    const TrpcHandlers = struct {
        fn ping(ctx: *routerMod.Context, _: ?[]const u8) anyerror![]u8 {
            return ctx.allocator.dupe(u8, "\"pong\"");
        }
    };
    var trpcDisp = trpc.Dispatcher.init(a);
    defer trpcDisp.deinit();
    try trpcDisp.registerQuery("ping", TrpcHandlers.ping);
    var ctx = routerMod.Context{
        .allocator = a,
        .io = std.Io.Threaded.global_single_threaded.io(),
        .method = .GET,
        .path = "/trpc/ping,missing",
        .query = "batch=1",
    };
    const batchResp = try trpcDisp.handleHttp(&ctx);
    defer a.free(batchResp.body);
    try std.testing.expectEqual(@as(u16, 200), batchResp.status);
    try std.testing.expect(std.mem.indexOf(u8, batchResp.body, "\"pong\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, batchResp.body, "NOT_FOUND") != null);

    // XML-RPC nested struct + array encode & recursive parse roundtrip
    const arrItems = [_]xmlrpc.Value{ .{ .int = 7 }, .{ .boolean = true }, .{ .string = "x&y" } };
    const members = [_]xmlrpc.Member{
        .{ .name = "list", .value = .{ .array = &arrItems } },
        .{ .name = "pi", .value = .{ .double = 3.5 } },
    };
    const xml = try xmlrpc.formatResponse(a, .{ .@"struct" = &members });
    defer a.free(xml);
    const parsed = try xmlrpc.parseValue(a, xml);
    defer xmlrpc.freeValue(a, parsed);
    try std.testing.expectEqual(@as(usize, 2), parsed.@"struct".len);
    try std.testing.expectEqualStrings("list", parsed.@"struct"[0].name);
    try std.testing.expectEqual(@as(i64, 7), parsed.@"struct"[0].value.array[0].int);
    try std.testing.expect(parsed.@"struct"[0].value.array[1].boolean);
    try std.testing.expectEqualStrings("x&y", parsed.@"struct"[0].value.array[2].string);
    try std.testing.expectEqual(@as(f64, 3.5), parsed.@"struct"[1].value.double);
}

test "xmlrpc enforces nesting depth and grpc trailers strip CRLF" {
    const a = std.testing.allocator;
    var deep = std.ArrayList(u8).empty;
    defer deep.deinit(a);
    for (0..40) |_| try deep.appendSlice(a, "<value><array><data>");
    try deep.appendSlice(a, "<value><int>1</int></value>");
    for (0..40) |_| try deep.appendSlice(a, "</data></array></value>");
    try std.testing.expectError(error.InvalidXmlRpc, xmlrpc.parseValue(a, deep.items));

    const trl = try grpc.encodeTrailerFrame(a, .internal, "bad\r\ngrpc-status:0");
    defer a.free(trl);
    try std.testing.expect(std.mem.indexOf(u8, trl[5..], "\r\ngrpc-status:0") == null);
}
