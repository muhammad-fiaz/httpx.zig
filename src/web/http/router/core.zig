//! HTTP router with static, parameter, wildcard, and catch-all routes.
//!
//! Route precedence (deterministic):
//!   1. Exact/static match
//!   2. Parameter match
//!   3. Wildcard/catch-all match
//!
//! Duplicate method+path detection at registration time.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

fn typedSchema(comptime T: type) type {
    return z.custom(T, .{ .check = struct {
        fn accept(_: T) bool {
            return true;
        }
    }.accept });
}

const mimeMod = @import("../../../utils/root.zig").mime;
const mediaTypeMod = @import("../../../utils/root.zig").mime;
const Method = @import("../../../common/http/root.zig").method.Method;
const patternMod = @import("pattern.zig");
pub const pattern = patternMod;
pub const metadata = @import("metadata.zig");
const Pattern = patternMod.Pattern;
const SegmentKind = patternMod.SegmentKind;
const parseMod = @import("../../../common/root.zig").parse;
const jsonMod = @import("../../../utils/root.zig").json;
const multipartServerMod = @import("../multipart/root.zig").server;
const addressMod = @import("../../../net/address.zig");

/// HTTP handler function type.
pub const HandlerFn = *const fn (*Context) anyerror!Response;
/// Function type: Next Fn.
pub const NextFn = *const fn (*Context) anyerror!Response;
/// Function type: Middleware Fn.
pub const MiddlewareFn = *const fn (*Context, NextFn) anyerror!Response;

/// Byte-stream transport handed to a connection-takeover handler. See
/// `common/stream.zig`: the stream borrows the connection and never closes it.
pub const UpgradeTransport = @import("../../../common/root.zig").stream.Stream;

/// Runs after the route handler returns and the HTTP layer has decided not to
/// write a normal response. `buffered` holds bytes already read past the
/// request head/body; the handler must consume them before reading further.
/// The handler runs synchronously on the connection's worker. When it
/// returns, the HTTP layer closes the connection exactly once.
pub const UpgradeHandler = *const fn (*Context, UpgradeTransport, buffered: []const u8) anyerror!void;

/// Explicit connection takeover request. Setting this on a context transfers
/// the connection to `handler`; the HTTP layer skips response serialization
/// and normal keep-alive handling.
pub const Upgrade = struct {
    handler: UpgradeHandler,
    /// Optional user data pointer. Defaults to `null`.
    userData: ?*anyopaque = null,
};

/// Typed REST result carrier for `httpx.router.Result(T)` handlers, defined
/// here rather than re-exported from `rest` so the router namespace stays
/// the single place for handler signature types.
pub fn Result(comptime T: type) type {
    return struct {
        const Self = @This();

        /// The payload type this result carries; `void` for empty responses.
        pub const ResponseBody = T;

        /// Response status. `.ok` is the explicit default for a result that
        /// does not state one.
        status: Status = .ok,
        /// Optional payload. `null` means "no body".
        body: ResultBodyField(T) = if (T == void) {} else null,
        /// Extra response headers, borrowed for the duration of the request.
        headers: []const Header = &.{},
        /// Response media type override; `null` keeps the endpoint default.
        mediaType: ?[]const u8 = null,
    };
}

/// Field type of the `body` slot: `void` for bodiless results, `?T` otherwise.
fn ResultBodyField(comptime T: type) type {
    return if (T == void) void else ?T;
}

/// Invokes the next middleware in the chain for `ctx`.
pub fn contextNext(ctx: *Context) anyerror!Response {
    return ctx.next();
}

/// A single extra response header (name excludes the trailing colon).
pub const Header = headersMod.Header;

/// Request context passed through router middleware.
pub const Context = struct {
    /// Per-request scratch allocator. Dynamic response content (bodies,
    /// header arrays) MUST come from here; the transport resets it after the
    /// response is written. Slices placed in Response are borrowed.
    allocator: Allocator,
    /// Long-lived allocator owned by the transport (the server's allocator).
    /// Handlers that keep state past the request arena's lifetime, such as a
    /// connection-takeover session, allocate here. Null means `allocator`.
    baseAllocator: ?Allocator = null,
    /// Raw request headers as provided by the transport (may be empty).
    headers: []const Header = &.{},
    /// Request trailer fields received after the body. These are separate
    /// from `headers` and valid only for this request's lifetime.
    trailers: []const Header = &.{},
    /// Decoded route parameters.
    params: [16]struct { name: []const u8, value: []const u8 } = undefined,
    /// parameter Count. Defaults to `0`.
    paramCount: usize = 0,
    path: []const u8 = "",
    /// Raw query string (without leading '?' and without fragment), populated
    /// by the server transports. Direct `match()` calls also fill it when the
    /// input path contains '?'. `queryParam()` reads this first.
    query: []const u8 = "",
    method: Method = .GET,
    /// IO context for handlers that need filesystem/network access.
    io: std.Io = undefined,
    /// Request body after transport framing has been removed.
    body: []const u8 = "",
    /// User-supplied state pointer attached to the route, enabling zero-global-state handlers.
    userData: ?*anyopaque = null,
    middlewareIndex: usize = 0,
    activeRouter: ?*anyopaque = null,
    activeHandler: ?HandlerFn = null,
    /// Route-level middleware selected by the match (runs after router
    /// middleware, before the handler). Borrowed from the matched entry.
    routeMiddleware: []const MiddlewareFn = &.{},
    routeMiddlewareIndex: usize = 0,
    /// Remote peer network address (e.g. "127.0.0.1" or "[::1]").
    peerAddress: []const u8 = "",
    /// Authenticated principal subject set by auth middleware (never from client headers).
    authenticatedSubject: ?[]const u8 = null,
    /// True if connection was established over direct TLS / HTTPS.
    isTls: bool = false,
    /// Whether reverse proxy forwarded headers (X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host) are trusted.
    trustForwarded: bool = false,
    /// Proxy IPs/CIDRs whose entries are skipped when resolving the client
    /// from an X-Forwarded-For chain.
    trustedProxies: []const []const u8 = &.{},
    /// Set by a handler that takes over the connection (WebSocket upgrade,
    /// custom protocol). The transport skips normal response writing.
    upgrade: ?Upgrade = null,
    /// Internal dispatch state so router middleware still wraps 405 / auto-OPTIONS.
    dispatchAllowMethods: [9]Method = undefined,
    dispatchAllowCount: u8 = 0,
    dispatchOptionsAuto: bool = false,

    /// Requests connection takeover. The route handler should return
    /// immediately afterwards; its `Response` is ignored. `handler` runs after
    /// the handler returns, with any already-buffered bytes preserved.
    pub fn takeOver(self: *Context, upgradeValue: Upgrade) void {
        self.upgrade = upgradeValue;
    }

    /// Invokes the next middleware in the pipeline, or the route handler if at the end.
    /// Order is deterministic: router middleware -> route middleware -> handler.
    pub fn next(self: *Context) anyerror!Response {
        const r: *Router = @ptrCast(@alignCast(self.activeRouter orelse return error.NoRouter));
        if (self.middlewareIndex < r.middlewares.items.len) {
            const mw = r.middlewares.items[self.middlewareIndex];
            self.middlewareIndex += 1;
            return mw(self, contextNext);
        }
        if (self.routeMiddlewareIndex < self.routeMiddleware.len) {
            const mw = self.routeMiddleware[self.routeMiddlewareIndex];
            self.routeMiddlewareIndex += 1;
            return mw(self, contextNext);
        }
        if (self.activeHandler) |h| {
            return h(self);
        }
        if (self.dispatchAllowCount > 0) {
            const allowed = self.dispatchAllowMethods[0..self.dispatchAllowCount];
            if (self.dispatchOptionsAuto) {
                return r.methodNotAllowedResponse(self, allowed, 204, "");
            }
            return r.methodNotAllowedResponse(self, allowed, 405, "Method Not Allowed");
        }
        return r.notFoundResponse(self);
    }

    /// Returns the decoded route parameter named `name`, or `null`.
    pub fn param(self: *const Context, name: []const u8) ?[]const u8 {
        for (self.params[0..self.paramCount]) |p| {
            if (std.mem.eql(u8, p.name, name)) return p.value;
        }
        return null;
    }

    /// Percent-decodes a matched path parameter into `self.allocator`.
    /// Returns `null` when the parameter is absent or allocation fails.
    pub fn paramDecoded(self: *const Context, name: []const u8) ?[]const u8 {
        const raw = self.param(name) orelse return null;
        if (std.mem.indexOfScalar(u8, raw, '%') == null) return raw;
        const buf = self.allocator.alloc(u8, raw.len) catch return null;
        const decoded = parseMod.percentDecode(buf, raw) catch return null;
        return decoded;
    }

    /// Typed path-parameter accessors. Return null when the parameter is
    /// absent or fails conversion.
    pub fn paramInt(self: *const Context, name: []const u8) ?i64 {
        const v = self.param(name) orelse return null;
        return std.fmt.parseInt(i64, v, 10) catch null;
    }

    /// Parses the route parameter named `name` as `u64`, or returns `null`.
    pub fn paramUint(self: *const Context, name: []const u8) ?u64 {
        const v = self.param(name) orelse return null;
        return std.fmt.parseInt(u64, v, 10) catch null;
    }

    /// Parses the route parameter named `name` as `f64`, or returns `null`.
    pub fn paramFloat(self: *const Context, name: []const u8) ?f64 {
        const v = self.param(name) orelse return null;
        return std.fmt.parseFloat(f64, v) catch null;
    }

    /// Parses the route parameter named `name` as a boolean, or returns `null`.
    pub fn paramBool(self: *const Context, name: []const u8) ?bool {
        const v = self.param(name) orelse return null;
        if (std.mem.eql(u8, v, "true")) return true;
        if (std.mem.eql(u8, v, "false")) return false;
        return null;
    }

    /// Fills a user struct from matched path parameters (optional Level 2
    /// type safety; plain `param()` stays allocation-free and simple).
    /// Field names must match parameter names. Supported field types: ints,
    /// uints, floats, bools, `[]const u8` (borrowed), and optionals of
    /// those (missing -> null). Anything else is a compile error.
    pub fn bindParams(self: *const Context, comptime T: type) ParamError!T {
        const info = @typeInfo(T);
        if (info != .@"struct") @compileError("bindParams requires a struct type");
        const structInfo = info.@"struct";
        var out: T = undefined;
        inline for (structInfo.field_names, structInfo.field_types, structInfo.field_attrs) |fname, FType, fattrs| {
            const FT = FType;
            const fti = @typeInfo(FT);
            const isOptional = fti == .optional;
            const inner = if (isOptional) @typeInfo(fti.optional.child) else fti;
            const raw = self.param(fname);
            if (raw == null and isOptional) {
                @field(out, fname) = null;
            } else if (raw == null and fattrs.default_value_ptr != null) {
                const dvPtr: *const FT = @ptrCast(@alignCast(fattrs.default_value_ptr.?));
                @field(out, fname) = dvPtr.*;
            } else if (raw == null) {
                return ParamError.MissingParam;
            } else {
                const v = raw.?;
                switch (inner) {
                    .int => {
                        const ChildT = if (isOptional) fti.optional.child else FT;
                        const parsed = std.fmt.parseInt(ChildT, v, 10) catch return ParamError.InvalidParamValue;
                        @field(out, fname) = parsed;
                    },
                    .float => {
                        const ChildT = if (isOptional) fti.optional.child else FT;
                        const parsed = std.fmt.parseFloat(ChildT, v) catch return ParamError.InvalidParamValue;
                        @field(out, fname) = parsed;
                    },
                    .bool => {
                        const b = if (std.mem.eql(u8, v, "true"))
                            true
                        else if (std.mem.eql(u8, v, "false"))
                            false
                        else
                            return ParamError.InvalidParamValue;
                        @field(out, fname) = b;
                    },
                    .pointer => |ptr| {
                        if (ptr.size == .slice and ptr.child == u8) {
                            @field(out, fname) = v;
                        } else return ParamError.UnsupportedField;
                    },
                    .optional => return ParamError.UnsupportedField, // nested optionals unsupported
                    else => @compileError("bindParams: unsupported field type for '" ++ fname ++ "'"),
                }
            }
        }
        return out;
    }

    /// Case-insensitive single-header lookup; returns the first match.
    pub fn header(self: *const Context, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }

    /// Parses the buffered request body as multipart/form-data. The returned
    /// form must be deinitialized with its own allocator (normally
    /// `ctx.allocator`).
    pub fn multipart(
        self: *Context,
        options: anytype,
    ) multipartServerMod.Error!multipartServerMod.Form {
        const parsedOpts: multipartServerMod.Options = blk: {
            const OptsType = @TypeOf(options);
            if (OptsType == multipartServerMod.Options) break :blk options;
            var o = multipartServerMod.Options{};
            const info = @typeInfo(OptsType);
            if (info == .@"struct") {
                inline for (info.@"struct".field_names) |fname| {
                    if (@hasField(multipartServerMod.Options, fname)) {
                        @field(o, fname) = @field(options, fname);
                    }
                }
            }
            break :blk o;
        };
        const ct = self.header("Content-Type") orelse return error.MissingContentType;
        return multipartServerMod.parse(self.allocator, self.io, self.body, ct, parsedOpts);
    }

    /// One field from an `application/x-www-form-urlencoded` request body,
    /// returned raw (allocation-free, like `queryParam`).
    pub fn formValue(self: *const Context, name: []const u8) ?[]const u8 {
        return lookupQuery(self.body, name);
    }

    /// Decodes an `application/x-www-form-urlencoded` body into struct `T`,
    /// percent-decoding each value. Field names are matched exactly (quoted
    /// identifiers included); missing required fields are an error, unknown
    /// keys are ignored. Decoded strings borrow `ctx.allocator` and stay
    /// valid until the request ends.
    pub fn form(self: *const Context, comptime T: type) !T {
        const info = @typeInfo(T);
        if (info != .@"struct") @compileError("form requires a struct type");
        const structInfo = info.@"struct";
        var out: T = undefined;
        const scratch = try self.allocator.alloc(u8, self.body.len);
        var cursor: usize = 0;
        inline for (structInfo.field_names, structInfo.field_types, structInfo.field_attrs) |fname, FType, fattrs| {
            const FT = FType;
            const fti = @typeInfo(FT);
            const isOptional = fti == .optional;
            const raw = self.formValue(fname);
            if (raw == null and isOptional) {
                @field(out, fname) = null;
            } else if (raw == null and fattrs.default_value_ptr != null) {
                const dvPtr: *const FT = @ptrCast(@alignCast(fattrs.default_value_ptr.?));
                @field(out, fname) = dvPtr.*;
            } else if (raw == null) {
                return error.MissingField;
            } else {
                const spaced = if (std.mem.indexOfScalar(u8, raw.?, '+')) |_| blk: {
                    const src = raw.?;
                    const tmp = scratch[cursor .. cursor + src.len];
                    for (src, 0..) |c, idx| tmp[idx] = if (c == '+') ' ' else c;
                    break :blk tmp;
                } else raw.?;
                const decoded = try parseMod.percentDecode(scratch[cursor..], spaced);
                cursor += spaced.len;
                const ChildT = if (isOptional) fti.optional.child else FT;
                @field(out, fname) = switch (@typeInfo(ChildT)) {
                    .int => try std.fmt.parseInt(ChildT, decoded, 10),
                    .float => try std.fmt.parseFloat(ChildT, decoded),
                    .bool => if (std.mem.eql(u8, decoded, "true")) true else if (std.mem.eql(u8, decoded, "false")) false else return error.InvalidValue,
                    else => decoded,
                };
            }
        }
        return out;
    }

    /// Extracts Bearer token from Authorization header if present.
    pub fn bearerToken(self: *const Context) ?[]const u8 {
        const hv = self.header("Authorization") orelse return null;
        const prefix = "Bearer ";
        if (!std.ascii.startsWithIgnoreCase(hv, prefix)) return null;
        const tok = std.mem.trim(u8, hv[prefix.len..], " ");
        if (tok.len == 0) return null;
        return tok;
    }

    /// Extracts and parses Basic Auth credentials from Authorization header if present.
    pub fn basicAuth(self: *const Context) ?struct { username: []const u8, password: []const u8 } {
        const hv = self.header("Authorization") orelse return null;
        const prefix = "Basic ";
        if (!std.ascii.startsWithIgnoreCase(hv, prefix)) return null;
        const b64 = std.mem.trim(u8, hv[prefix.len..], " ");
        const decoder = std.base64.standard.Decoder;
        const decodedLen = decoder.calcSizeForSlice(b64) catch return null;
        const buf = self.allocator.alloc(u8, decodedLen) catch return null;
        decoder.decode(buf, b64) catch return null;
        const colon = std.mem.indexOfScalar(u8, buf, ':') orelse return null;
        return .{
            .username = buf[0..colon],
            .password = buf[colon + 1 ..],
        };
    }

    /// Unified JSON handler:
    /// - If `arg` is a `type` (`comptime T: type`), deserializes the request body into `T`.
    ///   Scalars, slices, and nested values borrow `ctx.allocator` (the
    ///   per-request scratch arena) and stay valid until the request ends.
    ///   Field names are matched exactly; use Zig quoted identifiers such as
    ///   `@"user-name"` for arbitrary keys, and [`jsonValue`] for dynamic objects.
    /// - If `arg` is a value/struct, serializes and returns a JSON `Response` (200 OK).
    pub fn json(self: *const Context, arg: anytype) !if (@TypeOf(arg) == type) arg else Response {
        if (@TypeOf(arg) == type) {
            return jsonMod.decode(arg, self.allocator, self.body);
        } else {
            return self.jsonStatus(200, arg);
        }
    }

    /// Parses the request body as a dynamic JSON value. Key lookup preserves
    /// arbitrary property names (`user-name`, `@context`, `123user`).
    pub fn jsonValue(self: *const Context) !jsonMod.Value {
        return jsonMod.parse(self.allocator, self.body);
    }

    /// Renders a JSON response with a custom status code.
    pub fn jsonStatus(self: *const Context, code: u16, value: anytype) !Response {
        const T = @TypeOf(value);
        if (T == []const u8 or T == []u8) {
            return Response{
                .status = code,
                .body = value,
                .contentType = mediaTypeMod.applicationJson,
            };
        }
        const str = try std.json.Stringify.valueAlloc(self.allocator, value, .{});
        return Response{
            .status = code,
            .body = str,
            .contentType = mediaTypeMod.applicationJson,
        };
    }

    /// Renders an HTML response.
    pub fn html(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.html(content);
    }

    /// Renders an HTML response with custom status code.
    pub fn htmlStatus(self: *const Context, code: u16, content: []const u8) Response {
        _ = self;
        return .{
            .status = code,
            .body = content,
            .contentType = mediaTypeMod.textHtmlUtf8,
        };
    }

    /// Renders a native server-side template by name using the configured template engine (200 OK).
    pub fn render(self: *const Context, templateName: []const u8, data: anytype) anyerror!Response {
        return self.renderStatus(200, templateName, data);
    }

    /// Renders a native server-side template with a custom HTTP status code.
    pub fn renderStatus(self: *const Context, code: u16, templateName: []const u8, data: anytype) anyerror!Response {
        const templatesMod = @import("../../site/templates/root.zig");
        var engine: ?*templatesMod.Engine = null;
        if (self.activeRouter) |rPtr| {
            const r: *Router = @ptrCast(@alignCast(rPtr));
            if (r.templateEngine) |te| {
                engine = @ptrCast(@alignCast(te));
            }
        }
        if (engine) |eng| {
            const bodyStr = try eng.renderToString(self.allocator, templateName, data);
            return self.htmlStatus(code, bodyStr);
        }
        return error.TemplateEngineNotConfigured;
    }

    /// Formatted JSON response from a format string and arguments.
    pub fn jsonFmt(self: *const Context, comptime fmt: []const u8, args: anytype) !Response {
        const str = try std.fmt.allocPrint(self.allocator, fmt, args);
        return Response{
            .status = 200,
            .body = str,
            .contentType = mediaTypeMod.applicationJson,
        };
    }

    /// Renders a plain text response.
    pub fn text(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.text(content);
    }

    /// Renders a plain text response with custom status code.
    pub fn textStatus(self: *const Context, code: u16, content: []const u8) Response {
        _ = self;
        return .{
            .status = code,
            .body = content,
            .contentType = mediaTypeMod.textPlainUtf8,
        };
    }

    /// Renders an XML response (application/xml; charset=utf-8).
    pub fn xml(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.xml(content);
    }

    /// Renders an XML response with custom status code.
    pub fn xmlStatus(self: *const Context, code: u16, content: []const u8) Response {
        _ = self;
        return .{
            .status = code,
            .body = content,
            .contentType = "application/xml; charset=utf-8",
        };
    }

    /// Renders an RSS 2.0 XML feed response (application/rss+xml; charset=utf-8).
    pub fn rss(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.rss(content);
    }

    /// Renders an Atom XML feed response (application/atom+xml; charset=utf-8).
    pub fn atom(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.atom(content);
    }

    /// Renders a robots.txt response (text/plain; charset=utf-8).
    pub fn robots(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.robots(content);
    }

    /// Renders a sitemap.xml response (application/xml; charset=utf-8).
    pub fn sitemap(self: *const Context, content: []const u8) Response {
        _ = self;
        return Response.sitemap(content);
    }

    /// Renders a binary octet stream or custom binary payload response.
    pub fn binary(self: *const Context, bytes: []const u8, contentType: ?[]const u8) Response {
        _ = self;
        return Response.binary(bytes, contentType);
    }

    /// Renders an arbitrary custom response.
    pub fn custom(self: *const Context, statusCode: u16, contentType: ?[]const u8, content: []const u8) Response {
        _ = self;
        return Response.custom(statusCode, contentType, content);
    }

    /// HTTP Redirect response (default 302 Found or 301/307/308).
    pub fn redirect(self: *const Context, location: []const u8, code: ?u16) !Response {
        const headersSlice = try self.allocator.alloc(Header, 1);
        headersSlice[0] = .{ .name = "Location", .value = location };
        return Response{
            .status = code orelse 302,
            .body = "",
            .headers = headersSlice,
        };
    }

    /// Extract a query parameter by name from the URL.
    /// Reads the transport-populated `query` field first, then falls back to
    /// parsing `path` directly (for hand-built contexts in tests).
    pub fn queryParam(self: *const Context, name: []const u8) ?[]const u8 {
        if (self.query.len > 0) {
            if (lookupQuery(self.query, name)) |v| return v;
        }
        const path = self.path;
        if (std.mem.indexOfScalar(u8, path, '?')) |qstart| {
            var q = path[qstart + 1 ..];
            if (std.mem.indexOfScalar(u8, q, '#')) |hend| q = q[0..hend];
            if (lookupQuery(q, name)) |v| return v;
        }
        return null;
    }

    /// Percent-decodes a query parameter into `self.allocator` (treating '+' as space).
    /// Returns `null` when absent or on allocation/decode failure.
    pub fn queryParamDecoded(self: *const Context, name: []const u8) ?[]const u8 {
        const raw = self.queryParam(name) orelse return null;
        if (std.mem.indexOfAny(u8, raw, "%+") == null) return raw;
        const tmp = self.allocator.dupe(u8, raw) catch return null;
        for (tmp) |*c| {
            if (c.* == '+') c.* = ' ';
        }
        const buf = self.allocator.alloc(u8, tmp.len) catch return null;
        const decoded = parseMod.percentDecode(buf, tmp) catch return null;
        return decoded;
    }

    /// Extract a cookie value by name from the Cookie header.
    pub fn cookie(self: *const Context, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Cookie")) {
                var it = parseMod.ParamIterator.init(h.value);
                while (it.next()) |p| {
                    if (std.mem.eql(u8, p.key, name)) {
                        return p.value;
                    }
                }
            }
        }
        return null;
    }

    /// Returns the effective scheme ("https" or "http").
    /// Honors X-Forwarded-Proto only when trustForwarded is true.
    pub fn scheme(self: *const Context) []const u8 {
        if (self.trustForwarded) {
            if (self.header("X-Forwarded-Proto")) |p| {
                const trimmed = std.mem.trim(u8, p, " \t");
                if (std.ascii.eqlIgnoreCase(trimmed, "https")) return "https";
                if (std.ascii.eqlIgnoreCase(trimmed, "http")) return "http";
            }
        }
        return if (self.isTls) "https" else "http";
    }

    /// Returns the client's IP address.
    /// Forwarded headers are never consulted unless the caller has explicitly
    /// opted in via `trustForwarded`; without a peer address the result is null.
    /// When a trusted-proxy list is configured, the X-Forwarded-For chain is
    /// walked right-to-left and proxy entries are skipped, so a client cannot
    /// spoof its address by prepending a value.
    pub fn remoteAddress(self: *const Context) ?[]const u8 {
        if (self.trustForwarded) {
            if (self.header("X-Forwarded-For")) |xff| {
                if (self.trustedProxies.len == 0) {
                    if (std.mem.indexOfScalar(u8, xff, ',')) |comma| {
                        const first = std.mem.trim(u8, xff[0..comma], " \t");
                        if (first.len > 0) return first;
                    }
                    const trimmed = std.mem.trim(u8, xff, " \t");
                    if (trimmed.len > 0) return trimmed;
                } else {
                    var end = xff.len;
                    while (end > 0) {
                        var start = end;
                        while (start > 0 and xff[start - 1] != ',') start -= 1;
                        const token = std.mem.trim(u8, xff[start..end], " \t");
                        end = if (start > 0) start - 1 else 0;
                        if (token.len == 0) continue;
                        if (self.isTrustedProxy(token)) continue;
                        return token;
                    }
                }
            }
            if (self.header("X-Real-IP")) |xri| {
                const trimmed = std.mem.trim(u8, xri, " \t");
                if (trimmed.len > 0) return trimmed;
            }
        }
        if (self.peerAddress.len > 0) return self.peerAddress;
        return null;
    }

    fn isTrustedProxy(self: *const Context, candidate: []const u8) bool {
        for (self.trustedProxies) |rule| {
            if (addressMod.matchesCidr(candidate, rule)) return true;
        }
        return false;
    }

    /// Returns the authoritative host header.
    /// When trustForwarded is true, respects X-Forwarded-Host if provided.
    pub fn host(self: *const Context) ?[]const u8 {
        if (self.trustForwarded) {
            if (self.header("X-Forwarded-Host")) |h| {
                const trimmed = std.mem.trim(u8, h, " \t");
                if (trimmed.len > 0) return trimmed;
            }
        }
        return self.header("Host");
    }
};

/// HTTP response returned by a route handler.
pub const Response = struct {
    status: u16 = 200,
    body: []const u8 = "",
    /// When set, transports should emit this as Content-Type.
    contentType: ?[]const u8 = null,
    /// Additional headers; borrowed from ctx-scratch or static data. The
    /// server validates them before serialization and owns response framing
    /// (`Content-Length` and transfer coding). Supplying `Content-Encoding`
    /// marks `body` as already encoded, so content negotiation preserves it.
    headers: []const Header = &.{},

    /// Returns a `text/html` response with `content`.
    pub fn html(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = mediaTypeMod.textHtmlUtf8,
        };
    }

    /// Returns a `text/plain` response with `content`.
    pub fn text(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = mediaTypeMod.textPlainUtf8,
        };
    }

    /// Returns an `application/json` response with pre-encoded `content`.
    pub fn jsonRaw(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = mediaTypeMod.applicationJson,
        };
    }

    /// Returns an `application/xml` response with `content`.
    pub fn xml(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = "application/xml; charset=utf-8",
        };
    }

    /// Returns an `application/rss+xml` response with `content`.
    pub fn rss(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = "application/rss+xml; charset=utf-8",
        };
    }

    /// Returns an `application/atom+xml` response with `content`.
    pub fn atom(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = "application/atom+xml; charset=utf-8",
        };
    }

    /// Returns a `text/plain` response with `content` for robots.txt.
    pub fn robots(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = mediaTypeMod.textPlainUtf8,
        };
    }

    /// Returns an `application/xml` response with `content` for a sitemap.
    pub fn sitemap(content: []const u8) Response {
        return .{
            .status = 200,
            .body = content,
            .contentType = "application/xml; charset=utf-8",
        };
    }

    /// Returns an `application/octet-stream` response with `bytes`.
    pub fn binary(bytes: []const u8, contentType: ?[]const u8) Response {
        return .{
            .status = 200,
            .body = bytes,
            .contentType = contentType orelse mimeMod.octetStream,
        };
    }

    /// Returns a response with `statusCode`, optional `contentType`, and `content`.
    pub fn custom(statusCode: u16, contentType: ?[]const u8, content: []const u8) Response {
        return .{
            .status = statusCode,
            .body = content,
            .contentType = contentType,
        };
    }

    /// Returns a response with `statusCode` and no body.
    pub fn empty(statusCode: u16) Response {
        return .{
            .status = statusCode,
            .body = "",
        };
    }
};

/// Route errors.
pub const RouteError = error{
    DuplicateRoute,
    DuplicateName,
    InvalidPattern,
    UnknownRoute,
    MissingParam,
    UnknownParam,
    InvalidParamValue,
    OutOfMemory,
};

/// Route param errors.
pub const ParamError = error{
    MissingParam,
    InvalidParamValue,
    UnsupportedField,
};

const metaMod = @import("metadata.zig");
const headersMod = @import("../../../common/http/root.zig").headers;
const Status = @import("../../../common/http/root.zig").status.Status;

/// A statically declared route definition for compile-time or declarative route tables.
pub const RouteDecl = struct {
    method: Method = .GET,
    path: []const u8,
    name: ?[]const u8 = null,
    handler: ?HandlerFn = null,
    /// Route metadata.
    meta: metaMod.Metadata = .{},
    /// Route-level middleware chain.
    middleware: []const MiddlewareFn = &.{},
    /// Optional user data pointer. Defaults to `null`.
    userData: ?*anyopaque = null,
    /// Optional cleanup callback for handler user data.
    deinitData: ?*const fn (?*anyopaque) void = null,
};

/// Specific classification for detected route conflicts.
pub const ConflictReason = enum {
    /// Route path is invalid.
    invalidPath,
    /// Parameter name is empty.
    emptyParameterName,
    /// Wildcard placement is invalid.
    invalidWildcardPlacement,
    /// Unknown parameter converter.
    unknownConverter,
    /// Duplicate parameter name.
    duplicateParameter,
    /// Route has too many segments.
    tooManySegments,
    /// Path is already registered.
    duplicatePath,
    /// Route shape conflicts with another route.
    identicalShape,
    /// Route name is duplicated.
    duplicateRouteName,
};

/// Detailed report on a discovered route conflict.
pub const ConflictDetail = struct {
    method: Method,
    route1: []const u8,
    route2: []const u8 = "",
    name: ?[]const u8 = null,
    reason: ConflictReason,
    message: []const u8,
};

/// Validates an array of route declarations for conflicts and malformed patterns.
/// Operates uniformly at compile time and runtime.
pub fn validateRouteDeclarations(routes: []const RouteDecl) ?ConflictDetail {
    @setEvalBranchQuota(100_000);
    // 1. Validate individual routes
    for (routes) |r| {
        if (r.path.len == 0 or r.path[0] != '/') {
            return ConflictDetail{
                .method = r.method,
                .route1 = r.path,
                .reason = .invalidPath,
                .message = "Route path must start with '/'",
            };
        }
        if (std.mem.indexOfAny(u8, r.path, "?#") != null) {
            return ConflictDetail{
                .method = r.method,
                .route1 = r.path,
                .reason = .invalidPath,
                .message = "Route path cannot contain '?' or '#'",
            };
        }
        _ = patternMod.parsePattern(r.path) catch |err| {
            return switch (err) {
                error.EmptyParameterName => ConflictDetail{
                    .method = r.method,
                    .route1 = r.path,
                    .reason = .emptyParameterName,
                    .message = "Empty parameter name in route pattern",
                },
                error.InvalidWildcardPlacement => ConflictDetail{
                    .method = r.method,
                    .route1 = r.path,
                    .reason = .invalidWildcardPlacement,
                    .message = "Wildcard must be the final segment in route pattern",
                },
                error.UnknownConverter => ConflictDetail{
                    .method = r.method,
                    .route1 = r.path,
                    .reason = .unknownConverter,
                    .message = "Unknown converter in route pattern",
                },
                error.DuplicateParameter => ConflictDetail{
                    .method = r.method,
                    .route1 = r.path,
                    .reason = .duplicateParameter,
                    .message = "Duplicate parameter name in route pattern",
                },
                error.TooManySegments => ConflictDetail{
                    .method = r.method,
                    .route1 = r.path,
                    .reason = .tooManySegments,
                    .message = "Route pattern exceeds maximum segment count (32)",
                },
            };
        };
    }

    // 2. Pairwise conflict checks
    for (routes, 0..) |r1, i| {
        const pat1 = patternMod.parsePattern(r1.path) catch continue;
        var buf1: [512]u8 = undefined;
        const shape1 = pat1.shape(&buf1) catch continue;

        for (routes[i + 1 ..]) |r2| {
            // Check duplicate named-route identifiers
            if (r1.name) |n1| {
                if (r2.name) |n2| {
                    if (std.mem.eql(u8, n1, n2)) {
                        return ConflictDetail{
                            .method = r1.method,
                            .route1 = r1.path,
                            .route2 = r2.path,
                            .name = n1,
                            .reason = .duplicateRouteName,
                            .message = "Duplicate named-route identifier",
                        };
                    }
                }
            }

            // Same HTTP method is required for path collisions
            if (r1.method != r2.method) continue;

            // Check exact duplicate path
            if (std.mem.eql(u8, r1.path, r2.path)) {
                return ConflictDetail{
                    .method = r1.method,
                    .route1 = r1.path,
                    .route2 = r2.path,
                    .reason = .duplicatePath,
                    .message = "Duplicate route declaration with identical path and method",
                };
            }

            // Check identical parameter shape
            const pat2 = patternMod.parsePattern(r2.path) catch continue;
            var buf2: [512]u8 = undefined;
            const shape2 = pat2.shape(&buf2) catch continue;

            if (std.mem.eql(u8, shape1, shape2)) {
                return ConflictDetail{
                    .method = r1.method,
                    .route1 = r1.path,
                    .route2 = r2.path,
                    .reason = .identicalShape,
                    .message = "Conflicting route declarations resolve to identical pattern shape",
                };
            }
        }
    }

    return null;
}

/// Compile-time route conflict validator. Emits actionable @compileError if any conflicts exist.
pub fn validateRoutesComptime(comptime routes: []const RouteDecl) void {
    @setEvalBranchQuota(100_000);
    if (comptime validateRouteDeclarations(routes)) |conflict| {
        @compileError("Compile-time route conflict: " ++ conflict.message ++ " (" ++ @tagName(conflict.method) ++ " " ++ conflict.route1 ++ (if (conflict.route2.len > 0) " vs " ++ conflict.route2 else "") ++ ")");
    }
}

const RouteEntry = struct {
    method: Method,
    /// Owned copy of the registered path. Pattern segments point into this
    /// allocation, so callers may pass temporary strings.
    path: []u8,
    pattern: Pattern,
    handler: *const fn (*Context) anyerror!Response,
    priority: u32,
    /// OpenAPI documentation source; empty default keeps plain routes free.
    meta: metaMod.Metadata = .{},
    /// Route name for URL reversing (borrowed, typically a literal).
    name: ?[]const u8 = null,
    /// Route-level middleware, run after router middleware. Owned iff
    /// `ownsMiddleware`; empty for plain routes.
    middleware: []const MiddlewareFn = &.{},
    ownsMiddleware: bool = false,
    /// Optional user data pointer. Defaults to `null`.
    userData: ?*anyopaque = null,
    deinitData: ?*const fn (?*anyopaque) void = null,
};

/// Validation schema for `RouteOptions`.
const RouteOptionsSchema = z.objectOf(.{
    .meta = z.withDefault(metaMod.MetadataSchema, .{}),
    .name = z.optional(z.string(.{ .min = 1 })),
    .middleware = z.withDefault(typedSchema([]const MiddlewareFn), &.{}),
    .userData = z.withDefault(typedSchema(?*anyopaque), null),
    .deinitData = z.withDefault(typedSchema(?*const fn (?*anyopaque) void), null),
}, .{});
/// Per-route options. Everything configurable about one registration lives
/// here; `path` + `handler` stay positional as the fundamental inputs.
pub const RouteOptions = RouteOptionsSchema.Value;

/// Function type: Error Handler Fn.
pub const ErrorHandlerFn = *const fn (*Context, anyerror) anyerror!Response;

/// Validation schema for `GroupOptions`.
const GroupOptionsSchema = z.objectOf(.{
    .middleware = z.withDefault(typedSchema([]const MiddlewareFn), &.{}),
}, .{});
/// Options shared by every route in a group.
pub const GroupOptions = GroupOptionsSchema.Value;

/// Validation schema for `MountOptions`.
const MountOptionsSchema = z.objectOf(.{
    .middleware = z.withDefault(typedSchema([]const MiddlewareFn), &.{}),
}, .{});
/// Options for `mount()`.
pub const MountOptions = MountOptionsSchema.Value;

/// A prefixed view over a router. Groups compose (`group.group(...)`)
/// without allocating: prefixes and middleware chain-borrow caller memory
/// and are merged per registration into router-owned storage.
pub const Group = struct {
    router: *Router,
    parent: ?*const Group = null,
    prefix: []const u8 = "",
    /// Group-level middleware chain.
    middleware: []const MiddlewareFn = &.{},

    fn appendPrefix(self: *const Group, out: *std.ArrayList(u8), allocator: Allocator) !void {
        if (self.parent) |p| try p.appendPrefix(out, allocator);
        if (self.prefix.len == 0) return;
        if (out.items.len > 0 and out.items[out.items.len - 1] != '/') try out.append(allocator, '/');
        var seg = self.prefix;
        while (seg.len > 0 and seg[0] == '/') seg = seg[1..];
        while (seg.len > 0 and seg[seg.len - 1] == '/') seg = seg[0 .. seg.len - 1];
        if (seg.len > 0) try out.appendSlice(allocator, seg);
    }

    fn appendMiddleware(self: *const Group, out: *std.ArrayList(MiddlewareFn), allocator: Allocator) !void {
        if (self.parent) |p| try p.appendMiddleware(out, allocator);
        try out.appendSlice(allocator, self.middleware);
    }

    fn register(self: *const Group, method: Method, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        const a = self.router.allocator;
        var full = std.ArrayList(u8).empty;
        defer full.deinit(a);
        try full.append(a, '/');
        try self.appendPrefix(&full, a);
        var sub = path;
        while (sub.len > 0 and sub[0] == '/') sub = sub[1..];
        if (sub.len > 0) {
            if (full.items.len > 0 and full.items[full.items.len - 1] != '/') try full.append(a, '/');
            try full.appendSlice(a, sub);
        }
        var mw = std.ArrayList(MiddlewareFn).empty;
        defer mw.deinit(a);
        try self.appendMiddleware(&mw, a);
        try mw.appendSlice(a, opts.middleware);
        var o = opts;
        o.middleware = mw.items;
        try self.router.add(method, full.items, handler, o);
    }

    /// Registers a GET route at `path`.
    pub fn get(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.GET, path, handler, opts);
    }
    /// Registers a POST route at `path`.
    pub fn post(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.POST, path, handler, opts);
    }
    /// Registers a PUT route at `path`.
    pub fn put(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.PUT, path, handler, opts);
    }
    /// Registers a PATCH route at `path`.
    pub fn patch(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.PATCH, path, handler, opts);
    }
    /// Registers a DELETE route at `path`.
    pub fn delete(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.DELETE, path, handler, opts);
    }
    /// Registers a HEAD route at `path`.
    pub fn head(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.HEAD, path, handler, opts);
    }
    /// Registers an OPTIONS route at `path`.
    pub fn options(self: *const Group, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.register(.OPTIONS, path, handler, opts);
    }

    /// Nested group: prefixes compose (`/api` + `/users` -> `/api/users`),
    /// middleware accumulates outer-first. Borrow rules match `group()`.
    pub fn group(self: *const Group, prefix: []const u8, opts: GroupOptions) Group {
        return .{ .router = self.router, .parent = self, .prefix = prefix, .middleware = opts.middleware };
    }

    /// Mounts another router's entries under this group's prefix.
    pub fn mount(self: *const Group, prefix: []const u8, other: *Router, opts: MountOptions) RouteError!void {
        const sub = self.group(prefix, .{});
        try sub.mountRouter(other, opts);
    }

    fn mountRouter(self: *const Group, other: *Router, opts: MountOptions) RouteError!void {
        for (other.routes.items) |*entry| {
            const a = self.router.allocator;
            var full = std.ArrayList(u8).empty;
            defer full.deinit(a);
            try full.append(a, '/');
            try self.appendPrefix(&full, a);
            var sub = entry.path;
            while (sub.len > 0 and sub[0] == '/') sub = sub[1..];
            if (sub.len > 0) {
                if (full.items.len > 0 and full.items[full.items.len - 1] != '/') try full.append(a, '/');
                try full.appendSlice(a, sub);
            }
            var mw = std.ArrayList(MiddlewareFn).empty;
            defer mw.deinit(a);
            try self.appendMiddleware(&mw, a);
            try mw.appendSlice(a, opts.middleware);
            try mw.appendSlice(a, entry.middleware);
            try self.router.add(entry.method, full.items, entry.handler, .{
                .meta = entry.meta,
                .name = entry.name,
                .middleware = mw.items,
                .userData = entry.userData,
            });
        }
    }
};

/// Trailing-slash handling policy.
pub const TrailingSlash = enum {
    /// Serve paths with and without a trailing slash.
    serveBoth,
    /// Redirect to the slash form.
    redirectSlash,
    /// Redirect to the no-slash form.
    redirectNoSlash,
    /// Reject mismatched trailing slashes.
    strict,
};

const RouterConfigSchema = z.objectOf(.{
    .trailingSlash = z.withDefault(z.enumType(TrailingSlash, .{}), .serveBoth),
}, .{});
/// Router trailing-slash behavior setting.
pub const RouterConfig = RouterConfigSchema.Value;

/// HTTP router with routes and middleware.
pub const Router = struct {
    allocator: Allocator,
    /// Registered routes.
    routes: std.ArrayList(RouteEntry) = .empty,
    /// Registered middleware in order.
    middlewares: std.ArrayList(MiddlewareFn) = .empty,
    notFoundHandler: ?HandlerFn = null,
    errorHandler: ?ErrorHandlerFn = null,
    /// Custom status handlers.
    statusHandlers: std.AutoHashMap(u16, HandlerFn),
    templateEngine: ?*anyopaque = null,
    trailingSlash: TrailingSlash = .serveBoth,

    /// Creates a router from an explicit allocator and one inline `.{}`.
    pub fn init(allocator: Allocator, config: RouterConfig) Router {
        return .{
            .allocator = allocator,
            .statusHandlers = std.AutoHashMap(u16, HandlerFn).init(allocator),
            .trailingSlash = config.trailingSlash,
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Router) void {
        var freedPtrs = std.AutoHashMap(?*anyopaque, void).init(self.allocator);
        defer freedPtrs.deinit();

        for (self.routes.items, 0..) |entry, idx| {
            self.allocator.free(entry.path);
            if (entry.ownsMiddleware) self.allocator.free(entry.middleware);
            if (entry.userData != null and entry.deinitData != null) {
                var alreadyFreed = freedPtrs.contains(entry.userData);
                if (!alreadyFreed) {
                    freedPtrs.put(entry.userData, {}) catch {
                        // Fall back to linear scan when tracking map allocation fails
                        // so shared userData pointers are never double-freed on OOM.
                        for (self.routes.items[0..idx]) |prev| {
                            if (prev.userData == entry.userData and prev.deinitData != null) {
                                alreadyFreed = true;
                                break;
                            }
                        }
                    };
                }
                if (!alreadyFreed) {
                    entry.deinitData.?(entry.userData);
                }
            }
        }
        self.routes.deinit(self.allocator);
        self.middlewares.deinit(self.allocator);
        self.statusHandlers.deinit();
    }

    /// Registers a middleware that runs on all routed requests.
    pub fn use(self: *Router, mw: MiddlewareFn) !void {
        try self.middlewares.append(self.allocator, mw);
    }

    /// Sets a custom 404 Not Found handler (HTML, JSON, custom template, etc.)
    pub fn setNotFoundHandler(self: *Router, handler: HandlerFn) void {
        self.notFoundHandler = handler;
    }

    /// Sets a custom 500 / Exception handler (HTML, JSON error envelope, etc.)
    pub fn setErrorHandler(self: *Router, handler: ErrorHandlerFn) void {
        self.errorHandler = handler;
    }

    /// Sets a custom error page / response handler for a specific HTTP status code (e.g. 403, 404, 500, 502, 503).
    pub fn setStatusHandler(self: *Router, statusCode: u16, handler: HandlerFn) !void {
        try self.statusHandlers.put(statusCode, handler);
    }

    /// Registers a route table.
    ///
    /// Every declaration is validated before any route is added: a conflicting
    /// table returns `DuplicateRoute`, `DuplicateName`, or `InvalidPattern`
    /// without modifying the active route table. For build-time rejection of a
    /// comptime-known table, call `validateRoutesComptime` in a `comptime`
    /// block before registering it.
    pub fn register(self: *Router, routes: []const RouteDecl) RouteError!void {
        if (validateRouteDeclarations(routes)) |conflict| {
            return switch (conflict.reason) {
                .duplicateRouteName => RouteError.DuplicateName,
                .invalidPath, .emptyParameterName, .invalidWildcardPlacement, .unknownConverter, .duplicateParameter, .tooManySegments => RouteError.InvalidPattern,
                .duplicatePath, .identicalShape => RouteError.DuplicateRoute,
            };
        }
        for (routes) |r| {
            if (r.handler) |h| {
                try self.add(r.method, r.path, h, .{
                    .name = r.name,
                    .meta = r.meta,
                    .middleware = r.middleware,
                    .userData = r.userData,
                    .deinitData = r.deinitData,
                });
            }
        }
    }

    /// Registers a route handler for `method` and `path`.
    pub fn add(self: *Router, method: Method, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        // Registration paths must be clean patterns starting with '/'; query/fragment belong
        // to requests, never to route definitions.
        if (path.len == 0 or path[0] != '/') return RouteError.InvalidPattern;
        if (std.mem.indexOfAny(u8, path, "?#") != null) return RouteError.InvalidPattern;
        // Parse from an owned copy so pattern segments outlive the call.
        const owned = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(owned);

        const pat = patternMod.parsePattern(owned) catch |err| switch (err) {
            error.EmptyParameterName, error.InvalidWildcardPlacement, error.UnknownConverter, error.DuplicateParameter => return RouteError.InvalidPattern,
            error.TooManySegments => return RouteError.InvalidPattern,
        };

        // Check duplicates
        var buf1: [512]u8 = undefined;
        const newShape = pat.shape(&buf1) catch return RouteError.InvalidPattern;

        for (self.routes.items) |existing| {
            if (existing.method != method) continue;
            var buf2: [512]u8 = undefined;
            const existingShape = existing.pattern.shape(&buf2) catch continue;
            if (std.mem.eql(u8, newShape, existingShape)) {
                return RouteError.DuplicateRoute;
            }
        }

        if (opts.name) |n| {
            for (self.routes.items) |existing| {
                if (existing.name) |en| {
                    if (std.mem.eql(u8, en, n)) return RouteError.DuplicateName;
                }
            }
        }

        var ownedMw: []const MiddlewareFn = &.{};
        var ownsMw = false;
        if (opts.middleware.len > 0) {
            const duped = try self.allocator.dupe(MiddlewareFn, opts.middleware);
            ownedMw = duped;
            ownsMw = true;
        }
        errdefer if (ownsMw) self.allocator.free(ownedMw);

        try self.routes.append(self.allocator, .{
            .method = method,
            .path = owned,
            .pattern = pat,
            .handler = handler,
            .priority = patternMod.priorityScore(&pat),
            .meta = opts.meta,
            .name = opts.name,
            .middleware = ownedMw,
            .ownsMiddleware = ownsMw,
            .userData = opts.userData,
            .deinitData = opts.deinitData,
        });
    }

    /// All registered entries (for docs generators). Read-only view.
    pub fn entries(self: *const Router) []const RouteEntry {
        return self.routes.items;
    }

    /// Registers a GET route at `path`.
    pub fn get(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.GET, path, handler, opts);
    }

    /// True when a GET route with the same normalized shape already exists.
    /// Query strings and fragments are ignored for conflict checks.
    pub fn hasConflict(self: *Router, method: Method, path: []const u8) bool {
        const clean = cleanRequestPath(path);
        const pat = patternMod.parsePattern(clean) catch return false;
        var buf1: [512]u8 = undefined;
        const newShape = pat.shape(&buf1) catch return false;
        for (self.routes.items) |existing| {
            if (existing.method != method) continue;
            var buf2: [512]u8 = undefined;
            const existingShape = existing.pattern.shape(&buf2) catch continue;
            if (std.mem.eql(u8, newShape, existingShape)) return true;
        }
        return false;
    }

    /// Removes the first route matching method+shape. Returns true when a
    /// route was removed (releasing its owned path, middleware slice, and
    /// unshared userData). Query/fragment ignored.
    pub fn remove(self: *Router, method: Method, path: []const u8) bool {
        const clean = cleanRequestPath(path);
        const pat = patternMod.parsePattern(clean) catch return false;
        var buf1: [512]u8 = undefined;
        const target = pat.shape(&buf1) catch return false;
        for (self.routes.items, 0..) |existing, i| {
            if (existing.method != method) continue;
            var buf2: [512]u8 = undefined;
            const existingShape = existing.pattern.shape(&buf2) catch continue;
            if (std.mem.eql(u8, target, existingShape)) {
                const entry = self.routes.orderedRemove(i);
                self.allocator.free(entry.path);
                if (entry.ownsMiddleware) self.allocator.free(entry.middleware);
                if (entry.userData != null and entry.deinitData != null) {
                    var stillShared = false;
                    for (self.routes.items) |other| {
                        if (other.userData == entry.userData) {
                            stillShared = true;
                            break;
                        }
                    }
                    if (!stillShared) entry.deinitData.?(entry.userData);
                }
                return true;
            }
        }
        return false;
    }
    /// Registers a POST route at `path`.
    pub fn post(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.POST, path, handler, opts);
    }
    /// Registers a PUT route at `path`.
    pub fn put(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.PUT, path, handler, opts);
    }
    /// Registers a PATCH route at `path`.
    pub fn patch(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.PATCH, path, handler, opts);
    }
    /// Registers a DELETE route at `path`.
    pub fn delete(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.DELETE, path, handler, opts);
    }
    /// Registers a HEAD route at `path`.
    pub fn head(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.HEAD, path, handler, opts);
    }
    /// Registers an OPTIONS route at `path`.
    pub fn options(self: *Router, path: []const u8, handler: *const fn (*Context) anyerror!Response, opts: RouteOptions) RouteError!void {
        try self.add(.OPTIONS, path, handler, opts);
    }

    /// Matches a request and fills in path parameters.
    /// Returns the handler or null if no match.
    /// Query strings and fragments are stripped for matching; the extracted
    /// query is stored on the context so `queryParam()` keeps working.
    /// Request-scoped fields (headers, body, peer, TLS, trust) are preserved
    /// across the match. HEAD falls back to GET when no explicit HEAD route
    /// exists (body stripped by the transport).
    pub fn match(self: *Router, method: Method, path: []const u8, ctx: *Context) ?*const fn (*Context) anyerror!Response {
        return if (self.matchEntry(method, path, ctx)) |entry| entry.handler else null;
    }

    fn matchMethodEntry(self: *Router, method: Method, path: []const u8, ctx: *Context) ?*const RouteEntry {
        const clean = cleanRequestPath(path);
        // Preserve a transport-populated query when the match input is
        // already stripped (server path); otherwise extract from the input.
        const fromPath = queryStringOf(path);
        const query = if (fromPath.len > 0) fromPath else ctx.query;
        var best: ?*const RouteEntry = null;
        var bestScore: i64 = -1;

        for (self.routes.items) |*entry| {
            if (entry.method != method) continue;

            // Trial context for parameter extraction; carries the caller's
            // request-scoped fields so a successful match preserves them.
            var ctxParams = Context{
                .allocator = ctx.allocator,
                .baseAllocator = ctx.baseAllocator,
                .headers = ctx.headers,
                .trailers = ctx.trailers,
                .body = ctx.body,
                .path = clean,
                .query = query,
                .method = method,
                .io = ctx.io,
                .userData = entry.userData,
                .peerAddress = ctx.peerAddress,
                .isTls = ctx.isTls,
                .trustForwarded = ctx.trustForwarded,
                .trustedProxies = ctx.trustedProxies,
                .activeRouter = ctx.activeRouter,
            };

            if (matchPattern(&entry.pattern, clean, &ctxParams)) {
                const score: i64 = @intCast(entry.priority);
                if (score > bestScore) {
                    bestScore = score;
                    best = entry;
                    // Copy only the fields owned by matching. Replacing the
                    // whole Context would drop request state the transport
                    // populated (trailers, upgrade, dispatch bookkeeping, ...).
                    ctx.path = ctxParams.path;
                    ctx.query = ctxParams.query;
                    ctx.method = ctxParams.method;
                    ctx.userData = ctxParams.userData;
                    ctx.params = ctxParams.params;
                    ctx.paramCount = ctxParams.paramCount;
                    ctx.routeMiddleware = entry.middleware;
                    ctx.routeMiddlewareIndex = 0;
                }
            }
        }

        return best;
    }

    /// Rich match: returns the winning route entry (handler + middleware +
    /// metadata) instead of just the handler. Fills `ctx` params like match().
    pub fn matchEntry(self: *Router, method: Method, path: []const u8, ctx: *Context) ?*const RouteEntry {
        const orig = ctx.method;
        if (self.matchMethodEntry(method, path, ctx)) |entry| return entry;
        if (method == .HEAD) {
            if (self.matchMethodEntry(.GET, path, ctx)) |entry| {
                ctx.method = orig;
                return entry;
            }
        }
        return null;
    }

    /// Methods with a route matching `path` (any method), for 405/OPTIONS.
    /// Writes into `out` (capacity 9 covers every Method) and returns the slice.
    pub fn allowedMethods(self: *Router, path: []const u8, out: *[9]Method) []Method {
        const clean = cleanRequestPath(path);
        var count: usize = 0;
        var seen: [9]Method = undefined;
        var seenCount: usize = 0;
        var hasGet = false;
        var hasHead = false;
        for (self.routes.items) |*entry| {
            if (self.trailingSlash == .strict and !std.mem.eql(u8, clean, "/")) {
                const entryClean = cleanRequestPath(entry.path);
                if (std.mem.endsWith(u8, clean, "/") != std.mem.endsWith(u8, entryClean, "/")) {
                    continue;
                }
            }
            var already = false;
            for (seen[0..seenCount]) |m| {
                if (m == entry.method) {
                    already = true;
                    break;
                }
            }
            if (already) continue;
            var probe = Context{
                .allocator = self.allocator,
                .path = clean,
                .method = entry.method,
            };
            if (matchPattern(&entry.pattern, clean, &probe)) {
                if (entry.method == .GET) hasGet = true;
                if (entry.method == .HEAD) hasHead = true;
                if (count < out.len) {
                    out[count] = entry.method;
                    count += 1;
                }
                if (seenCount < seen.len) {
                    seen[seenCount] = entry.method;
                    seenCount += 1;
                }
            }
        }
        if (hasGet and !hasHead and count < out.len) {
            out[count] = .HEAD;
            count += 1;
        }
        return out[0..count];
    }

    /// Creates a prefixed route group. `prefix` and `opts.middleware` are
    /// borrowed for the group's lifetime (typically literals).
    pub fn group(self: *Router, prefix: []const u8, opts: GroupOptions) Group {
        return .{ .router = self, .prefix = prefix, .middleware = opts.middleware };
    }

    /// Mounts all of `other`'s routes under `prefix`, preserving methods,
    /// names, metadata, parameters, and middleware. Mounted `userData`
    /// pointers are borrowed: `other` must outlive this router (same rule
    /// as route names and metadata strings).
    pub fn mount(self: *Router, prefix: []const u8, other: *Router, opts: MountOptions) RouteError!void {
        const g = self.group(prefix, .{});
        try g.mountRouter(other, opts);
    }

    /// Writes one anonymous-struct field into `out` for `url()`.
    /// Integers/floats/bools format; strings borrow; null optionals count
    /// as missing.
    fn writeParamField(out: *std.ArrayList(u8), allocator: Allocator, params: anytype, comptime fieldName: []const u8) RouteError!void {
        if (!@hasField(@TypeOf(params), fieldName)) return RouteError.MissingParam;
        return writeParamInner(out, allocator, @field(params, fieldName));
    }

    fn writeParamInner(out: *std.ArrayList(u8), allocator: Allocator, value: anytype) RouteError!void {
        const T = @TypeOf(value);
        switch (@typeInfo(T)) {
            .int, .comptime_int => out.print(allocator, "{d}", .{value}) catch return RouteError.OutOfMemory,
            .float, .comptime_float => out.print(allocator, "{d}", .{value}) catch return RouteError.OutOfMemory,
            .bool => out.appendSlice(allocator, if (value) "true" else "false") catch return RouteError.OutOfMemory,
            .pointer => |ptr| {
                if (ptr.size == .slice and ptr.child == u8) {
                    out.appendSlice(allocator, value) catch return RouteError.OutOfMemory;
                } else if (ptr.size == .one) {
                    const childInfo = @typeInfo(ptr.child);
                    if (childInfo == .array and childInfo.array.child == u8) {
                        out.appendSlice(allocator, value[0..]) catch return RouteError.OutOfMemory;
                    } else return RouteError.InvalidParamValue;
                } else return RouteError.InvalidParamValue;
            },
            .array => |arr| {
                if (arr.child == u8) {
                    out.appendSlice(allocator, value[0..]) catch return RouteError.OutOfMemory;
                } else return RouteError.InvalidParamValue;
            },
            .optional => {
                if (value) |inner| {
                    return writeParamInner(out, allocator, inner);
                } else return RouteError.MissingParam;
            },
            else => return RouteError.InvalidParamValue,
        }
    }

    /// Builds a URL from a named route, substituting `{param}` values from
    /// `params` (a struct: ints/floats/bools formatted, strings raw).
    /// Missing, unknown, or invalid values are errors; the result is owned
    /// by the router allocator and must be freed by the caller.
    pub fn url(self: *Router, name: []const u8, params: anytype) RouteError![]u8 {
        const P = @TypeOf(params);
        if (@typeInfo(P) != .@"struct") @compileError("router.url params must be a struct, e.g. .{.id = 42}");
        const entry = for (self.routes.items) |*e| {
            if (e.name) |n| {
                if (std.mem.eql(u8, n, name)) break e;
            }
        } else return RouteError.UnknownRoute;
        var out = std.ArrayList(u8).empty;
        errdefer out.deinit(self.allocator);
        try out.append(self.allocator, '/');
        const paramsInfo = @typeInfo(P).@"struct";
        for (entry.pattern.segments[0..entry.pattern.count], 0..) |seg, i| {
            if (i > 0) try out.append(self.allocator, '/');
            switch (seg.kind) {
                .literal => try out.appendSlice(self.allocator, seg.text),
                .wildcard => {
                    var done = false;
                    inline for (paramsInfo.field_names) |fname| {
                        if (!done and std.mem.eql(u8, fname, seg.text)) {
                            try writeParamField(&out, self.allocator, params, fname);
                            done = true;
                        }
                    }
                    if (!done) return RouteError.MissingParam;
                },
                .parameter => {
                    const start = out.items.len;
                    var done = false;
                    inline for (paramsInfo.field_names) |fname| {
                        if (!done and std.mem.eql(u8, fname, seg.text)) {
                            try writeParamField(&out, self.allocator, params, fname);
                            done = true;
                        }
                    }
                    if (!done) return RouteError.MissingParam;
                    const v = out.items[start..];
                    if (seg.converter != .path and std.mem.indexOfScalar(u8, v, '/') != null) {
                        out.shrinkRetainingCapacity(start);
                        return RouteError.InvalidParamValue;
                    }
                    if (!seg.converter.matches(v)) {
                        out.shrinkRetainingCapacity(start);
                        return RouteError.InvalidParamValue;
                    }
                },
            }
        }
        // Reject unknown params: every supplied field must be consumed.
        inline for (paramsInfo.field_names) |fname| {
            var consumed = false;
            for (entry.pattern.segments[0..entry.pattern.count]) |seg| {
                if ((seg.kind == .parameter or seg.kind == .wildcard) and std.mem.eql(u8, seg.text, fname)) {
                    consumed = true;
                    break;
                }
            }
            if (!consumed) return RouteError.UnknownParam;
        }
        return out.toOwnedSlice(self.allocator) catch return RouteError.OutOfMemory;
    }

    /// Matches and dispatches the request through registered middlewares and route handler.
    /// Distinguishes 404 (no path match) from 405 (path matches another
    /// method): 405 responses carry an `Allow` header. An OPTIONS request
    /// with no explicit OPTIONS route but other methods on the path gets an
    /// automatic `204 No Content` + `Allow` response.
    pub fn dispatch(self: *Router, ctx: *Context) Response {
        const clean = cleanRequestPath(ctx.path);
        ctx.dispatchAllowCount = 0;
        ctx.dispatchOptionsAuto = false;

        // Redirects are built from the request path and become a `Location`
        // header. Reject paths that browsers could resolve as another origin
        // (scheme-relative `//host`, backslashes, or control characters).
        if ((self.trailingSlash == .redirectSlash or self.trailingSlash == .redirectNoSlash) and
            !safeRedirectPath(clean))
        {
            return Response{ .status = 400, .body = "Bad Request", .contentType = mediaTypeMod.textPlainUtf8 };
        }

        var strictMismatch = false;
        if (self.trailingSlash != .serveBoth and !std.mem.eql(u8, clean, "/")) {
            switch (self.trailingSlash) {
                .serveBoth => {},
                .redirectSlash => {
                    if (!std.mem.endsWith(u8, clean, "/")) {
                        const q = requestQuery(ctx);
                        const loc = if (q.len > 0)
                            std.fmt.allocPrint(ctx.allocator, "{s}/?{s}", .{ clean, q }) catch return Response{ .status = 500, .body = "Internal Server Error" }
                        else
                            std.fmt.allocPrint(ctx.allocator, "{s}/", .{clean}) catch return Response{ .status = 500, .body = "Internal Server Error" };
                        return ctx.redirect(loc, 301) catch return Response{ .status = 500, .body = "Internal Server Error" };
                    }
                },
                .redirectNoSlash => {
                    if (std.mem.endsWith(u8, clean, "/")) {
                        var end = clean.len;
                        while (end > 1 and clean[end - 1] == '/') end -= 1;
                        const trimmed = clean[0..end];
                        const q = requestQuery(ctx);
                        const loc = if (q.len > 0)
                            std.fmt.allocPrint(ctx.allocator, "{s}?{s}", .{ trimmed, q }) catch return Response{ .status = 500, .body = "Internal Server Error" }
                        else
                            ctx.allocator.dupe(u8, trimmed) catch return Response{ .status = 500, .body = "Internal Server Error" };
                        return ctx.redirect(loc, 301) catch return Response{ .status = 500, .body = "Internal Server Error" };
                    }
                },
                .strict => {
                    if (self.matchEntry(ctx.method, ctx.path, ctx)) |entry| {
                        const entryClean = cleanRequestPath(entry.path);
                        if (std.mem.endsWith(u8, clean, "/") != std.mem.endsWith(u8, entryClean, "/")) {
                            strictMismatch = true;
                        }
                    }
                },
            }
        }

        const maybeHandler = if (strictMismatch) null else self.match(ctx.method, ctx.path, ctx);
        if (maybeHandler == null) {
            ctx.routeMiddleware = &.{};
            ctx.routeMiddlewareIndex = 0;
            if (!strictMismatch) {
                var allowBuf: [9]Method = undefined;
                const allowed = self.allowedMethods(ctx.path, &allowBuf);
                if (allowed.len > 0) {
                    @memcpy(ctx.dispatchAllowMethods[0..allowed.len], allowed);
                    ctx.dispatchAllowCount = @intCast(allowed.len);
                    ctx.dispatchOptionsAuto = (ctx.method == .OPTIONS);
                }
            }
        }
        ctx.activeRouter = self;
        ctx.activeHandler = maybeHandler;
        ctx.middlewareIndex = 0;
        return ctx.next() catch |err| self.handleError(ctx, err);
    }

    /// Builds the router 404 response for `ctx`.
    pub fn notFoundResponse(self: *Router, ctx: *Context) Response {
        if (self.notFoundHandler) |nf| {
            return nf(ctx) catch Response{ .status = 404, .body = "Not Found", .contentType = mediaTypeMod.textPlainUtf8 };
        } else if (self.statusHandlers.get(404)) |sh| {
            return sh(ctx) catch Response{ .status = 404, .body = "Not Found", .contentType = mediaTypeMod.textPlainUtf8 };
        } else {
            return Response{ .status = 404, .body = "Not Found", .contentType = mediaTypeMod.textPlainUtf8 };
        }
    }

    fn methodNotAllowedResponse(self: *Router, ctx: *Context, allowed: []const Method, status: u16, body: []const u8) Response {
        if (self.statusHandlers.get(status)) |sh| {
            return sh(ctx) catch Response{ .status = status, .body = body };
        }
        var buf: [128]u8 = undefined;
        var pos: usize = 0;
        for (allowed, 0..) |m, i| {
            const name = m.toString();
            if (i > 0) {
                if (pos + 2 > buf.len) break;
                buf[pos] = ',';
                buf[pos + 1] = ' ';
                pos += 2;
            }
            if (pos + name.len > buf.len) break;
            @memcpy(buf[pos..][0..name.len], name);
            pos += name.len;
        }
        const allowValue = ctx.allocator.dupe(u8, buf[0..pos]) catch {
            return Response{ .status = status, .body = body };
        };
        const hs = ctx.allocator.dupe(Header, &.{.{ .name = "Allow", .value = allowValue }}) catch {
            ctx.allocator.free(allowValue);
            return Response{ .status = status, .body = body };
        };
        return Response{ .status = status, .body = body, .headers = hs };
    }

    fn handleError(self: *Router, ctx: *Context, err: anyerror) Response {
        if (self.errorHandler) |eh| {
            return eh(ctx, err) catch Response{ .status = 500, .body = "Internal Server Error", .contentType = mediaTypeMod.textPlainUtf8 };
        } else if (self.statusHandlers.get(500)) |sh| {
            return sh(ctx) catch Response{ .status = 500, .body = "Internal Server Error", .contentType = mediaTypeMod.textPlainUtf8 };
        } else {
            return Response{ .status = 500, .body = "Internal Server Error", .contentType = mediaTypeMod.textPlainUtf8 };
        }
    }
};

fn matchPattern(pat: *const Pattern, path: []const u8, ctx: *Context) bool {
    const clean = cleanRequestPath(path);
    var pathIt = std.mem.splitScalar(u8, clean, '/');
    var segIdx: usize = 0;

    while (pathIt.next()) |pathSeg| {
        if (pathSeg.len == 0) continue;

        if (segIdx >= pat.count) return false;
        const seg = pat.segments[segIdx];

        switch (seg.kind) {
            .literal => {
                if (!std.mem.eql(u8, seg.text, pathSeg)) return false;
            },
            .parameter => {
                // Typed converters reject non-conforming segments so more
                // specific routes (static, narrower types) win deterministically.
                if (!seg.converter.matches(pathSeg)) return false;
                if (ctx.paramCount < 16) {
                    ctx.params[ctx.paramCount] = .{ .name = seg.text, .value = pathSeg };
                    ctx.paramCount += 1;
                }
            },
            .wildcard => {
                // Wildcard matches everything remaining in the path from this segment on
                // (nested slugs preserved, query already stripped via clean).
                if (ctx.paramCount < 16) {
                    const segStart = @intFromPtr(pathSeg.ptr) - @intFromPtr(clean.ptr);
                    const remainder = clean[segStart..];
                    ctx.params[ctx.paramCount] = .{ .name = seg.text, .value = remainder };
                    ctx.paramCount += 1;
                }
                return true;
            },
        }
        segIdx += 1;
    }

    // All path segments consumed — check all pattern segments consumed
    return segIdx == pat.count;
}

/// Strips query string and fragment for route matching.
/// "/users/42?foo=bar#sec" -> "/users/42", "/" stays "/".
fn cleanRequestPath(path: []const u8) []const u8 {
    if (std.mem.indexOfAny(u8, path, "?#")) |idx| return path[0..idx];
    return path;
}

/// Returns the raw query string without '?' and without fragment.
fn queryStringOf(path: []const u8) []const u8 {
    const q = std.mem.indexOfScalar(u8, path, '?') orelse return "";
    var rest = path[q + 1 ..];
    if (std.mem.indexOfScalar(u8, rest, '#')) |hend| rest = rest[0..hend];
    return rest;
}

/// Prefers the transport-populated `ctx.query`, falling back to parsing
/// `ctx.path` for hand-built contexts.
fn requestQuery(ctx: *const Context) []const u8 {
    if (ctx.query.len > 0) return ctx.query;
    return queryStringOf(ctx.path);
}

/// True when `path` is a same-origin absolute path usable as a Location
/// target: exactly one leading slash, no backslash, and no control bytes.
fn safeRedirectPath(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    if (path.len > 1 and path[1] == '/') return false;
    for (path) |c| {
        if (c == '\\' or c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

fn lookupQuery(query: []const u8, name: []const u8) ?[]const u8 {
    return parseMod.lookupQuery(query, name);
}

// Tests

fn dummyHandler(ctx: *Context) anyerror!Response {
    _ = ctx;
    return Response{};
}

test "matches exact route" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/hello", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    const handler = router.match(.GET, "/hello", &ctx);
    try std.testing.expect(handler != null);
}

test "rejects duplicate GET route" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/users", dummyHandler, .{});
    try std.testing.expectError(RouteError.DuplicateRoute, router.get("/users", dummyHandler, .{}));
}

test "allows same path different methods" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/users", dummyHandler, .{});
    try router.post("/users", dummyHandler, .{});
}

test "submits and decodes form bodies" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var router = Router.init(a, .{});
    defer router.deinit();

    const Form = struct {
        name: []const u8,
        age: u32,
        active: bool,
        @"x-token": ?[]const u8 = null,
    };

    const handler = struct {
        fn handle(ctx: *Context) anyerror!Response {
            const f = ctx.form(Form) catch return ctx.textStatus(400, "bad form");
            return ctx.json(.{ .name = f.name, .age = f.age, .active = f.active, .token = f.@"x-token" orelse "" });
        }
    }.handle;

    try router.post("/submit", handler, .{});

    var ctx = Context{
        .allocator = arena.allocator(),
        .path = "/submit",
        .method = .POST,
        .body = "name=Alice+Ng&age=30&active=true&x-token=a%26b",
        .headers = &.{.{ .name = "Content-Type", .value = "application/x-www-form-urlencoded" }},
    };
    const h = router.match(.POST, "/submit", &ctx).?;
    const res = try h(&ctx);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"name\":\"Alice Ng\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"age\":30") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"active\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"token\":\"a&b\"") != null);

    try std.testing.expectEqualStrings("Alice+Ng", ctx.formValue("name").?);
    try std.testing.expect(ctx.formValue("missing") == null);
}

test "static beats parameter precedence" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/users/me", dummyHandler, .{});
    try router.get("/users/{id}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    const handler = router.match(.GET, "/users/me", &ctx);
    try std.testing.expect(handler != null);
    // The /users/me route should have won (higher priority)
    try std.testing.expectEqual(@as(usize, 0), ctx.paramCount);
}

test "extracts path parameters" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/users/{id}/posts/{post_id}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/users/42/posts/99", &ctx);
    try std.testing.expectEqualStrings("42", ctx.param("id").?);
    try std.testing.expectEqualStrings("99", ctx.param("post_id").?);
}

test "router owns registered path memory" {
    // Regression: pattern segments must not alias caller-owned temporary
    // buffers; registering a heap path and freeing it must leave the router
    // fully functional (matching, shapes, duplicate detection).
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    const temp = try a.dupe(u8, "/tmp/{name}");
    defer a.free(temp);
    try router.get(temp, dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    const handler = router.match(.GET, "/tmp/xyz", &ctx);
    try std.testing.expect(handler != null);
    try std.testing.expectEqualStrings("xyz", ctx.param("name").?);

    // Duplicate detection still works after the temp buffer is freed.
    try std.testing.expect(router.hasConflict(.GET, "/tmp/{other}"));
    try std.testing.expectError(RouteError.DuplicateRoute, router.get("/tmp/{name2}", dummyHandler, .{}));
}

test "context trusted proxy and scheme detection" {
    const a = std.testing.allocator;
    const hdrs = [_]Header{
        .{ .name = "Host", .value = "internal.local" },
        .{ .name = "X-Forwarded-Host", .value = "example.com" },
        .{ .name = "X-Forwarded-Proto", .value = "https" },
        .{ .name = "X-Forwarded-For", .value = "203.0.113.195, 127.0.0.1" },
    };

    // Case 1: Untrusted proxy (trustForwarded = false)
    {
        var ctx = Context{
            .allocator = a,
            .headers = &hdrs,
            .peerAddress = "127.0.0.1",
            .isTls = false,
            .trustForwarded = false,
        };
        try std.testing.expectEqualStrings("http", ctx.scheme());
        try std.testing.expectEqualStrings("127.0.0.1", ctx.remoteAddress().?);
        try std.testing.expectEqualStrings("internal.local", ctx.host().?);
    }

    // Untrusted requests without a peer address must not reuse forwarded
    // headers as a fallback.
    {
        var ctx = Context{
            .allocator = a,
            .headers = &hdrs,
            .isTls = false,
            .trustForwarded = false,
        };
        try std.testing.expect(ctx.remoteAddress() == null);
    }

    // Case 2: Trusted proxy (trustForwarded = true)
    {
        var ctx = Context{
            .allocator = a,
            .headers = &hdrs,
            .peerAddress = "127.0.0.1",
            .isTls = false,
            .trustForwarded = true,
        };
        try std.testing.expectEqualStrings("https", ctx.scheme());
        try std.testing.expectEqualStrings("203.0.113.195", ctx.remoteAddress().?);
        try std.testing.expectEqualStrings("example.com", ctx.host().?);
    }
}

test "matches with query string and exposes queryParam" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/users/{id}", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    const h = router.match(.GET, "/users/42?foo=bar&baz=qux", &ctx);
    try std.testing.expect(h != null);
    try std.testing.expectEqualStrings("42", ctx.param("id").?);
    try std.testing.expectEqualStrings("/users/42", ctx.path);
    try std.testing.expectEqualStrings("bar", ctx.queryParam("foo").?);
    try std.testing.expectEqualStrings("qux", ctx.queryParam("baz").?);
}

test "transport query field survives match on clean path" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/search", dummyHandler, .{});
    var ctx = Context{ .allocator = a, .path = "/search", .query = "q=zig&page=2", .method = .GET };
    const h = router.match(.GET, "/search", &ctx);
    try std.testing.expect(h != null);
    try std.testing.expectEqualStrings("zig", ctx.queryParam("q").?);
    try std.testing.expectEqualStrings("2", ctx.queryParam("page").?);
}

test "HEAD falls back to GET handler" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/asset", dummyHandler, .{});
    var ctx = Context{ .allocator = a, .method = .HEAD };
    const h = router.match(.HEAD, "/asset", &ctx);
    try std.testing.expect(h != null);
    // Original method preserved for transport body-stripping.
    try std.testing.expectEqual(Method.HEAD, ctx.method);
}

test "registration rejects query and fragment in patterns" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try std.testing.expectError(RouteError.InvalidPattern, router.get("/users?x=1", dummyHandler, .{}));
    try std.testing.expectError(RouteError.InvalidPattern, router.get("/users#frag", dummyHandler, .{}));
}

test "duplicate detection ignores query strings" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/users/{id}", dummyHandler, .{});
    try std.testing.expect(router.hasConflict(.GET, "/users/{other}?x=1"));
    try std.testing.expect(router.remove(.GET, "/users/{other}?x=1"));
    try std.testing.expect(!router.hasConflict(.GET, "/users/{id}"));
}

test "nested slugs and wildcard remainder" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/a/{x}/c/{y}", dummyHandler, .{});
    try router.get("/files/*path", dummyHandler, .{});

    var ctx1 = Context{ .allocator = a };
    _ = router.match(.GET, "/a/1/c/2", &ctx1);
    try std.testing.expectEqualStrings("1", ctx1.param("x").?);
    try std.testing.expectEqualStrings("2", ctx1.param("y").?);

    var ctx2 = Context{ .allocator = a };
    _ = router.match(.GET, "/files/a/b/c?x=1", &ctx2);
    try std.testing.expectEqualStrings("a/b/c", ctx2.param("path").?);

    // Same nested shape with different param names is a duplicate.
    try std.testing.expectError(RouteError.DuplicateRoute, router.get("/a/{p}/c/{q}", dummyHandler, .{}));
}

test "match preserves TLS and peer fields" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    try router.get("/secure", dummyHandler, .{});
    var ctx = Context{
        .allocator = a,
        .peerAddress = "10.0.0.1",
        .isTls = true,
        .trustForwarded = true,
    };
    _ = router.match(.GET, "/secure", &ctx);
    try std.testing.expect(ctx.isTls);
    try std.testing.expectEqualStrings("10.0.0.1", ctx.peerAddress);
    try std.testing.expect(ctx.trustForwarded);
}

fn idHandler(ctx: *Context) anyerror!Response {
    const id = ctx.paramInt("id") orelse return Response{ .status = 400, .body = "bad id" };
    var buf: [32]u8 = undefined;
    const body = try std.fmt.bufPrint(&buf, "id={d}", .{id});
    return .{ .status = 200, .body = try ctx.allocator.dupe(u8, body) };
}

test "typed int parameter converts and rejects" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{id:int}", idHandler, .{});

    var ctx = Context{ .allocator = a };
    const h = router.match(.GET, "/users/42", &ctx);
    try std.testing.expect(h != null);
    try std.testing.expectEqual(@as(?i64, 42), ctx.paramInt("id"));
    try std.testing.expectEqual(@as(?u64, 42), ctx.paramUint("id"));
    try std.testing.expectEqual(@as(?f64, 42.0), ctx.paramFloat("id"));

    var bad = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/users/abc", &bad) == null);
    try std.testing.expect(router.match(.GET, "/users/4.5", &bad) == null);
    try std.testing.expect(ctx.paramBool("id") == null);
}

test "uint/float/bool converters" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/u/{n:uint}", dummyHandler, .{});
    try router.get("/f/{v:float}", dummyHandler, .{});
    try router.get("/b/{v:bool}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/u/7", &ctx);
    try std.testing.expectEqualStrings("7", ctx.param("n").?);
    var neg = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/u/-7", &neg) == null);

    var fl = Context{ .allocator = a };
    _ = router.match(.GET, "/f/2.5", &fl);
    try std.testing.expect(fl.paramFloat("v").? == 2.5);

    var b = Context{ .allocator = a };
    _ = router.match(.GET, "/b/true", &b);
    try std.testing.expectEqual(@as(?bool, true), b.paramBool("v"));
    var b2 = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/b/yes", &b2) == null);
}

test "uuid and slug converters" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/o/{id:uuid}", dummyHandler, .{});
    try router.get("/blog/{slug:slug}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/o/123e4567-e89b-12d3-a456-426614174000", &ctx);
    try std.testing.expect(ctx.param("id") != null);
    var bad = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/o/not-a-uuid", &bad) == null);

    var s = Context{ .allocator = a };
    _ = router.match(.GET, "/blog/hello-world", &s);
    try std.testing.expectEqualStrings("hello-world", s.param("slug").?);
    var s2 = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/blog/Hello-World", &s2) == null);
    var s3 = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/blog/trailing-", &s3) == null);
}

test "catch-all path converter spans segments" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/files/{path:path}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/files/a.txt", &ctx);
    try std.testing.expectEqualStrings("a.txt", ctx.param("path").?);
    var ctx2 = Context{ .allocator = a };
    _ = router.match(.GET, "/files/docs/api/v1/index.html", &ctx2);
    try std.testing.expectEqualStrings("docs/api/v1/index.html", ctx2.param("path").?);
}

test "multiple typed parameters" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{userId:int}/posts/{postId:int}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/users/42/posts/10", &ctx);
    try std.testing.expectEqual(@as(?i64, 42), ctx.paramInt("userId"));
    try std.testing.expectEqual(@as(?i64, 10), ctx.paramInt("postId"));
}

test "int route does not swallow static sibling" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{id:int}", dummyHandler, .{});
    try router.get("/users/me", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/users/me", &ctx);
    try std.testing.expectEqual(@as(usize, 0), ctx.paramCount);
}

test "int and generic overlap is allowed, typed wins" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/w/{name}", dummyHandler, .{});
    try router.get("/w/{id:int}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/w/42", &ctx);
    try std.testing.expect(ctx.param("id") != null);
    var ctx2 = Context{ .allocator = a };
    _ = router.match(.GET, "/w/abc", &ctx2);
    try std.testing.expectEqualStrings("abc", ctx2.param("name").?);
}

test "generic duplicates conflict" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{id}", dummyHandler, .{});
    try std.testing.expectError(RouteError.DuplicateRoute, router.get("/users/{name}", dummyHandler, .{}));
    // Same shape different method is fine.
    try router.post("/users/{name}", dummyHandler, .{});
}

test "duplicate names rejected" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/a", dummyHandler, .{ .name = "home" });
    try std.testing.expectError(RouteError.DuplicateName, router.get("/b", dummyHandler, .{ .name = "home" }));
}

test "groups compose prefixes and middleware" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    // Order log lives in the same arena the dispatched request uses, so a
    // single allocator owns it (never freed with a different one).
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var order = std.ArrayList(u8).empty;
    const T = struct {
        var log: *std.ArrayList(u8) = undefined;
        fn mw(ctx: *Context, next: NextFn) anyerror!Response {
            try log.append(ctx.allocator, 'm');
            return next(ctx);
        }
    };
    T.log = &order;
    const api = router.group("/api", .{ .middleware = &.{T.mw} });
    const users = api.group("/users", .{});
    try users.get("/", dummyHandler, .{});
    try users.get("/{id:int}", dummyHandler, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/api/users/42", &ctx);
    try std.testing.expectEqualStrings("42", ctx.param("id").?);
    var ctx2 = Context{ .allocator = a };
    _ = router.match(.GET, "/api/users/", &ctx2);
    // Group middleware runs before the handler through dispatch.
    var dctx = Context{ .allocator = aa, .method = .GET, .path = "/api/users/" };
    const res = router.dispatch(&dctx);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqual(@as(usize, 1), order.items.len);
}

test "mount preserves routes, params, names" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    var admin = Router.init(a, .{});
    defer admin.deinit();
    try admin.get("/stats", dummyHandler, .{ .name = "stats" });
    try admin.get("/users/{id:int}", dummyHandler, .{});
    try router.mount("/admin", &admin, .{});

    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/admin/users/7", &ctx);
    try std.testing.expectEqualStrings("7", ctx.param("id").?);
    const u = try router.url("stats", .{});
    defer a.free(u);
    try std.testing.expectEqualStrings("/admin/stats", u);
}

test "dispatch distinguishes 404 and 405 with Allow" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users", dummyHandler, .{});
    try router.post("/users", dummyHandler, .{});

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var ctx404 = Context{ .allocator = arena.allocator(), .method = .GET, .path = "/nope" };
    const r404 = router.dispatch(&ctx404);
    try std.testing.expectEqual(@as(u16, 404), r404.status);

    var ctx405 = Context{ .allocator = arena.allocator(), .method = .DELETE, .path = "/users" };
    const r405 = router.dispatch(&ctx405);
    try std.testing.expectEqual(@as(u16, 405), r405.status);
    var allow: ?[]const u8 = null;
    for (r405.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "Allow")) allow = h.value;
    }
    try std.testing.expect(allow != null);
    try std.testing.expect(std.mem.indexOf(u8, allow.?, "GET") != null);
    try std.testing.expect(std.mem.indexOf(u8, allow.?, "POST") != null);
}

test "dispatch auto-OPTIONS and HEAD fallback" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/asset", dummyHandler, .{});

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var ctxo = Context{ .allocator = arena.allocator(), .method = .OPTIONS, .path = "/asset" };
    const ro = router.dispatch(&ctxo);
    try std.testing.expectEqual(@as(u16, 204), ro.status);

    var ctxh = Context{ .allocator = arena.allocator(), .method = .HEAD, .path = "/asset" };
    const rh = router.dispatch(&ctxh);
    try std.testing.expectEqual(@as(u16, 200), rh.status);
}

test "url reversing covers params, nesting, errors" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{id:int}", dummyHandler, .{ .name = "user" });
    try router.get("/users/{userId:int}/posts/{postId:int}", dummyHandler, .{ .name = "userPost" });
    try router.get("/files/{path:path}", dummyHandler, .{ .name = "file" });

    const userUrl = try router.url("user", .{ .id = 42 });
    defer a.free(userUrl);
    try std.testing.expectEqualStrings("/users/42", userUrl);

    const postUrl = try router.url("userPost", .{ .userId = 7, .postId = 9 });
    defer a.free(postUrl);
    try std.testing.expectEqualStrings("/users/7/posts/9", postUrl);

    const fileUrl = try router.url("file", .{ .path = "a/b/c.txt" });
    defer a.free(fileUrl);
    try std.testing.expectEqualStrings("/files/a/b/c.txt", fileUrl);

    try std.testing.expectError(RouteError.UnknownRoute, router.url("nope", .{}));
    try std.testing.expectError(RouteError.MissingParam, router.url("user", .{}));
    try std.testing.expectError(RouteError.UnknownParam, router.url("user", .{ .id = 1, .extra = 2 }));
    try std.testing.expectError(RouteError.InvalidParamValue, router.url("user", .{ .id = "abc" }));
}

test "trailing slash is lenient" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "/users/", &ctx) != null);
    var ctx2 = Context{ .allocator = a };
    try std.testing.expect(router.match(.GET, "//users//", &ctx2) != null);
}

test "encoded and UTF-8 segments match as raw text" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/f/{name}", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/f/hello%20world", &ctx);
    try std.testing.expectEqualStrings("hello%20world", ctx.param("name").?);
    var ctx2 = Context{ .allocator = a };
    _ = router.match(.GET, "/f/héllo", &ctx2);
    try std.testing.expect(ctx2.param("name") != null);
}

test "query params stay separate from path params" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{id:int}", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/users/42?page=2&limit=20", &ctx);
    try std.testing.expectEqualStrings("42", ctx.param("id").?);
    try std.testing.expectEqualStrings("2", ctx.queryParam("page").?);
    try std.testing.expectEqualStrings("20", ctx.queryParam("limit").?);
}

test "struct binding validates fields and types" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{userId:int}/posts/{postId:int}", dummyHandler, .{});

    const P = struct {
        userId: u64,
        postId: u64,
    };
    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/users/3/posts/4", &ctx);
    const p = try ctx.bindParams(P);
    try std.testing.expectEqual(@as(u64, 3), p.userId);
    try std.testing.expectEqual(@as(u64, 4), p.postId);

    const Q = struct {
        userId: u64,
        missing: u64,
    };
    try std.testing.expectError(ParamError.MissingParam, ctx.bindParams(Q));

    const O = struct {
        userId: u64,
        nick: ?[]const u8 = null,
    };
    const o = try ctx.bindParams(O);
    try std.testing.expectEqual(@as(u64, 3), o.userId);
    try std.testing.expect(o.nick == null);

    const S = struct {
        userId: []const u8,
    };
    const s = try ctx.bindParams(S);
    try std.testing.expectEqualStrings("3", s.userId);
}

test "struct binding rejects bad values" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/n/{v:int}", dummyHandler, .{});
    // Bypass converter by matching the sibling generic route's params.
    try router.get("/g/{v}", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/g/abc", &ctx);
    const P = struct {
        v: i64,
    };
    try std.testing.expectError(ParamError.InvalidParamValue, ctx.bindParams(P));
}

test "route middleware runs global, router, route in order" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    var order = std.ArrayList(u8).empty;
    const T = struct {
        var log: *std.ArrayList(u8) = undefined;
        fn g1(ctx: *Context, next: NextFn) anyerror!Response {
            try log.append(ctx.allocator, '1');
            return next(ctx);
        }
        fn g2(ctx: *Context, next: NextFn) anyerror!Response {
            try log.append(ctx.allocator, '2');
            return next(ctx);
        }
        fn h(ctx: *Context) anyerror!Response {
            try log.append(ctx.allocator, 'h');
            return Response{};
        }
    };
    T.log = &order;
    try router.use(T.g1);
    try router.get("/m", T.h, .{ .middleware = &.{T.g2} });
    var ctx = Context{ .allocator = aa, .method = .GET, .path = "/m" };
    const res = router.dispatch(&ctx);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqual(@as(usize, 3), order.items.len);
    try std.testing.expectEqual('1', order.items[0]);
    try std.testing.expectEqual('2', order.items[1]);
    try std.testing.expectEqual('h', order.items[2]);
}

test "dynamic websocket-style route matches" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/ws/{roomId}", dummyHandler, .{});
    var ctx = Context{ .allocator = a };
    _ = router.match(.GET, "/ws/lobby", &ctx);
    try std.testing.expectEqualStrings("lobby", ctx.param("roomId").?);
}

test "router trailing slash policies: redirectSlash, redirectNoSlash, strict" {
    const a = std.testing.allocator;

    // redirectSlash policy
    {
        var r = Router.init(a, .{ .trailingSlash = .redirectSlash });
        defer r.deinit();
        try r.get("/users", dummyHandler, .{});

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();

        var ctx1 = Context{ .allocator = aa, .method = .GET, .path = "/users" };
        const resp1 = r.dispatch(&ctx1);
        try std.testing.expectEqual(@as(u16, 301), resp1.status);
        try std.testing.expectEqualStrings("/users/", resp1.headers[0].value);

        var ctx2 = Context{ .allocator = aa, .method = .GET, .path = "/users/" };
        const resp2 = r.dispatch(&ctx2);
        try std.testing.expectEqual(@as(u16, 200), resp2.status);
    }

    // redirectNoSlash policy
    {
        var r = Router.init(a, .{ .trailingSlash = .redirectNoSlash });
        defer r.deinit();
        try r.get("/about", dummyHandler, .{});

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();

        var ctx1 = Context{ .allocator = aa, .method = .GET, .path = "/about/" };
        const resp1 = r.dispatch(&ctx1);
        try std.testing.expectEqual(@as(u16, 301), resp1.status);
        try std.testing.expectEqualStrings("/about", resp1.headers[0].value);

        var ctx2 = Context{ .allocator = aa, .method = .GET, .path = "/about" };
        const resp2 = r.dispatch(&ctx2);
        try std.testing.expectEqual(@as(u16, 200), resp2.status);
    }

    // strict policy
    {
        var r = Router.init(a, .{ .trailingSlash = .strict });
        defer r.deinit();
        try r.get("/api/v1", dummyHandler, .{});

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();

        var ctx1 = Context{ .allocator = aa, .method = .GET, .path = "/api/v1" };
        const resp1 = r.dispatch(&ctx1);
        try std.testing.expectEqual(@as(u16, 200), resp1.status);

        var ctx2 = Context{ .allocator = aa, .method = .GET, .path = "/api/v1/" };
        const resp2 = r.dispatch(&ctx2);
        try std.testing.expectEqual(@as(u16, 404), resp2.status);
    }
}

test "router trailing slash redirects preserve query and reject unsafe paths" {
    const a = std.testing.allocator;
    {
        var r = Router.init(a, .{ .trailingSlash = .redirectSlash });
        defer r.deinit();
        try r.get("/users", dummyHandler, .{});

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();

        // Transport-populated query field.
        var ctx1 = Context{ .allocator = aa, .method = .GET, .path = "/users", .query = "page=2&sort=asc" };
        const resp1 = r.dispatch(&ctx1);
        try std.testing.expectEqual(@as(u16, 301), resp1.status);
        try std.testing.expectEqualStrings("/users/?page=2&sort=asc", resp1.headers[0].value);

        // Hand-built context with query embedded in path.
        var ctx2 = Context{ .allocator = aa, .method = .GET, .path = "/users?page=2" };
        const resp2 = r.dispatch(&ctx2);
        try std.testing.expectEqual(@as(u16, 301), resp2.status);
        try std.testing.expectEqualStrings("/users/?page=2", resp2.headers[0].value);

        // Scheme-relative / backslash / control paths must never become Location.
        for ([_][]const u8{ "//evil.com", "/\\evil.com", "/users\n" }) |bad| {
            var ctxBad = Context{ .allocator = aa, .method = .GET, .path = bad };
            const badResp = r.dispatch(&ctxBad);
            try std.testing.expectEqual(@as(u16, 400), badResp.status);
            for (badResp.headers) |h| {
                try std.testing.expect(!std.ascii.eqlIgnoreCase(h.name, "location"));
            }
        }
    }
    {
        var r = Router.init(a, .{ .trailingSlash = .redirectNoSlash });
        defer r.deinit();
        try r.get("/about", dummyHandler, .{});

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();

        var ctx = Context{ .allocator = aa, .method = .GET, .path = "/about/", .query = "page=3" };
        const resp = r.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 301), resp.status);
        try std.testing.expectEqualStrings("/about?page=3", resp.headers[0].value);

        var ctxBad = Context{ .allocator = aa, .method = .GET, .path = "//evil.com/" };
        const badResp = r.dispatch(&ctxBad);
        try std.testing.expectEqual(@as(u16, 400), badResp.status);
    }
}

test "comptime and static route registration with compile-time conflict detection" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    const staticRoutes = [_]RouteDecl{
        .{ .method = .GET, .path = "/", .name = "home", .handler = dummyHandler },
        .{ .method = .GET, .path = "/users", .name = "user_list", .handler = dummyHandler },
        .{ .method = .GET, .path = "/users/{id:int}", .name = "user_detail", .handler = dummyHandler },
        .{ .method = .POST, .path = "/users", .handler = dummyHandler },
        .{ .method = .GET, .path = "/files/{path:path}", .name = "file_serve", .handler = dummyHandler },
    };

    // Validates at comptime and registers all static declarations
    comptime validateRoutesComptime(&staticRoutes);
    try router.register(&staticRoutes);

    var ctx = Context{ .allocator = a };
    const h1 = router.match(.GET, "/users/123", &ctx);
    try std.testing.expect(h1 != null);
    try std.testing.expectEqualStrings("123", ctx.param("id").?);

    const h2 = router.match(.POST, "/users", &ctx);
    try std.testing.expect(h2 != null);

    const h3 = router.match(.GET, "/files/docs/readme.txt", &ctx);
    try std.testing.expect(h3 != null);
    try std.testing.expectEqualStrings("docs/readme.txt", ctx.param("path").?);
}

test "route conflict validation catches duplicate paths, shape collisions, and invalid patterns" {
    // 1. Duplicate static route with same method
    {
        const dupStatic = [_]RouteDecl{
            .{ .method = .GET, .path = "/dashboard", .handler = dummyHandler },
            .{ .method = .GET, .path = "/dashboard", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&dupStatic);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.duplicatePath, c.?.reason);
    }

    // 2. Identical path with DIFFERENT methods is valid (no conflict)
    {
        const diffMethods = [_]RouteDecl{
            .{ .method = .GET, .path = "/profile", .handler = dummyHandler },
            .{ .method = .POST, .path = "/profile", .handler = dummyHandler },
        };
        try std.testing.expect(validateRouteDeclarations(&diffMethods) == null);
    }

    // 3. Shape collision between parameterized routes
    {
        const shapeCollision = [_]RouteDecl{
            .{ .method = .GET, .path = "/items/{id}", .handler = dummyHandler },
            .{ .method = .GET, .path = "/items/{slug}", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&shapeCollision);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.identicalShape, c.?.reason);
    }

    // 4. Shape collision between catch-all wildcards
    {
        const wildCollision = [_]RouteDecl{
            .{ .method = .GET, .path = "/assets/*all", .handler = dummyHandler },
            .{ .method = .GET, .path = "/assets/*rest", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&wildCollision);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.identicalShape, c.?.reason);
    }

    // 5. Duplicate route name
    {
        const dupName = [_]RouteDecl{
            .{ .method = .GET, .path = "/home", .name = "main", .handler = dummyHandler },
            .{ .method = .GET, .path = "/landing", .name = "main", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&dupName);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.duplicateRouteName, c.?.reason);
    }

    // 6. Invalid pattern: missing leading slash
    {
        const noSlash = [_]RouteDecl{
            .{ .method = .GET, .path = "api/v1", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&noSlash);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.invalidPath, c.?.reason);
    }

    // 7. Invalid pattern: empty parameter name
    {
        const emptyParam = [_]RouteDecl{
            .{ .method = .GET, .path = "/items/{}", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&emptyParam);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.emptyParameterName, c.?.reason);
    }

    // 8. Invalid pattern: misplaced wildcard
    {
        const badWild = [_]RouteDecl{
            .{ .method = .GET, .path = "/files/*a/extra", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&badWild);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.invalidWildcardPlacement, c.?.reason);
    }

    // 9. Invalid pattern: unknown converter
    {
        const badConv = [_]RouteDecl{
            .{ .method = .GET, .path = "/users/{id:unknown}", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&badConv);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.unknownConverter, c.?.reason);
    }

    // 10. Invalid pattern: duplicate parameter in single route
    {
        const dupParam = [_]RouteDecl{
            .{ .method = .GET, .path = "/users/{id}/friends/{id}", .handler = dummyHandler },
        };
        const c = validateRouteDeclarations(&dupParam);
        try std.testing.expect(c != null);
        try std.testing.expectEqual(ConflictReason.duplicateParameter, c.?.reason);
    }
}

test "register rejects conflicting update without corrupting table" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    const good = [_]RouteDecl{
        .{ .method = .GET, .path = "/api/status", .handler = dummyHandler },
    };
    try router.register(&good);

    // Attempt to register table with collision
    const conflicting = [_]RouteDecl{
        .{ .method = .GET, .path = "/u/{id}", .handler = dummyHandler },
        .{ .method = .GET, .path = "/u/{name}", .handler = dummyHandler },
    };
    try std.testing.expectError(RouteError.DuplicateRoute, router.register(&conflicting));

    // Active route table remains intact and functional
    var ctx = Context{ .allocator = a };
    const h = router.match(.GET, "/api/status", &ctx);
    try std.testing.expect(h != null);
}

test "forwarded client resolution skips trusted proxy hops" {
    const hdrs = [_]Header{
        .{ .name = "X-Forwarded-For", .value = "198.51.100.77, 203.0.113.195, 10.0.0.5" },
    };
    const proxies = [_][]const u8{ "10.0.0.0/8", "127.0.0.1" };

    var ctx = Context{
        .allocator = std.testing.allocator,
        .headers = &hdrs,
        .peerAddress = "127.0.0.1",
        .trustForwarded = true,
        .trustedProxies = &proxies,
    };
    try std.testing.expectEqualStrings("203.0.113.195", ctx.remoteAddress().?);

    const all_proxy_hdrs = [_]Header{
        .{ .name = "X-Forwarded-For", .value = "10.0.0.5, 10.0.0.6" },
    };
    var all_proxy = Context{
        .allocator = std.testing.allocator,
        .headers = &all_proxy_hdrs,
        .peerAddress = "127.0.0.1",
        .trustForwarded = true,
        .trustedProxies = &proxies,
    };
    try std.testing.expectEqualStrings("127.0.0.1", all_proxy.remoteAddress().?);
}

test "context JSON helpers decode typed and dynamic keys" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var ctx = Context{
        .allocator = arena.allocator(),
        .body = "{\"user-name\":\"Fiaz\",\"@context\":\"https://example.com\",\"count\":3}",
    };

    const Renamed = struct {
        @"user-name": []const u8,
        @"@context": []const u8,
        count: i64,
    };
    const renamed = try ctx.json(Renamed);
    try std.testing.expectEqualStrings("Fiaz", renamed.@"user-name");
    try std.testing.expectEqualStrings("https://example.com", renamed.@"@context");
    try std.testing.expectEqual(@as(i64, 3), renamed.count);

    const Typed = struct { count: i64 };
    const typed = try ctx.json(Typed);
    try std.testing.expectEqual(@as(i64, 3), typed.count);

    const dynamic = try ctx.jsonValue();
    try std.testing.expectEqualStrings("Fiaz", jsonMod.getString(&dynamic.object, "user-name").?);
    try std.testing.expectEqualStrings("https://example.com", jsonMod.getString(&dynamic.object, "@context").?);
}

test "router remove frees owned middleware and unshared userData" {
    const a = std.testing.allocator;
    var router = Router.init(a, .{});
    defer router.deinit();

    const State = struct {
        cleaned: bool = false,
        fn deinitPtr(ptr: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ptr.?));
            self.cleaned = true;
        }
    };
    const mw = struct {
        fn run(ctx: *Context, next: NextFn) anyerror!Response {
            return next(ctx);
        }
    }.run;

    var state = State{};
    try router.get("/rem", dummyHandler, .{
        .middleware = &.{mw},
        .userData = &state,
        .deinitData = State.deinitPtr,
    });
    try std.testing.expect(router.remove(.GET, "/rem"));
    try std.testing.expect(state.cleaned);
    try std.testing.expect(!router.remove(.GET, "/rem"));
}

test "router middleware runs on 405, auto-OPTIONS, and strict trailingSlash 404" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();

    var router = Router.init(a, .{ .trailingSlash = .strict });
    defer router.deinit();

    const CorsTag = struct {
        fn mw(ctx: *Context, next: NextFn) anyerror!Response {
            var res = try next(ctx);
            var list = std.ArrayList(Header).empty;
            try list.appendSlice(ctx.allocator, res.headers);
            try list.append(ctx.allocator, .{ .name = "X-Middleware", .value = "ran" });
            res.headers = list.items;
            return res;
        }
    };
    try router.use(CorsTag.mw);
    try router.get("/items", dummyHandler, .{});

    // 405 Method Not Allowed still runs router middleware and advertises GET, HEAD
    var ctx405 = Context{ .allocator = arena.allocator(), .method = .POST, .path = "/items" };
    const r405 = router.dispatch(&ctx405);
    try std.testing.expectEqual(@as(u16, 405), r405.status);
    var sawMw = false;
    var sawAllow = false;
    for (r405.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "X-Middleware")) sawMw = true;
        if (std.ascii.eqlIgnoreCase(h.name, "Allow")) {
            sawAllow = true;
            try std.testing.expect(std.mem.indexOf(u8, h.value, "GET") != null);
            try std.testing.expect(std.mem.indexOf(u8, h.value, "HEAD") != null);
        }
    }
    try std.testing.expect(sawMw and sawAllow);

    // Automatic OPTIONS preflight runs router middleware
    var ctxOpt = Context{ .allocator = arena.allocator(), .method = .OPTIONS, .path = "/items" };
    const rOpt = router.dispatch(&ctxOpt);
    try std.testing.expectEqual(@as(u16, 204), rOpt.status);
    sawMw = false;
    for (rOpt.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "X-Middleware")) sawMw = true;
    }
    try std.testing.expect(sawMw);

    // HEAD fallback respects strict trailing slash
    var ctxHeadOk = Context{ .allocator = arena.allocator(), .method = .HEAD, .path = "/items" };
    try std.testing.expectEqual(@as(u16, 200), router.dispatch(&ctxHeadOk).status);

    var ctxHeadStrict404 = Context{ .allocator = arena.allocator(), .method = .HEAD, .path = "/items/" };
    const rStrict = router.dispatch(&ctxHeadStrict404);
    try std.testing.expectEqual(@as(u16, 404), rStrict.status);
    sawMw = false;
    for (rStrict.headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "X-Middleware")) sawMw = true;
    }
    try std.testing.expect(sawMw);
}

test "context paramDecoded and queryParamDecoded decode percent encoding" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();

    var router = Router.init(a, .{});
    defer router.deinit();
    try router.get("/users/{name}", dummyHandler, .{});

    var ctx = Context{ .allocator = arena.allocator() };
    try std.testing.expect(router.match(.GET, "/users/Jane%20Doe?q=hello+world%21", &ctx) != null);
    try std.testing.expectEqualStrings("Jane%20Doe", ctx.param("name").?);
    try std.testing.expectEqualStrings("Jane Doe", ctx.paramDecoded("name").?);
    try std.testing.expectEqualStrings("hello world!", ctx.queryParamDecoded("q").?);
}
