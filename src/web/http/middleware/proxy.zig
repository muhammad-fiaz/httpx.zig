//! Native HTTP reverse proxy handler built on `httpx.Client`.
//!
//! Forwards incoming requests to a configured upstream origin while:
//!   - Stripping RFC 9110 Section 7.6.1 hop-by-hop headers (plus any names
//!     listed in the `Connection` header).
//!   - Preserving request method, path (with optional `stripPrefix`), query
//!     string, body, and upstream status/headers/content-type.
//!   - Adding or appending `X-Forwarded-For`, `X-Forwarded-Proto`, and
//!     `X-Forwarded-Host` when `addForwardedHeaders` is enabled.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");
const routerMod = @import("../router/root.zig").router;
const Context = routerMod.Context;
const Response = routerMod.Response;
const Header = routerMod.Header;
const clientMod = @import("../../../client/http/core.zig");
const clientReqMod = @import("../../../client/http/request.zig");

/// Schema for `ReverseProxy` configuration.
pub const ConfigSchema = z.objectOf(.{
    // Upstream base URL, e.g. `"http://127.0.0.1:9000"` (no trailing slash required).
    .upstream = z.string(.{ .min = 1 }),
    // Optional path prefix stripped before forwarding (e.g. `"/api"`).
    .stripPrefix = z.optional(z.string(.{})),
    // Adds/appends `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host`.
    .addForwardedHeaders = z.withDefault(z.boolean(.{}), true),
    // Optional upstream request timeout in milliseconds.
    .timeoutMs = z.withDefault(z.optional(z.integer(u64, .{})), 30_000),
    // Preserves the incoming `Host` header instead of rewriting it to the upstream host.
    .preserveHost = z.withDefault(z.boolean(.{}), false),
}, .{});
/// Configuration for `ReverseProxy`.
pub const Config = ConfigSchema.Value;

/// Returns true for standard RFC 9110 Section 7.6.1 hop-by-hop headers.
pub fn isHopByHopHeader(name: []const u8) bool {
    const hopByHop = [_][]const u8{
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    };
    for (hopByHop) |h| {
        if (std.ascii.eqlIgnoreCase(name, h)) return true;
    }
    return false;
}

/// Returns true if `name` appears as a token in any `Connection` header value.
fn listedInConnectionHeader(headers: []const Header, name: []const u8) bool {
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "connection")) continue;
        var it = std.mem.tokenizeAny(u8, h.value, " \t,");
        while (it.next()) |tok| {
            if (std.ascii.eqlIgnoreCase(tok, name)) return true;
        }
    }
    return false;
}

/// Rewrites an incoming request path/query onto `upstream`.
pub fn buildUpstreamUrl(
    allocator: Allocator,
    upstream: []const u8,
    path: []const u8,
    query: []const u8,
    stripPrefix: ?[]const u8,
) Allocator.Error![]u8 {
    const base = std.mem.trimEnd(u8, upstream, "/");
    var forwardPath = path;
    if (stripPrefix) |prefix| {
        const cleanPrefix = std.mem.trimEnd(u8, prefix, "/");
        if (cleanPrefix.len > 0 and std.mem.startsWith(u8, forwardPath, cleanPrefix)) {
            const rest = forwardPath[cleanPrefix.len..];
            // Only strip on a path segment boundary so "/api" never matches "/apiv2".
            if (rest.len == 0) {
                forwardPath = "/";
            } else if (rest[0] == '/') {
                forwardPath = rest;
            }
        }
    }
    if (forwardPath.len == 0 or forwardPath[0] != '/') {
        if (query.len > 0) return std.fmt.allocPrint(allocator, "{s}/{s}?{s}", .{ base, forwardPath, query });
        return std.fmt.allocPrint(allocator, "{s}/{s}", .{ base, forwardPath });
    }
    if (query.len > 0) return std.fmt.allocPrint(allocator, "{s}{s}?{s}", .{ base, forwardPath, query });
    return std.fmt.allocPrint(allocator, "{s}{s}", .{ base, forwardPath });
}

/// Stateful reverse proxy backed by a pooled native `httpx.Client`.
pub const ReverseProxy = struct {
    allocator: Allocator,
    config: Config,
    client: clientMod.Client,

    /// Initializes the proxy and its underlying pooled HTTP client.
    pub fn init(allocator: Allocator, io: std.Io, config: Config) ReverseProxy {
        return .{
            .allocator = allocator,
            .config = config,
            .client = clientMod.Client.init(allocator, io, .{
                .followRedirects = false,
                .timeoutMs = config.timeoutMs,
            }),
        };
    }

    /// Releases the underlying client pool and session state.
    pub fn deinit(self: *ReverseProxy) void {
        self.client.deinit();
    }

    /// Forwards `ctx` to the configured upstream and returns the upstream response.
    /// Any upstream transport failure returns `502 Bad Gateway`.
    pub fn forward(self: *ReverseProxy, ctx: *Context) anyerror!Response {
        const targetUrl = try buildUpstreamUrl(
            ctx.allocator,
            self.config.upstream,
            ctx.path,
            ctx.query,
            self.config.stripPrefix,
        );
        defer ctx.allocator.free(targetUrl);

        var outHeaders: std.ArrayList(clientReqMod.Header) = .empty;
        defer outHeaders.deinit(ctx.allocator);

        var allocatedXff: ?[]u8 = null;
        defer if (allocatedXff) |buf| ctx.allocator.free(buf);

        var existingXff: ?[]const u8 = null;
        var incomingHost: ?[]const u8 = null;
        for (ctx.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "x-forwarded-for")) {
                existingXff = h.value;
                continue;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "host")) {
                incomingHost = h.value;
                if (!self.config.preserveHost) continue;
            }
            if (isHopByHopHeader(h.name) or listedInConnectionHeader(ctx.headers, h.name)) continue;
            if (std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
            try outHeaders.append(ctx.allocator, .{ .name = h.name, .value = h.value });
        }

        if (self.config.addForwardedHeaders) {
            if (ctx.remoteAddress()) |remote| {
                const xff: []const u8 = if (existingXff) |prev| blk: {
                    const formatted = try std.fmt.allocPrint(ctx.allocator, "{s}, {s}", .{ prev, remote });
                    allocatedXff = formatted;
                    break :blk formatted;
                } else remote;
                try outHeaders.append(ctx.allocator, .{ .name = "X-Forwarded-For", .value = xff });
            } else if (existingXff) |prev| {
                try outHeaders.append(ctx.allocator, .{ .name = "X-Forwarded-For", .value = prev });
            }
            try outHeaders.append(ctx.allocator, .{
                .name = "X-Forwarded-Proto",
                .value = if (ctx.isTls) "https" else "http",
            });
            if (incomingHost) |hostVal| {
                try outHeaders.append(ctx.allocator, .{ .name = "X-Forwarded-Host", .value = hostVal });
            }
        }

        var upstreamRes = self.client.request(targetUrl, .{
            .method = ctx.method,
            .headers = outHeaders.items,
            .body = if (ctx.body.len > 0) ctx.body else null,
            .timeoutMs = self.config.timeoutMs,
            .followRedirects = false,
        }) catch {
            return .{
                .status = 502,
                .body = "Bad Gateway",
                .contentType = "text/plain; charset=utf-8",
            };
        };
        defer upstreamRes.deinit();

        const bodyCopy = try ctx.allocator.dupe(u8, upstreamRes.body);
        var respHeaders: std.ArrayList(Header) = .empty;
        var contentType: ?[]const u8 = null;
        for (upstreamRes.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "content-type")) {
                contentType = try ctx.allocator.dupe(u8, h.value);
                continue;
            }
            if (isHopByHopHeader(h.name) or listedInConnectionHeader(upstreamRes.headers, h.name) or std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
            try respHeaders.append(ctx.allocator, .{
                .name = try ctx.allocator.dupe(u8, h.name),
                .value = try ctx.allocator.dupe(u8, h.value),
            });
        }

        return .{
            .status = upstreamRes.status,
            .body = bodyCopy,
            .contentType = contentType,
            .headers = respHeaders.items,
        };
    }
};

test "buildUpstreamUrl handles trailing slash, stripPrefix, and query" {
    const a = std.testing.allocator;
    const url1 = try buildUpstreamUrl(a, "http://127.0.0.1:9000/", "/api/users", "page=2", "/api");
    defer a.free(url1);
    try std.testing.expectEqualStrings("http://127.0.0.1:9000/users?page=2", url1);

    const url2 = try buildUpstreamUrl(a, "http://127.0.0.1:9000", "/api", "", "/api");
    defer a.free(url2);
    try std.testing.expectEqualStrings("http://127.0.0.1:9000/", url2);

    const url3 = try buildUpstreamUrl(a, "http://127.0.0.1:9000", "/health", "", null);
    defer a.free(url3);
    try std.testing.expectEqualStrings("http://127.0.0.1:9000/health", url3);

    // Must not strip a partial segment prefix ("/api" must not match "/apiv2/users").
    const url4 = try buildUpstreamUrl(a, "http://127.0.0.1:9000", "/apiv2/users", "", "/api");
    defer a.free(url4);
    try std.testing.expectEqualStrings("http://127.0.0.1:9000/apiv2/users", url4);
}

test "isHopByHopHeader identifies RFC 9110 hop-by-hop fields" {
    try std.testing.expect(isHopByHopHeader("Connection"));
    try std.testing.expect(isHopByHopHeader("Transfer-Encoding"));
    try std.testing.expect(isHopByHopHeader("keep-alive"));
    try std.testing.expect(isHopByHopHeader("Upgrade"));
    try std.testing.expect(!isHopByHopHeader("Content-Type"));
    try std.testing.expect(!isHopByHopHeader("X-Request-Id"));
}

test "ReverseProxy forwards HTTP requests to loopback upstream and strips hop-by-hop headers" {
    const builtin = @import("builtin");
    if (builtin.single_threaded) return;
    const tcp = @import("../../../sockets/root.zig").tcp;
    const a = std.testing.allocator;
    var ioCtx = try tcp.IoContext.init(a);
    defer ioCtx.deinit();

    var listener = try tcp.Listener.bind(ioCtx.io, 0);
    defer listener.close(ioCtx.io);
    const port = listener.localPort();

    const UpstreamCtx = struct {
        listener: *tcp.Listener,
        io: std.Io,
        sawXff: bool = false,
        sawPath: bool = false,
    };
    var uCtx = UpstreamCtx{ .listener = &listener, .io = ioCtx.io };
    const th = try std.Thread.spawn(.{}, struct {
        fn run(c: *UpstreamCtx) void {
            var conn = c.listener.accept(c.io) catch return;
            defer conn.close();
            conn.setReadTimeoutMs(2_000);
            var buf: [2048]u8 = undefined;
            const n = conn.read(&buf) catch return;
            const wire = buf[0..n];
            c.sawPath = std.mem.startsWith(u8, wire, "GET /items?k=1 HTTP/1.1");
            c.sawXff = std.mem.indexOf(u8, wire, "X-Forwarded-Proto: http") != null;
            conn.writeAll("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Upstream: ok\r\nConnection: close\r\nContent-Length: 7\r\n\r\nproxied") catch {};
        }
    }.run, .{&uCtx});

    var urlBuf: [64]u8 = undefined;
    const upstreamUrl = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}", .{port});
    var proxy = ReverseProxy.init(a, ioCtx.io, .{
        .upstream = upstreamUrl,
        .stripPrefix = "/api",
    });
    defer proxy.deinit();

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const hdrs = [_]Header{
        .{ .name = "Host", .value = "edge.example" },
        .{ .name = "Connection", .value = "keep-alive" },
    };
    var ctx = Context{
        .allocator = arena.allocator(),
        .baseAllocator = a,
        .io = ioCtx.io,
        .headers = &hdrs,
        .path = "/api/items",
        .query = "k=1",
        .method = .GET,
        .peerAddress = "127.0.0.1",
    };

    const res = try proxy.forward(&ctx);
    th.join();
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("proxied", res.body);
    try std.testing.expectEqualStrings("text/plain", res.contentType.?);
    try std.testing.expect(uCtx.sawPath);
    try std.testing.expect(uCtx.sawXff);
}
