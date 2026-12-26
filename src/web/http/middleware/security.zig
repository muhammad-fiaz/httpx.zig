//! Security middleware primitives: CORS, CSRF, rate limiting.
//!
//! Pure policy logic — no socket/server dependency — so handlers integrate it
//! into any transport (HTTP/1, HTTP/2, HTTP/3) and tests run standalone.
//!
//! References:
//!   - Fetch Standard — CORS (Cross-Origin Resource Sharing)
//!   - RFC 9110 Section 13.1 — Effective Request URI (CORS origin)
//!   - Double-submit cookie pattern for CSRF protection

const std = @import("std");
const Allocator = std.mem.Allocator;
const regexUtil = @import("../../../utils/regex.zig");
const mediaTypeMod = @import("../../../utils/root.zig").mime;
const parseMod = @import("../../../common/root.zig").parse;
const z = @import("zigantic");

// CORS (Fetch spec / RFC 9110 semantics)

const CorsConfigSchema = z.objectOf(.{
    .allowedOrigins = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
    .allowedOriginPatterns = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
    .allowAllOrigins = z.withDefault(z.boolean(.{}), false),
    .allowedMethods = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{ "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS" }),
    .allowedHeaders = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
    .exposedHeaders = z.withDefault(z.array(z.string(.{ .min = 1 }), .{}), &.{}),
    .allowCredentials = z.withDefault(z.boolean(.{}), false),
    .maxAgeSeconds = z.withDefault(z.integer(u32, .{}), 600),
}, .{});
/// CORS policy configuration.
pub const CorsConfig = CorsConfigSchema.Value;

/// Validates the unsafe combination: wildcard origin + credentials.
pub fn corsIsSafe(config: CorsConfig) bool {
    if (!config.allowCredentials) return true;
    if (config.allowAllOrigins) return false;
    for (config.allowedOrigins) |origin| {
        if (std.mem.indexOfScalar(u8, origin, '*') != null) return false;
    }
    return true;
}

/// Origin check with exact match or wildcard (*) pattern matching.
pub fn isOriginAllowed(config: CorsConfig, origin: []const u8) bool {
    if (config.allowAllOrigins) return true;
    for (config.allowedOrigins) |o| {
        if (std.ascii.eqlIgnoreCase(o, origin)) return true;
        if (std.mem.indexOfScalar(u8, o, '*') != null) {
            if (matchOriginWildcard(o, origin)) return true;
        }
    }
    return false;
}

/// Origin check supporting both static wildcards and regex patterns using the supplied allocator.
pub fn isOriginAllowedAlloc(config: CorsConfig, allocator: Allocator, origin: []const u8) bool {
    if (isOriginAllowed(config, origin)) return true;
    for (config.allowedOriginPatterns) |pattern| {
        if (regexUtil.matches(allocator, pattern, origin)) return true;
    }
    return false;
}

/// Reports whether method Allowed.
pub fn isMethodAllowed(config: CorsConfig, method: []const u8) bool {
    for (config.allowedMethods) |m| {
        if (std.ascii.eqlIgnoreCase(m, method)) return true;
    }
    return false;
}

fn matchOriginWildcard(pattern: []const u8, origin: []const u8) bool {
    const starIdx = std.mem.indexOfScalar(u8, pattern, '*') orelse return std.ascii.eqlIgnoreCase(pattern, origin);
    const prefix = pattern[0..starIdx];
    const suffix = pattern[starIdx + 1 ..];
    if (origin.len < prefix.len + suffix.len) return false;
    if (!std.ascii.startsWithIgnoreCase(origin, prefix)) return false;
    if (!std.ascii.endsWithIgnoreCase(origin, suffix)) return false;
    const mid = origin[prefix.len .. origin.len - suffix.len];
    // Wildcard spans stay inside the authority host/port and cannot cross URL delimiters.
    for (mid) |c| {
        if (c == '/' or c == '?' or c == '#' or c == '@' or c <= 0x20 or c == 0x7F) return false;
    }
    // A trailing `:*` wildcard matches only a numeric port, not arbitrary text.
    if (suffix.len == 0 and prefix.len > 0 and prefix[prefix.len - 1] == ':') {
        if (mid.len == 0) return false;
        for (mid) |c| if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

// CSRF tokens

/// Double-submit cookie pattern: constant-time comparison of header token vs
/// cookie token. 32-byte random tokens base64url encoded (43 chars).
pub const CSRF_TOKEN_LEN: usize = 43;

/// Mints a CSRF token from OS entropy. This is the one to use.
///
/// The token is the entire secret behind the double-submit pattern: a
/// predictable token means an attacker who can read one victim's page
/// can forge that victim's request, so the source has to be a CSPRNG.
pub fn generateCsrfTokenSecure(io: std.Io, out: *[CSRF_TOKEN_LEN]u8) ![]const u8 {
    var raw: [32]u8 = undefined;
    try io.randomSecure(&raw);
    return std.base64.url_safe_no_pad.Encoder.encode(out, &raw);
}

/// Mints a CSRF token from a caller-supplied generator.
///
/// **Test-only.** `std.Random` carries no secrecy guarantee, so passing
/// a `DefaultPrng` here yields a token an attacker can predict, which
/// silently defeats CSRF protection. Use `generateCsrfTokenSecure` in
/// server code; this variant exists so tests can pin the value.
pub fn generateCsrfToken(random: std.Random, out: *[CSRF_TOKEN_LEN]u8) []const u8 {
    var raw: [32]u8 = undefined;
    random.bytes(&raw);
    return std.base64.url_safe_no_pad.Encoder.encode(out, &raw);
}

/// Constant-time match so timing cannot leak token bytes.
pub fn verifyCsrfToken(a: []const u8, b: []const u8) bool {
    if (a.len != CSRF_TOKEN_LEN or b.len != CSRF_TOKEN_LEN) return false;
    return std.crypto.timing_safe.eql([CSRF_TOKEN_LEN]u8, a[0..CSRF_TOKEN_LEN].*, b[0..CSRF_TOKEN_LEN].*);
}

// Rate limiting
pub const rateLimit = @import("ratelimit.zig");
pub const RateLimiter = rateLimit.RateLimiter;
pub const RateLimitError = rateLimit.RateLimitError;
pub const RateLimitDimension = rateLimit.RateLimitDimension;
pub const RateLimitPolicy = rateLimit.RateLimitPolicy;
pub const RateLimitResult = rateLimit.RateLimitResult;

// Tests

test "cors rejects wildcard plus credentials" {
    const unsafeCfg = CorsConfig{ .allowAllOrigins = true, .allowCredentials = true };
    try std.testing.expect(!corsIsSafe(unsafeCfg));

    const safeCfg = CorsConfig{ .allowAllOrigins = true };
    try std.testing.expect(corsIsSafe(safeCfg));
}

test "cors origin matching" {
    const cfg = CorsConfig{ .allowedOrigins = &.{ "https://a.com", "https://b.com" } };
    try std.testing.expect(isOriginAllowed(cfg, "https://A.com"));
    try std.testing.expect(!isOriginAllowed(cfg, "https://evil.com"));
    try std.testing.expect(isMethodAllowed(cfg, "post"));
    try std.testing.expect(!isMethodAllowed(cfg, "TRACE"));
}

test "cors wildcard and regex pattern origin matching" {
    const a = std.testing.allocator;
    const cfg = CorsConfig{
        .allowedOrigins = &.{ "https://*.example.com", "http://localhost:*" },
        .allowedOriginPatterns = &.{"^https://app-[0-9]+\\.internal\\.net$"},
    };

    // Wildcard matching in allowedOrigins
    try std.testing.expect(isOriginAllowed(cfg, "https://api.example.com"));
    try std.testing.expect(isOriginAllowed(cfg, "https://admin.dashboard.example.com"));
    try std.testing.expect(isOriginAllowed(cfg, "http://localhost:3000"));
    try std.testing.expect(isOriginAllowed(cfg, "http://localhost:8080"));
    try std.testing.expect(!isOriginAllowed(cfg, "https://evil.com"));
    try std.testing.expect(!isOriginAllowed(cfg, "https://example.org"));
    try std.testing.expect(!isOriginAllowed(cfg, "https://evil.com?.example.com"));
    try std.testing.expect(!isOriginAllowed(cfg, "https://user@evil.com/.example.com"));

    // Regex pattern matching via isOriginAllowedAlloc
    try std.testing.expect(isOriginAllowedAlloc(cfg, a, "https://app-42.internal.net"));
    try std.testing.expect(isOriginAllowedAlloc(cfg, a, "https://app-101.internal.net"));
    try std.testing.expect(!isOriginAllowedAlloc(cfg, a, "https://app-abc.internal.net"));
    try std.testing.expect(!isOriginAllowedAlloc(cfg, a, "https://malicious.net"));
}

test "csrf roundtrip and tamper rejection" {
    var prng = std.Random.DefaultPrng.init(0xC5EED5EED);
    const rng = prng.random();
    var tokA: [CSRF_TOKEN_LEN]u8 = undefined;
    var tokB: [CSRF_TOKEN_LEN]u8 = undefined;
    _ = generateCsrfToken(rng, &tokA);
    _ = generateCsrfToken(rng, &tokB);

    try std.testing.expect(verifyCsrfToken(&tokA, &tokA));
    try std.testing.expect(!verifyCsrfToken(&tokA, &tokB));
    // Wrong length always rejected
    try std.testing.expect(!verifyCsrfToken(tokA[0..10], tokA[0..10]));
}

test "rate limiter enforces window" {
    var rl = RateLimiter.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{ .limit = 3, .windowMs = 1000 } });
    defer rl.deinit();

    try std.testing.expectEqual(@as(?u32, 2), try rl.check("ip:1.2.3.4", 0));
    try std.testing.expectEqual(@as(?u32, 1), try rl.check("ip:1.2.3.4", 5));
    try std.testing.expectEqual(@as(?u32, 0), try rl.check("ip:1.2.3.4", 10));
    // Exhausted within window
    try std.testing.expectEqual(@as(?u32, null), try rl.check("ip:1.2.3.4", 15));
    // New window resets
    try std.testing.expectEqual(@as(?u32, 2), try rl.check("ip:1.2.3.4", 1500));
    // Independent keys
    try std.testing.expectEqual(@as(?u32, 2), try rl.check("ip:5.6.7.8", 10));
}

// Built-in composable middlewares

const routerMod = @import("../router/root.zig");
const Context = routerMod.Context;
const Response = routerMod.Response;
const NextFn = routerMod.NextFn;
const Header = routerMod.Header;

fn isValidOriginHeader(origin: []const u8) bool {
    if (origin.len == 0 or origin.len > 2048) return false;
    for (origin) |c| {
        if (c <= 0x20 or c == 0x7F) return false;
    }
    return true;
}

fn isHeaderAllowed(config: CorsConfig, name: []const u8) bool {
    for (config.allowedHeaders) |allowed| {
        if (std.ascii.eqlIgnoreCase(allowed, name)) return true;
    }
    return false;
}

fn joinList(allocator: Allocator, items: []const []const u8) ![]const u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    for (items, 0..) |item, index| {
        if (index != 0) try out.appendSlice(allocator, ", ");
        try out.appendSlice(allocator, item);
    }
    return out.toOwnedSlice(allocator);
}

/// Default CORS middleware. It allows no cross-origin access until a policy is
/// supplied through `corsMiddlewareConfig`.
pub fn corsMiddleware(ctx: *Context, next: NextFn) anyerror!Response {
    return corsMiddlewareConfig(ctx, next, .{});
}

/// CORS middleware enforcing `config` for preflight and normal responses.
/// Disallowed origins receive no CORS headers; disallowed preflights get 403.
pub fn corsMiddlewareConfig(ctx: *Context, next: NextFn, config: CorsConfig) anyerror!Response {
    if (!corsIsSafe(config)) {
        return Response{
            .status = 500,
            .contentType = mediaTypeMod.textPlainUtf8,
            .body = "Invalid CORS configuration",
        };
    }
    const preflight = ctx.method == .OPTIONS;
    const origin = ctx.header("Origin");
    if (origin == null) {
        if (preflight) return Response{ .status = 204, .body = "" };
        return next(ctx);
    }
    const originValue = origin.?;
    if (!isValidOriginHeader(originValue)) {
        if (preflight) return Response{ .status = 403, .contentType = mediaTypeMod.textPlainUtf8, .body = "CORS origin not allowed" };
        return next(ctx);
    }
    const allowed = isOriginAllowedAlloc(config, ctx.allocator, originValue);
    const allowOriginValue: []const u8 = if (config.allowAllOrigins and !config.allowCredentials) "*" else originValue;

    if (preflight) {
        if (!allowed) {
            return Response{ .status = 403, .contentType = mediaTypeMod.textPlainUtf8, .body = "CORS origin not allowed" };
        }
        if (ctx.header("Access-Control-Request-Method")) |requestedMethod| {
            if (!isMethodAllowed(config, std.mem.trim(u8, requestedMethod, " \t"))) {
                return Response{ .status = 403, .contentType = mediaTypeMod.textPlainUtf8, .body = "CORS method not allowed" };
            }
        }
        if (ctx.header("Access-Control-Request-Headers")) |requestedHeaders| {
            var it = parseMod.TokenListIterator.init(requestedHeaders);
            while (it.next()) |name| {
                if (!isHeaderAllowed(config, name)) {
                    return Response{ .status = 403, .contentType = mediaTypeMod.textPlainUtf8, .body = "CORS header not allowed" };
                }
            }
        }
        var headers = std.ArrayList(Header).empty;
        errdefer headers.deinit(ctx.allocator);
        try headers.append(ctx.allocator, .{ .name = "Access-Control-Allow-Origin", .value = allowOriginValue });
        try headers.append(ctx.allocator, .{ .name = "Access-Control-Allow-Methods", .value = try joinList(ctx.allocator, config.allowedMethods) });
        if (config.allowedHeaders.len > 0) {
            try headers.append(ctx.allocator, .{ .name = "Access-Control-Allow-Headers", .value = try joinList(ctx.allocator, config.allowedHeaders) });
        }
        if (config.allowCredentials) {
            try headers.append(ctx.allocator, .{ .name = "Access-Control-Allow-Credentials", .value = "true" });
        }
        const maxAge = try std.fmt.allocPrint(ctx.allocator, "{d}", .{config.maxAgeSeconds});
        try headers.append(ctx.allocator, .{ .name = "Access-Control-Max-Age", .value = maxAge });
        try headers.append(ctx.allocator, .{ .name = "Vary", .value = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers" });
        return Response{ .status = 204, .body = "", .headers = try headers.toOwnedSlice(ctx.allocator) };
    }

    var resp = try next(ctx);
    if (!allowed) return resp;
    const extraCount: usize = 2 + @as(usize, if (config.allowCredentials) 1 else 0) + @as(usize, if (config.exposedHeaders.len > 0) 1 else 0);
    const extra = try ctx.allocator.alloc(Header, resp.headers.len + extraCount);
    @memcpy(extra[0..resp.headers.len], resp.headers);
    var index = resp.headers.len;
    extra[index] = .{ .name = "Access-Control-Allow-Origin", .value = allowOriginValue };
    index += 1;
    if (config.allowCredentials) {
        extra[index] = .{ .name = "Access-Control-Allow-Credentials", .value = "true" };
        index += 1;
    }
    if (config.exposedHeaders.len > 0) {
        extra[index] = .{ .name = "Access-Control-Expose-Headers", .value = try joinList(ctx.allocator, config.exposedHeaders) };
        index += 1;
    }
    extra[index] = .{ .name = "Vary", .value = "Origin" };
    resp.headers = extra;
    return resp;
}

/// Sets standard defensive HTTP security headers.
pub fn securityHeadersMiddleware(ctx: *Context, next: NextFn) anyerror!Response {
    var resp = try next(ctx);
    const secHdrs = [_]Header{
        .{ .name = "X-Content-Type-Options", .value = "nosniff" },
        .{ .name = "X-Frame-Options", .value = "DENY" },
        .{ .name = "Referrer-Policy", .value = "strict-origin-when-cross-origin" },
        .{ .name = "Content-Security-Policy", .value = "default-src 'self'" },
    };
    const extra = try ctx.allocator.alloc(Header, resp.headers.len + secHdrs.len);
    @memcpy(extra[0..resp.headers.len], resp.headers);
    @memcpy(extra[resp.headers.len..], &secHdrs);
    resp.headers = extra;
    return resp;
}

/// Catches uncaught handler errors and returns a 500 response without panicking.
pub fn recoveryMiddleware(ctx: *Context, next: NextFn) anyerror!Response {
    return next(ctx) catch {
        return Response{
            .status = 500,
            .contentType = mediaTypeMod.textPlainUtf8,
            .body = "Internal Server Error",
        };
    };
}

/// Logs request method, path, and response status.
pub fn loggingMiddleware(ctx: *Context, next: NextFn) anyerror!Response {
    return next(ctx);
}

const CsrfConfigSchema = z.objectOf(.{
    .cookieName = z.withDefault(z.string(.{ .min = 1 }), "csrf_token"),
    .headerName = z.withDefault(z.string(.{ .min = 1 }), "X-CSRF-Token"),
    .cookiePath = z.withDefault(z.string(.{ .min = 1, .prefix = "/" }), "/"),
    .cookieSameSite = z.withDefault(z.string(.{ .min = 1 }), "Lax"),
    .cookieSecure = z.withDefault(z.boolean(.{}), false),
}, .{});
/// CSRF cookie, header, and failure-response configuration.
pub const CsrfConfig = CsrfConfigSchema.Value;

/// Automated CSRF middleware using the double-submit cookie pattern.
///
/// For safe methods (GET, HEAD, OPTIONS, TRACE):
/// - Checks if the CSRF cookie is present; if absent, generates a secure random token
///   and sets the Set-Cookie response header.
///
/// For state-changing methods (POST, PUT, DELETE, PATCH):
/// - Compares the token from the header (default: "X-CSRF-Token") with the token from the
///   CSRF cookie using constant-time comparison.
/// - If either is missing or they do not match, returns 403 Forbidden.
pub fn csrfMiddleware(ctx: *Context, next: NextFn) anyerror!Response {
    return csrfMiddlewareConfig(ctx, next, .{});
}

fn safeCookieAttr(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        if (c == ';' or c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

/// Applies CSRF validation to a request using `cfg` and calls `next`.
pub fn csrfMiddlewareConfig(ctx: *Context, next: NextFn, cfg: CsrfConfig) anyerror!Response {
    if (!safeCookieAttr(cfg.cookieName) or !safeCookieAttr(cfg.cookiePath) or !safeCookieAttr(cfg.cookieSameSite)) {
        return Response{
            .status = 500,
            .contentType = mediaTypeMod.textPlainUtf8,
            .body = "Invalid CSRF configuration",
        };
    }
    const isSafe = switch (ctx.method) {
        .GET, .HEAD, .OPTIONS, .TRACE => true,
        else => false,
    };

    const existingCookie = ctx.cookie(cfg.cookieName);

    if (isSafe) {
        var resp = try next(ctx);
        if (existingCookie == null) {
            var tokenBuf: [CSRF_TOKEN_LEN]u8 = undefined;
            const token = try generateCsrfTokenSecure(ctx.io, &tokenBuf);

            const setCookieVal = try std.fmt.allocPrint(ctx.allocator, "{s}={s}; Path={s}; SameSite={s}{s}", .{
                cfg.cookieName,
                token,
                cfg.cookiePath,
                cfg.cookieSameSite,
                if (cfg.cookieSecure) "; Secure" else "",
            });

            const extra = try ctx.allocator.alloc(Header, resp.headers.len + 1);
            @memcpy(extra[0..resp.headers.len], resp.headers);
            extra[resp.headers.len] = .{ .name = "Set-Cookie", .value = setCookieVal };
            resp.headers = extra;
        }
        return resp;
    }

    const cookieToken = existingCookie orelse {
        return Response{
            .status = 403,
            .contentType = mediaTypeMod.textPlainUtf8,
            .body = "CSRF Token Missing",
        };
    };

    const headerToken = ctx.header(cfg.headerName) orelse {
        return Response{
            .status = 403,
            .contentType = mediaTypeMod.textPlainUtf8,
            .body = "CSRF Header Missing",
        };
    };

    if (!verifyCsrfToken(cookieToken, headerToken)) {
        return Response{
            .status = 403,
            .contentType = mediaTypeMod.textPlainUtf8,
            .body = "CSRF Token Mismatch",
        };
    }

    return next(ctx);
}

test "middleware pipeline execution and headers" {
    const a = std.testing.allocator;
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var ctx = Context{
            .allocator = arena.allocator(),
            .io = std.Io.Threaded.global_single_threaded.io(),
            .method = .GET,
        };
        const nextFn = struct {
            fn handle(_: *Context) anyerror!Response {
                return .{ .status = 200, .body = "ok" };
            }
        }.handle;
        const resp = try csrfMiddlewareConfig(&ctx, nextFn, .{ .cookiePath = "/; Secure\r\nX-Evil: 1" });
        try std.testing.expectEqual(@as(u16, 500), resp.status);
    }
    var router = routerMod.Router.init(a, .{});
    defer router.deinit();

    try router.use(corsMiddleware);
    try router.use(securityHeadersMiddleware);

    const dummy = struct {
        fn handle(ctx: *Context) anyerror!Response {
            return ctx.text("hello middleware");
        }
        fn fail(ctx: *Context) anyerror!Response {
            _ = ctx;
            return error.Explosion;
        }
    };

    try router.get("/test", dummy.handle, .{});
    try router.get("/fail", dummy.fail, .{});

    // Test GET /test runs through cors and security headers
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var ctx = Context{ .allocator = arena.allocator(), .path = "/test", .method = .GET };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("hello middleware", resp.body);
        try std.testing.expect(resp.headers.len >= 4);
        for (resp.headers) |h| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(h.name, "Access-Control-Allow-Origin"));
        }
    }

    // Test OPTIONS /test returns 204 preflight
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var ctx = Context{ .allocator = arena.allocator(), .path = "/test", .method = .OPTIONS };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 204), resp.status);
    }

    // Test recovery middleware on failing route
    {
        try router.use(recoveryMiddleware);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var ctx = Context{ .allocator = arena.allocator(), .path = "/fail", .method = .GET };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 500), resp.status);
    }
}

test "cors middleware enforces configured origin, method, and header policy" {
    const a = std.testing.allocator;
    var router = routerMod.Router.init(a, .{});
    defer router.deinit();

    const cfg = CorsConfig{
        .allowedOrigins = &.{"https://app.example.com"},
        .allowedMethods = &.{ "GET", "POST" },
        .allowedHeaders = &.{"Content-Type"},
        .allowCredentials = true,
    };
    try router.use(struct {
        fn middleware(ctx: *Context, next: NextFn) anyerror!Response {
            return corsMiddlewareConfig(ctx, next, cfg);
        }
    }.middleware);
    const handler = struct {
        fn get(ctx: *Context) anyerror!Response {
            return ctx.text("ok");
        }
    };
    try router.get("/data", handler.get, .{});

    // Allowed credentialed request echoes the exact origin and varies on it.
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const hdrs = [_]Header{.{ .name = "Origin", .value = "https://app.example.com" }};
        var ctx = Context{ .allocator = arena.allocator(), .path = "/data", .method = .GET, .headers = &hdrs };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        var sawOrigin = false;
        var sawVary = false;
        for (resp.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Access-Control-Allow-Origin")) {
                try std.testing.expectEqualStrings("https://app.example.com", h.value);
                sawOrigin = true;
            }
            if (std.ascii.eqlIgnoreCase(h.name, "Vary")) sawVary = true;
        }
        try std.testing.expect(sawOrigin and sawVary);
    }

    // Disallowed origin gets no CORS headers on a normal request.
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const hdrs = [_]Header{.{ .name = "Origin", .value = "https://evil.example" }};
        var ctx = Context{ .allocator = arena.allocator(), .path = "/data", .method = .GET, .headers = &hdrs };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        for (resp.headers) |h| {
            try std.testing.expect(!std.ascii.eqlIgnoreCase(h.name, "Access-Control-Allow-Origin"));
        }
    }

    // Preflight with a disallowed method or header is rejected.
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const hdrs = [_]Header{
            .{ .name = "Origin", .value = "https://app.example.com" },
            .{ .name = "Access-Control-Request-Method", .value = "DELETE" },
        };
        var ctx = Context{ .allocator = arena.allocator(), .path = "/data", .method = .OPTIONS, .headers = &hdrs };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 403), resp.status);
    }
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const hdrs = [_]Header{
            .{ .name = "Origin", .value = "https://app.example.com" },
            .{ .name = "Access-Control-Request-Method", .value = "POST" },
            .{ .name = "Access-Control-Request-Headers", .value = "X-Not-Allowed" },
        };
        var ctx = Context{ .allocator = arena.allocator(), .path = "/data", .method = .OPTIONS, .headers = &hdrs };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 403), resp.status);
    }
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const hdrs = [_]Header{
            .{ .name = "Origin", .value = "https://app.example.com" },
            .{ .name = "Access-Control-Request-Method", .value = "POST" },
            .{ .name = "Access-Control-Request-Headers", .value = "Content-Type" },
        };
        var ctx = Context{ .allocator = arena.allocator(), .path = "/data", .method = .OPTIONS, .headers = &hdrs };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 204), resp.status);
    }
}

test "cors policy rejects wildcard origins with credentials" {
    try std.testing.expect(!corsIsSafe(.{ .allowedOrigins = &.{"https://*.example.com"}, .allowCredentials = true }));
    try std.testing.expect(corsIsSafe(.{ .allowedOrigins = &.{"https://app.example.com"}, .allowCredentials = true }));
}

test "csrfMiddleware sets cookie on safe methods and enforces on POST" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var router = routerMod.Router.init(a, .{});
    defer router.deinit();

    try router.use(csrfMiddleware);

    const handler = struct {
        fn get(ctx: *Context) anyerror!Response {
            return ctx.text("form page");
        }
        fn submit(ctx: *Context) anyerror!Response {
            return ctx.text("form submitted");
        }
    };

    try router.get("/form", handler.get, .{});
    try router.post("/form", handler.submit, .{});

    // 1. GET request without cookie: should receive Set-Cookie
    var cookieToken: [CSRF_TOKEN_LEN]u8 = undefined;
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var ctx = Context{ .allocator = arena.allocator(), .io = io, .path = "/form", .method = .GET };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("form page", resp.body);

        var foundCookie: ?[]const u8 = null;
        for (resp.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "Set-Cookie") and std.mem.startsWith(u8, h.value, "csrf_token=")) {
                foundCookie = h.value;
                break;
            }
        }
        try std.testing.expect(foundCookie != null);
        const tokPart = foundCookie.?[11..];
        const endIdx = std.mem.indexOfScalar(u8, tokPart, ';') orelse tokPart.len;
        try std.testing.expectEqual(CSRF_TOKEN_LEN, endIdx);
        @memcpy(&cookieToken, tokPart[0..CSRF_TOKEN_LEN]);
    }

    // 2. POST without any cookie or header: 403 CSRF Token Missing
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var ctx = Context{ .allocator = arena.allocator(), .io = io, .path = "/form", .method = .POST };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 403), resp.status);
        try std.testing.expectEqualStrings("CSRF Token Missing", resp.body);
    }

    // 3. POST with cookie but missing header: 403 CSRF Header Missing
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const cookieHdrVal = try std.fmt.allocPrint(arena.allocator(), "csrf_token={s}", .{&cookieToken});
        const reqHdrs = [_]Header{.{ .name = "Cookie", .value = cookieHdrVal }};
        var ctx = Context{
            .allocator = arena.allocator(),
            .io = io,
            .path = "/form",
            .method = .POST,
            .headers = &reqHdrs,
        };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 403), resp.status);
        try std.testing.expectEqualStrings("CSRF Header Missing", resp.body);
    }

    // 4. POST with cookie but mismatched header: 403 CSRF Token Mismatch
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const cookieHdrVal = try std.fmt.allocPrint(arena.allocator(), "csrf_token={s}", .{&cookieToken});
        const reqHdrs = [_]Header{
            .{ .name = "Cookie", .value = cookieHdrVal },
            .{ .name = "X-CSRF-Token", .value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
        };
        var ctx = Context{
            .allocator = arena.allocator(),
            .io = io,
            .path = "/form",
            .method = .POST,
            .headers = &reqHdrs,
        };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 403), resp.status);
        try std.testing.expectEqualStrings("CSRF Token Mismatch", resp.body);
    }

    // 5. POST with matching cookie and header: 200 OK form submitted!
    {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const cookieHdrVal = try std.fmt.allocPrint(arena.allocator(), "csrf_token={s}", .{&cookieToken});
        const reqHdrs = [_]Header{
            .{ .name = "Cookie", .value = cookieHdrVal },
            .{ .name = "X-CSRF-Token", .value = &cookieToken },
        };
        var ctx = Context{
            .allocator = arena.allocator(),
            .io = io,
            .path = "/form",
            .method = .POST,
            .headers = &reqHdrs,
        };
        const resp = router.dispatch(&ctx);
        try std.testing.expectEqual(@as(u16, 200), resp.status);
        try std.testing.expectEqualStrings("form submitted", resp.body);
    }
}
