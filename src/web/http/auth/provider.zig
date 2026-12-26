//! Custom authentication provider interface and cookie-based session authentication.
//!
//! `AuthProvider` lets applications plug any credential verification strategy
//! (API keys, mTLS subjects, JWTs, database sessions, external IdPs) into
//! `httpx.Server` middleware via `enforceAuth`. `SessionAuth` builds on
//! `AuthProvider` to authenticate requests from a session cookie.

const std = @import("std");
const routerMod = @import("../router/root.zig").router;
const Context = routerMod.Context;
const Response = routerMod.Response;
const NextFn = routerMod.NextFn;

/// Authenticated principal returned by an `AuthProvider`.
pub const Identity = struct {
    subject: []const u8,
    scheme: []const u8 = "custom",
    roles: []const []const u8 = &.{},
};

/// Pluggable authentication provider vtable.
pub const AuthProvider = struct {
    ctx: ?*anyopaque = null,
    scheme: []const u8 = "Bearer",
    authenticateFn: *const fn (ctx: ?*anyopaque, reqCtx: *Context) anyerror!?Identity,

    /// Attempts to authenticate `reqCtx`. Returns `null` when unauthenticated.
    pub fn authenticate(self: AuthProvider, reqCtx: *Context) anyerror!?Identity {
        return self.authenticateFn(self.ctx, reqCtx);
    }
};

/// Middleware helper that enforces `provider` authentication on `reqCtx`.
/// Returns `401 Unauthorized` with `WWW-Authenticate` when `provider.authenticate` returns `null`.
pub fn enforceAuth(reqCtx: *Context, next: NextFn, provider: AuthProvider) anyerror!Response {
    const id = try provider.authenticate(reqCtx);
    if (id == null) {
        return .{
            .status = 401,
            .body = "Unauthorized",
            .contentType = "text/plain; charset=utf-8",
            .headers = &.{.{ .name = "WWW-Authenticate", .value = provider.scheme }},
        };
    }
    reqCtx.authenticatedSubject = id.?.subject;
    return next(reqCtx);
}

/// Extracts the value of cookie `name` from the `Cookie:` header of `reqCtx`.
pub fn extractSessionCookie(reqCtx: *const Context, cookieName: []const u8) ?[]const u8 {
    const raw = reqCtx.header("cookie") orelse return null;
    var it = std.mem.splitScalar(u8, raw, ';');
    while (it.next()) |part| {
        const trimmed = std.mem.trim(u8, part, " \t");
        const eq = std.mem.indexOfScalar(u8, trimmed, '=') orelse continue;
        const k = std.mem.trim(u8, trimmed[0..eq], " \t");
        if (std.mem.eql(u8, k, cookieName)) {
            const v = std.mem.trim(u8, trimmed[eq + 1 ..], " \t");
            return if (v.len > 0) v else null;
        }
    }
    return null;
}

/// Cookie-based session authentication adapter implementing `AuthProvider`.
pub const SessionAuth = struct {
    cookieName: []const u8 = "session_id",
    storeCtx: ?*anyopaque = null,
    lookupFn: *const fn (storeCtx: ?*anyopaque, sessionId: []const u8) anyerror!?Identity,

    /// Authenticates `reqCtx` by looking up the session cookie in `lookupFn`.
    pub fn authenticate(self: *const SessionAuth, reqCtx: *Context) anyerror!?Identity {
        const sid = extractSessionCookie(reqCtx, self.cookieName) orelse return null;
        return self.lookupFn(self.storeCtx, sid);
    }

    /// Returns an `AuthProvider` backed by this `SessionAuth` instance.
    pub fn asProvider(self: *const SessionAuth) AuthProvider {
        return .{
            .ctx = @constCast(self),
            .scheme = "Cookie",
            .authenticateFn = struct {
                fn run(ctx: ?*anyopaque, reqCtx: *Context) anyerror!?Identity {
                    const sa: *const SessionAuth = @ptrCast(@alignCast(ctx.?));
                    return sa.authenticate(reqCtx);
                }
            }.run,
        };
    }
};

test "SessionAuth and custom AuthProvider authenticate requests and reject missing cookies" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();

    const Store = struct {
        fn lookup(_: ?*anyopaque, sid: []const u8) anyerror!?Identity {
            if (std.mem.eql(u8, sid, "valid-sid-123")) {
                return .{ .subject = "alice", .scheme = "session", .roles = &.{"admin"} };
            }
            return null;
        }
    };

    const sa = SessionAuth{
        .cookieName = "sid",
        .lookupFn = Store.lookup,
    };
    const provider = sa.asProvider();

    const okHdrs = [_]routerMod.Header{.{ .name = "Cookie", .value = "theme=dark; sid=valid-sid-123" }};
    var okCtx = Context{
        .allocator = a,
        .baseAllocator = a,
        .io = io,
        .headers = &okHdrs,
        .path = "/profile",
        .method = .GET,
    };
    const id = (try provider.authenticate(&okCtx)).?;
    try std.testing.expectEqualStrings("alice", id.subject);
    try std.testing.expectEqualStrings("session", id.scheme);

    const badHdrs = [_]routerMod.Header{.{ .name = "Cookie", .value = "sid=expired" }};
    var badCtx = Context{
        .allocator = a,
        .baseAllocator = a,
        .io = io,
        .headers = &badHdrs,
        .path = "/profile",
        .method = .GET,
    };
    try std.testing.expect((try provider.authenticate(&badCtx)) == null);
}
