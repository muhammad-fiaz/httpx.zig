//! OAuth 2.0 (RFC 6749), token refresh, and OpenID Connect 1.0 discovery.
//!
//! Built on `httpx.Client` and `std.json` with `zigantic`-validated
//! configuration. Supports Authorization Code + PKCE URL building,
//! `authorization_code`, `client_credentials`, `refresh_token` grants,
//! token expiry checks, and `/.well-known/openid-configuration` discovery.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");
const clock = @import("../../../common/root.zig").clock;
const clientMod = @import("../../../client/http/core.zig");

/// Schema for OAuth 2.0 client configuration.
pub const ConfigSchema = z.objectOf(.{
    // OAuth 2.0 token endpoint URL (e.g. `"https://auth.example.com/oauth/token"`).
    .tokenEndpoint = z.string(.{ .min = 1 }),
    // OAuth 2.0 client identifier.
    .clientId = z.string(.{ .min = 1 }),
    // Optional OAuth 2.0 client secret (omit for public PKCE clients).
    .clientSecret = z.optional(z.string(.{})),
    // Optional space-delimited scope string.
    .scope = z.optional(z.string(.{})),
    // Optional redirect URI used in authorization code exchanges.
    .redirectUri = z.optional(z.string(.{})),
    // Optional request timeout override in milliseconds.
    .timeoutMs = z.optional(z.positiveInt(u64, .{})),
}, .{});
/// OAuth 2.0 client configuration.
pub const Config = ConfigSchema.Value;

/// Errors returned by OAuth 2.0 and OIDC helpers.
pub const Error = error{
    InvalidConfig,
    TokenRequestFailed,
    InvalidTokenResponse,
    DiscoveryFailed,
    InvalidDiscoveryDocument,
    OutOfMemory,
};

/// Owned OAuth 2.0 token response (RFC 6749 Section 5.1). Call `deinit` to free.
pub const TokenResponse = struct {
    allocator: Allocator,
    accessToken: []u8,
    tokenType: []u8,
    expiresIn: ?u64 = null,
    refreshToken: ?[]u8 = null,
    scope: ?[]u8 = null,
    idToken: ?[]u8 = null,
    obtainedAtSec: i64 = 0,

    /// Releases all owned token strings.
    pub fn deinit(self: *TokenResponse) void {
        std.crypto.secureZero(u8, self.accessToken);
        self.allocator.free(self.accessToken);
        self.allocator.free(self.tokenType);
        if (self.refreshToken) |rt| {
            std.crypto.secureZero(u8, rt);
            self.allocator.free(rt);
        }
        if (self.scope) |sc| self.allocator.free(sc);
        if (self.idToken) |it| {
            std.crypto.secureZero(u8, it);
            self.allocator.free(it);
        }
    }

    /// Returns true if the token has expired (or will expire within `leewaySec`).
    pub fn isExpired(self: *const TokenResponse, nowSec: i64, leewaySec: u64) bool {
        const expIn = self.expiresIn orelse return false;
        const expiresAt = self.obtainedAtSec +| @as(i64, @intCast(@min(expIn, @as(u64, std.math.maxInt(i64)))));
        return nowSec +| @as(i64, @intCast(@min(leewaySec, @as(u64, std.math.maxInt(i64))))) >= expiresAt;
    }
};

/// Owned OpenID Connect 1.0 Provider Metadata (`/.well-known/openid-configuration`).
pub const OidcDiscovery = struct {
    allocator: Allocator,
    issuer: []u8,
    authorizationEndpoint: []u8,
    tokenEndpoint: []u8,
    jwksUri: ?[]u8 = null,
    userinfoEndpoint: ?[]u8 = null,

    /// Releases all owned discovery strings.
    pub fn deinit(self: *OidcDiscovery) void {
        self.allocator.free(self.issuer);
        self.allocator.free(self.authorizationEndpoint);
        self.allocator.free(self.tokenEndpoint);
        if (self.jwksUri) |u| self.allocator.free(u);
        if (self.userinfoEndpoint) |u| self.allocator.free(u);
    }
};

fn appendFormEncoded(list: *std.ArrayList(u8), allocator: Allocator, s: []const u8) Allocator.Error!void {
    const hex = "0123456789ABCDEF";
    for (s) |c| {
        if (std.ascii.isAlphanumeric(c) or c == '-' or c == '_' or c == '.' or c == '~') {
            try list.append(allocator, c);
        } else if (c == ' ') {
            try list.append(allocator, '+');
        } else {
            try list.appendSlice(allocator, &.{ '%', hex[c >> 4], hex[c & 0x0F] });
        }
    }
}

fn appendParam(list: *std.ArrayList(u8), allocator: Allocator, key: []const u8, val: []const u8) Allocator.Error!void {
    if (list.items.len > 0) try list.append(allocator, '&');
    try appendFormEncoded(list, allocator, key);
    try list.append(allocator, '=');
    try appendFormEncoded(list, allocator, val);
}

/// Builds an OAuth 2.0 / OIDC authorization URL (with optional PKCE `S256` challenge).
pub fn buildAuthorizationUrl(
    allocator: Allocator,
    authorizationEndpoint: []const u8,
    clientId: []const u8,
    redirectUri: []const u8,
    scope: ?[]const u8,
    state: ?[]const u8,
    codeChallenge: ?[]const u8,
) Allocator.Error![]u8 {
    var query = std.ArrayList(u8).empty;
    defer query.deinit(allocator);

    try appendParam(&query, allocator, "response_type", "code");
    try appendParam(&query, allocator, "client_id", clientId);
    try appendParam(&query, allocator, "redirect_uri", redirectUri);
    if (scope) |sc| try appendParam(&query, allocator, "scope", sc);
    if (state) |st| try appendParam(&query, allocator, "state", st);
    if (codeChallenge) |cc| {
        try appendParam(&query, allocator, "code_challenge", cc);
        try appendParam(&query, allocator, "code_challenge_method", "S256");
    }

    const sep: []const u8 = if (std.mem.indexOfScalar(u8, authorizationEndpoint, '?') != null) "&" else "?";
    return std.fmt.allocPrint(allocator, "{s}{s}{s}", .{ authorizationEndpoint, sep, query.items });
}

fn getJsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn parseTokenResponse(allocator: Allocator, body: []const u8, nowSec: i64) Error!TokenResponse {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, body, .{}) catch return Error.InvalidTokenResponse;
    defer parsed.deinit();
    if (parsed.value != .object) return Error.InvalidTokenResponse;
    const obj = parsed.value.object;

    const at = getJsonString(obj, "access_token") orelse return Error.InvalidTokenResponse;
    const tt = getJsonString(obj, "token_type") orelse "Bearer";

    const accessOwned = allocator.dupe(u8, at) catch return Error.OutOfMemory;
    errdefer allocator.free(accessOwned);
    const typeOwned = allocator.dupe(u8, tt) catch return Error.OutOfMemory;
    errdefer allocator.free(typeOwned);

    const rtOwned: ?[]u8 = if (getJsonString(obj, "refresh_token")) |rt|
        (allocator.dupe(u8, rt) catch return Error.OutOfMemory)
    else
        null;
    errdefer if (rtOwned) |r| allocator.free(r);

    const scopeOwned: ?[]u8 = if (getJsonString(obj, "scope")) |sc|
        (allocator.dupe(u8, sc) catch return Error.OutOfMemory)
    else
        null;
    errdefer if (scopeOwned) |s| allocator.free(s);

    const idTokOwned: ?[]u8 = if (getJsonString(obj, "id_token")) |it|
        (allocator.dupe(u8, it) catch return Error.OutOfMemory)
    else
        null;
    errdefer if (idTokOwned) |it| allocator.free(it);

    const expIn: ?u64 = if (obj.get("expires_in")) |v| switch (v) {
        .integer => |n| if (n >= 0) @as(u64, @intCast(n)) else null,
        else => null,
    } else null;

    return .{
        .allocator = allocator,
        .accessToken = accessOwned,
        .tokenType = typeOwned,
        .expiresIn = expIn,
        .refreshToken = rtOwned,
        .scope = scopeOwned,
        .idToken = idTokOwned,
        .obtainedAtSec = nowSec,
    };
}

fn postTokenForm(client: *clientMod.Client, cfg: Config, formBody: []const u8) Error!TokenResponse {
    var scratch: [1024]u8 = undefined;
    const issue = z.checkFirst(ConfigSchema, cfg, &scratch, .{}) catch return Error.InvalidConfig;
    if (issue != null) return Error.InvalidConfig;

    var res = client.post(cfg.tokenEndpoint, .{
        .form = formBody,
        .timeoutMs = cfg.timeoutMs,
    }) catch return Error.TokenRequestFailed;
    defer res.deinit();

    if (res.status < 200 or res.status >= 300) return Error.TokenRequestFailed;
    const nowSec = @divTrunc(clock.millisNow(client.io), 1000);
    return parseTokenResponse(client.allocator, res.body, nowSec);
}

/// Executes an OAuth 2.0 `client_credentials` grant.
pub fn clientCredentials(client: *clientMod.Client, cfg: Config) Error!TokenResponse {
    var form = std.ArrayList(u8).empty;
    defer {
        std.crypto.secureZero(u8, form.items);
        form.deinit(client.allocator);
    }
    try appendParam(&form, client.allocator, "grant_type", "client_credentials");
    try appendParam(&form, client.allocator, "client_id", cfg.clientId);
    if (cfg.clientSecret) |sec| try appendParam(&form, client.allocator, "client_secret", sec);
    if (cfg.scope) |sc| try appendParam(&form, client.allocator, "scope", sc);
    return postTokenForm(client, cfg, form.items);
}

/// Exchanges an authorization `code` (and optional PKCE `codeVerifier`) for tokens.
pub fn exchangeCode(
    client: *clientMod.Client,
    cfg: Config,
    code: []const u8,
    codeVerifier: ?[]const u8,
) Error!TokenResponse {
    var form = std.ArrayList(u8).empty;
    defer {
        std.crypto.secureZero(u8, form.items);
        form.deinit(client.allocator);
    }
    try appendParam(&form, client.allocator, "grant_type", "authorization_code");
    try appendParam(&form, client.allocator, "code", code);
    try appendParam(&form, client.allocator, "client_id", cfg.clientId);
    if (cfg.clientSecret) |sec| try appendParam(&form, client.allocator, "client_secret", sec);
    if (cfg.redirectUri) |ru| try appendParam(&form, client.allocator, "redirect_uri", ru);
    if (codeVerifier) |cv| try appendParam(&form, client.allocator, "code_verifier", cv);
    return postTokenForm(client, cfg, form.items);
}

/// Refreshes an access token using a `refresh_token` grant (RFC 6749 Section 6).
pub fn refreshAccessToken(client: *clientMod.Client, cfg: Config, refreshToken: []const u8) Error!TokenResponse {
    var form = std.ArrayList(u8).empty;
    defer {
        std.crypto.secureZero(u8, form.items);
        form.deinit(client.allocator);
    }
    try appendParam(&form, client.allocator, "grant_type", "refresh_token");
    try appendParam(&form, client.allocator, "refresh_token", refreshToken);
    try appendParam(&form, client.allocator, "client_id", cfg.clientId);
    if (cfg.clientSecret) |sec| try appendParam(&form, client.allocator, "client_secret", sec);
    if (cfg.scope) |sc| try appendParam(&form, client.allocator, "scope", sc);
    return postTokenForm(client, cfg, form.items);
}

/// Fetches OpenID Connect 1.0 Provider Metadata from `<issuerUrl>/.well-known/openid-configuration`.
pub fn discoverOidc(client: *clientMod.Client, issuerUrl: []const u8, timeoutMs: ?u64) Error!OidcDiscovery {
    const base = std.mem.trimEnd(u8, issuerUrl, "/");
    const url = std.fmt.allocPrint(client.allocator, "{s}/.well-known/openid-configuration", .{base}) catch return Error.OutOfMemory;
    defer client.allocator.free(url);

    var res = client.get(url, .{ .timeoutMs = timeoutMs }) catch return Error.DiscoveryFailed;
    defer res.deinit();
    if (res.status < 200 or res.status >= 300) return Error.DiscoveryFailed;

    var parsed = std.json.parseFromSlice(std.json.Value, client.allocator, res.body, .{}) catch return Error.InvalidDiscoveryDocument;
    defer parsed.deinit();
    if (parsed.value != .object) return Error.InvalidDiscoveryDocument;
    const obj = parsed.value.object;

    const iss = getJsonString(obj, "issuer") orelse return Error.InvalidDiscoveryDocument;
    const authEp = getJsonString(obj, "authorization_endpoint") orelse return Error.InvalidDiscoveryDocument;
    const tokEp = getJsonString(obj, "token_endpoint") orelse return Error.InvalidDiscoveryDocument;

    const issOwned = client.allocator.dupe(u8, iss) catch return Error.OutOfMemory;
    errdefer client.allocator.free(issOwned);
    const authOwned = client.allocator.dupe(u8, authEp) catch return Error.OutOfMemory;
    errdefer client.allocator.free(authOwned);
    const tokOwned = client.allocator.dupe(u8, tokEp) catch return Error.OutOfMemory;
    errdefer client.allocator.free(tokOwned);
    const jwksOwned: ?[]u8 = if (getJsonString(obj, "jwks_uri")) |u|
        (client.allocator.dupe(u8, u) catch return Error.OutOfMemory)
    else
        null;
    errdefer if (jwksOwned) |u| client.allocator.free(u);
    const uiOwned: ?[]u8 = if (getJsonString(obj, "userinfo_endpoint")) |u|
        (client.allocator.dupe(u8, u) catch return Error.OutOfMemory)
    else
        null;
    errdefer if (uiOwned) |u| client.allocator.free(u);

    return .{
        .allocator = client.allocator,
        .issuer = issOwned,
        .authorizationEndpoint = authOwned,
        .tokenEndpoint = tokOwned,
        .jwksUri = jwksOwned,
        .userinfoEndpoint = uiOwned,
    };
}

test "OAuth 2.0 buildAuthorizationUrl, clientCredentials, refreshAccessToken, and OIDC discovery" {
    const builtin = @import("builtin");
    if (builtin.single_threaded) return;
    const serverMod = @import("../../../server/http/core.zig");
    const routerMod = @import("../router/root.zig").router;
    const tcp = @import("../../../sockets/root.zig").tcp;
    const a = std.testing.allocator;
    var ctx = try tcp.IoContext.init(a);
    defer ctx.deinit();

    const authUrl = try buildAuthorizationUrl(a, "https://auth.example/authorize", "cid", "https://app/cb", "openid profile", "st1", "chal");
    defer a.free(authUrl);
    try std.testing.expect(std.mem.indexOf(u8, authUrl, "response_type=code") != null);
    try std.testing.expect(std.mem.indexOf(u8, authUrl, "code_challenge_method=S256") != null);

    var srv = try serverMod.Server.init(a, ctx.io, .{ .host = "127.0.0.1", .port = 0, .keepAlive = true });
    defer srv.deinit();

    try srv.post("/oauth/token", struct {
        fn handle(c: *routerMod.Context) anyerror!routerMod.Response {
            if (std.mem.indexOf(u8, c.body, "grant_type=refresh_token") != null) {
                return .{
                    .status = 200,
                    .contentType = "application/json",
                    .body = "{\"access_token\":\"refreshed-tok\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"refresh_token\":\"rt-2\"}",
                };
            }
            return .{
                .status = 200,
                .contentType = "application/json",
                .body = "{\"access_token\":\"initial-tok\",\"token_type\":\"Bearer\",\"expires_in\":60,\"refresh_token\":\"rt-1\",\"id_token\":\"id-1\"}",
            };
        }
    }.handle);

    try srv.get("/.well-known/openid-configuration", struct {
        fn handle(_: *routerMod.Context) anyerror!routerMod.Response {
            return .{
                .status = 200,
                .contentType = "application/json",
                .body = "{\"issuer\":\"https://idp.example\",\"authorization_endpoint\":\"https://idp.example/auth\",\"token_endpoint\":\"https://idp.example/token\",\"jwks_uri\":\"https://idp.example/jwks\"}",
            };
        }
    }.handle);

    const th = try std.Thread.spawn(.{}, serverMod.Server.serve, .{&srv});
    defer {
        srv.stop();
        th.join();
    }

    var baseBuf: [64]u8 = undefined;
    const baseUrl = try std.fmt.bufPrint(&baseBuf, "http://127.0.0.1:{d}", .{srv.localPort()});
    var tokBuf: [80]u8 = undefined;
    const tokUrl = try std.fmt.bufPrint(&tokBuf, "{s}/oauth/token", .{baseUrl});

    var client = clientMod.Client.init(a, ctx.io, .{});
    defer client.deinit();

    const cfg: Config = .{ .tokenEndpoint = tokUrl, .clientId = "demo", .clientSecret = "dummy-secret", .scope = "openid" };

    var t1 = try clientCredentials(&client, cfg);
    defer t1.deinit();
    try std.testing.expectEqualStrings("initial-tok", t1.accessToken);
    try std.testing.expectEqualStrings("rt-1", t1.refreshToken.?);
    try std.testing.expect(!t1.isExpired(t1.obtainedAtSec + 10, 5));
    try std.testing.expect(t1.isExpired(t1.obtainedAtSec + 60, 0));

    var t2 = try refreshAccessToken(&client, cfg, t1.refreshToken.?);
    defer t2.deinit();
    try std.testing.expectEqualStrings("refreshed-tok", t2.accessToken);
    try std.testing.expectEqualStrings("rt-2", t2.refreshToken.?);

    var oidc = try discoverOidc(&client, baseUrl, null);
    defer oidc.deinit();
    try std.testing.expectEqualStrings("https://idp.example", oidc.issuer);
    try std.testing.expectEqualStrings("https://idp.example/jwks", oidc.jwksUri.?);
}
