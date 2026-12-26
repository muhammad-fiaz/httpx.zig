//! JSON Web Token (JWT, RFC 7519) signing, verification, and claim validation.
//!
//! Supports HMAC-SHA256 (`HS256`), HMAC-SHA384 (`HS384`), and HMAC-SHA512 (`HS512`)
//! using Zig's `std.crypto.auth.hmac.sha2` and constant-time MAC verification.
//! Tokens claiming `alg: "none"` or a mismatched algorithm are always rejected.

const std = @import("std");
const Allocator = std.mem.Allocator;
const clock = @import("../../../common/root.zig").clock;
const z = @import("zigantic");

const b64url = std.base64.url_safe_no_pad;

/// Supported JWS HMAC algorithms.
pub const Algorithm = enum {
    hs256,
    hs384,
    hs512,

    /// Standard JWS header `alg` name.
    pub fn headerName(self: Algorithm) []const u8 {
        return switch (self) {
            .hs256 => "HS256",
            .hs384 => "HS384",
            .hs512 => "HS512",
        };
    }

    /// Pre-encoded compact JWS header (`{"alg":"...","typ":"JWT"}`).
    pub fn encodedHeader(self: Algorithm) []const u8 {
        return switch (self) {
            .hs256 => "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            .hs384 => "eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9",
            .hs512 => "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9",
        };
    }

    /// Parses a JWS `alg` header string.
    pub fn fromName(name: []const u8) ?Algorithm {
        if (std.mem.eql(u8, name, "HS256")) return .hs256;
        if (std.mem.eql(u8, name, "HS384")) return .hs384;
        if (std.mem.eql(u8, name, "HS512")) return .hs512;
        return null;
    }
};

/// Errors returned by JWT signing and verification.
pub const Error = error{
    MalformedToken,
    InvalidEncoding,
    InvalidHeader,
    InvalidPayload,
    AlgorithmMismatch,
    InvalidSignature,
    TokenExpired,
    TokenNotYetValid,
    MissingExpiration,
    InvalidIssuer,
    InvalidAudience,
    InvalidConfig,
    EmptySecret,
    OutOfMemory,
};

/// Standard RFC 7519 registered claims extracted from a verified JWT payload.
pub const Claims = struct {
    iss: ?[]const u8 = null,
    sub: ?[]const u8 = null,
    aud: ?[]const u8 = null,
    exp: ?i64 = null,
    nbf: ?i64 = null,
    iat: ?i64 = null,
    jti: ?[]const u8 = null,
};

/// Schema for JWT verification options.
pub const VerifyOptionsSchema = z.objectOf(.{
    // Allowed clock skew in seconds when checking `exp` and `nbf`. Defaults to `0`.
    .leewaySecs = z.withDefault(z.integer(u64, .{}), 0),
    // Optional required `iss` claim value.
    .expectedIssuer = z.optional(z.string(.{ .min = 1 })),
    // Optional required `aud` claim value.
    .expectedAudience = z.optional(z.string(.{ .min = 1 })),
    // When true, rejects tokens without an `exp` claim. Defaults to `false`.
    .requireExp = z.withDefault(z.boolean(.{}), false),
    // Optional Unix timestamp override (seconds) for deterministic verification/tests.
    .nowSec = z.optional(z.integer(i64, .{})),
}, .{});
/// Verification options for `verify`.
pub const VerifyOptions = VerifyOptionsSchema.Value;

/// Owned result returned by `verify`. Call `deinit` to release memory.
pub const VerifiedToken = struct {
    allocator: Allocator,
    algorithm: Algorithm,
    headerJson: []u8,
    payloadJson: []u8,
    parsedPayload: std.json.Parsed(std.json.Value),
    claims: Claims,

    /// Releases all memory owned by this verified token.
    pub fn deinit(self: *VerifiedToken) void {
        self.parsedPayload.deinit();
        self.allocator.free(self.headerJson);
        self.allocator.free(self.payloadJson);
    }
};

fn computeMac(alg: Algorithm, signingInput: []const u8, secret: []const u8, out: *[64]u8) usize {
    switch (alg) {
        .hs256 => {
            var mac: [32]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, signingInput, secret);
            @memcpy(out[0..32], &mac);
            return 32;
        },
        .hs384 => {
            var mac: [48]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha384.create(&mac, signingInput, secret);
            @memcpy(out[0..48], &mac);
            return 48;
        },
        .hs512 => {
            var mac: [64]u8 = undefined;
            std.crypto.auth.hmac.sha2.HmacSha512.create(&mac, signingInput, secret);
            @memcpy(out[0..64], &mac);
            return 64;
        },
    }
}

/// Signs `payloadJson` with `algorithm` and `secret`, returning an owned compact JWS.
pub fn sign(allocator: Allocator, algorithm: Algorithm, payloadJson: []const u8, secret: []const u8) Error![]u8 {
    if (secret.len == 0) return Error.EmptySecret;
    const headerB64 = algorithm.encodedHeader();
    const payloadB64Len = b64url.Encoder.calcSize(payloadJson.len);
    const macLen: usize = switch (algorithm) {
        .hs256 => 32,
        .hs384 => 48,
        .hs512 => 64,
    };
    const sigB64Len = b64url.Encoder.calcSize(macLen);
    const totalLen = headerB64.len + 1 + payloadB64Len + 1 + sigB64Len;

    const out = allocator.alloc(u8, totalLen) catch return Error.OutOfMemory;
    errdefer allocator.free(out);

    @memcpy(out[0..headerB64.len], headerB64);
    out[headerB64.len] = '.';
    const payloadStart = headerB64.len + 1;
    _ = b64url.Encoder.encode(out[payloadStart .. payloadStart + payloadB64Len], payloadJson);

    const signingInput = out[0 .. payloadStart + payloadB64Len];
    var macBuf: [64]u8 = undefined;
    const actualMacLen = computeMac(algorithm, signingInput, secret, &macBuf);

    const dot2 = payloadStart + payloadB64Len;
    out[dot2] = '.';
    _ = b64url.Encoder.encode(out[dot2 + 1 ..], macBuf[0..actualMacLen]);
    return out;
}

fn decodeBase64Url(allocator: Allocator, input: []const u8) Error![]u8 {
    const size = b64url.Decoder.calcSizeForSlice(input) catch return Error.InvalidEncoding;
    const buf = allocator.alloc(u8, size) catch return Error.OutOfMemory;
    errdefer allocator.free(buf);
    b64url.Decoder.decode(buf, input) catch return Error.InvalidEncoding;
    return buf;
}

fn extractStringClaim(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn extractIntClaim(obj: std.json.ObjectMap, key: []const u8) Error!?i64 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .integer => |n| n,
        else => Error.InvalidPayload,
    };
}

/// Verifies `token`'s JWS signature against `expectedAlg` and `secret` and enforces
/// RFC 7519 registered claim constraints (`exp`, `nbf`, `iss`, `aud`).
pub fn verify(
    allocator: Allocator,
    io: std.Io,
    token: []const u8,
    expectedAlg: Algorithm,
    secret: []const u8,
    opts: VerifyOptions,
) Error!VerifiedToken {
    if (secret.len == 0) return Error.EmptySecret;
    var scratch: [1024]u8 = undefined;
    const issue = z.checkFirst(VerifyOptionsSchema, opts, &scratch, .{}) catch return Error.InvalidConfig;
    if (issue != null) return Error.InvalidConfig;

    const dot1 = std.mem.indexOfScalar(u8, token, '.') orelse return Error.MalformedToken;
    const rest = token[dot1 + 1 ..];
    const dot2Rel = std.mem.indexOfScalar(u8, rest, '.') orelse return Error.MalformedToken;
    const dot2 = dot1 + 1 + dot2Rel;
    // Reject tokens with more than 3 dot-separated segments.
    if (std.mem.indexOfScalar(u8, token[dot2 + 1 ..], '.') != null) return Error.MalformedToken;

    const headerB64 = token[0..dot1];
    const payloadB64 = token[dot1 + 1 .. dot2];
    const sigB64 = token[dot2 + 1 ..];
    if (headerB64.len == 0 or payloadB64.len == 0 or sigB64.len == 0) return Error.MalformedToken;

    // Decode and validate header `alg` before trusting anything else.
    const headerJson = try decodeBase64Url(allocator, headerB64);
    errdefer allocator.free(headerJson);

    var headerParsed = std.json.parseFromSlice(std.json.Value, allocator, headerJson, .{}) catch return Error.InvalidHeader;
    defer headerParsed.deinit();
    if (headerParsed.value != .object) return Error.InvalidHeader;
    // RFC 7515 §4.1.11: reject JWS tokens specifying unsupported critical parameters.
    if (headerParsed.value.object.get("crit") != null) return Error.InvalidHeader;
    const algStr = extractStringClaim(headerParsed.value.object, "alg") orelse return Error.InvalidHeader;
    const tokenAlg = Algorithm.fromName(algStr) orelse return Error.AlgorithmMismatch;
    if (tokenAlg != expectedAlg) return Error.AlgorithmMismatch;

    // Constant-time HMAC verification over the raw ASCII `headerB64.payloadB64`.
    const providedSig = try decodeBase64Url(allocator, sigB64);
    defer allocator.free(providedSig);
    var expectedMac: [64]u8 = undefined;
    const expectedLen = computeMac(expectedAlg, token[0..dot2], secret, &expectedMac);
    if (providedSig.len != expectedLen) return Error.InvalidSignature;
    switch (expectedAlg) {
        .hs256 => if (!std.crypto.timing_safe.eql([32]u8, providedSig[0..32].*, expectedMac[0..32].*)) return Error.InvalidSignature,
        .hs384 => if (!std.crypto.timing_safe.eql([48]u8, providedSig[0..48].*, expectedMac[0..48].*)) return Error.InvalidSignature,
        .hs512 => if (!std.crypto.timing_safe.eql([64]u8, providedSig[0..64].*, expectedMac[0..64].*)) return Error.InvalidSignature,
    }

    const payloadJson = try decodeBase64Url(allocator, payloadB64);
    errdefer allocator.free(payloadJson);

    var parsedPayload = std.json.parseFromSlice(std.json.Value, allocator, payloadJson, .{}) catch return Error.InvalidPayload;
    errdefer parsedPayload.deinit();
    if (parsedPayload.value != .object) return Error.InvalidPayload;
    const obj = parsedPayload.value.object;

    const claims: Claims = .{
        .iss = extractStringClaim(obj, "iss"),
        .sub = extractStringClaim(obj, "sub"),
        .aud = extractStringClaim(obj, "aud"),
        .exp = try extractIntClaim(obj, "exp"),
        .nbf = try extractIntClaim(obj, "nbf"),
        .iat = try extractIntClaim(obj, "iat"),
        .jti = extractStringClaim(obj, "jti"),
    };

    const nowSec: i64 = opts.nowSec orelse @divTrunc(clock.millisNow(io), 1000);
    const leeway: i64 = @intCast(@min(opts.leewaySecs, @as(u64, std.math.maxInt(i64))));

    if (claims.exp) |exp| {
        if (nowSec >= std.math.add(i64, exp, leeway) catch std.math.maxInt(i64)) return Error.TokenExpired;
    } else if (opts.requireExp) {
        return Error.MissingExpiration;
    }

    if (claims.nbf) |nbf| {
        if (std.math.add(i64, nowSec, leeway) catch std.math.maxInt(i64) < nbf) return Error.TokenNotYetValid;
    }

    if (opts.expectedIssuer) |wantIss| {
        const gotIss = claims.iss orelse return Error.InvalidIssuer;
        if (!std.mem.eql(u8, gotIss, wantIss)) return Error.InvalidIssuer;
    }

    if (opts.expectedAudience) |wantAud| {
        const audVal = obj.get("aud") orelse return Error.InvalidAudience;
        const matched = switch (audVal) {
            .string => |s| std.mem.eql(u8, s, wantAud),
            .array => |arr| blk: {
                for (arr.items) |elem| {
                    if (elem == .string and std.mem.eql(u8, elem.string, wantAud)) break :blk true;
                }
                break :blk false;
            },
            else => false,
        };
        if (!matched) return Error.InvalidAudience;
    }

    return .{
        .allocator = allocator,
        .algorithm = expectedAlg,
        .headerJson = headerJson,
        .payloadJson = payloadJson,
        .parsedPayload = parsedPayload,
        .claims = claims,
    };
}

test "JWT HS256, HS384, HS512 sign and verify round-trips" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const secret = "super-secret-signing-key-32-bytes!";
    const payload = "{\"iss\":\"httpx\",\"sub\":\"user-42\",\"aud\":\"api\",\"exp\":2000,\"nbf\":1000,\"iat\":1000}";

    for ([_]Algorithm{ .hs256, .hs384, .hs512 }) |alg| {
        const tok = try sign(a, alg, payload, secret);
        defer a.free(tok);

        var verified = try verify(a, io, tok, alg, secret, .{
            .nowSec = 1500,
            .expectedIssuer = "httpx",
            .expectedAudience = "api",
            .requireExp = true,
        });
        defer verified.deinit();
        try std.testing.expectEqualStrings("user-42", verified.claims.sub.?);
        try std.testing.expectEqual(@as(i64, 2000), verified.claims.exp.?);
    }
}

test "JWT verification rejects tampered signature, alg=none, expiry, nbf, issuer, and audience" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const secret = "test-secret";
    const tok = try sign(a, .hs256, "{\"iss\":\"a\",\"aud\":[\"x\",\"y\"],\"exp\":100,\"nbf\":50}", secret);
    defer a.free(tok);

    // Tampered last byte
    const tampered = try a.dupe(u8, tok);
    defer a.free(tampered);
    tampered[tampered.len - 1] = if (tampered[tampered.len - 1] == 'A') 'B' else 'A';
    try std.testing.expectError(Error.InvalidSignature, verify(a, io, tampered, .hs256, secret, .{ .nowSec = 75 }));

    // Algorithm mismatch & alg=none
    try std.testing.expectError(Error.AlgorithmMismatch, verify(a, io, tok, .hs512, secret, .{ .nowSec = 75 }));
    const noneTok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhIn0.sig";
    try std.testing.expectError(Error.AlgorithmMismatch, verify(a, io, noneTok, .hs256, secret, .{ .nowSec = 75 }));

    // Expired & nbf & leeway
    try std.testing.expectError(Error.TokenExpired, verify(a, io, tok, .hs256, secret, .{ .nowSec = 100 }));
    var okLeeway = try verify(a, io, tok, .hs256, secret, .{ .nowSec = 105, .leewaySecs = 10, .expectedAudience = "y" });
    okLeeway.deinit();
    try std.testing.expectError(Error.TokenNotYetValid, verify(a, io, tok, .hs256, secret, .{ .nowSec = 40 }));

    // Issuer / audience mismatch
    try std.testing.expectError(Error.InvalidIssuer, verify(a, io, tok, .hs256, secret, .{ .nowSec = 75, .expectedIssuer = "other" }));
    try std.testing.expectError(Error.InvalidAudience, verify(a, io, tok, .hs256, secret, .{ .nowSec = 75, .expectedAudience = "z" }));

    // RFC 7515 §4.1.11: unsupported `crit` header parameter must be rejected.
    const critHdr = "eyJhbGciOiJIUzI1NiIsImNyaXQiOlsiZXhwIl19";
    const critBody = "eyJzdWIiOiJhIn0";
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, critHdr ++ "." ++ critBody, secret);
    var macB64: [43]u8 = undefined;
    _ = b64url.Encoder.encode(&macB64, &mac);
    const critTok = try std.fmt.allocPrint(a, "{s}.{s}.{s}", .{ critHdr, critBody, &macB64 });
    defer a.free(critTok);
    try std.testing.expectError(Error.InvalidHeader, verify(a, io, critTok, .hs256, secret, .{ .nowSec = 75 }));
}
