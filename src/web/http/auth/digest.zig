//! HTTP Digest Access Authentication (RFC 7616, RFC 2617).
//!
//! Provides challenge parsing, digest response computation (SHA-256 and MD5),
//! client Authorization header generation, and constant-time server verification.
//!
//! References:
//!   - RFC 7616 - HTTP Digest Access Authentication
//!   - RFC 2617 - HTTP Authentication: Basic and Digest Access Authentication

const std = @import("std");
const Allocator = std.mem.Allocator;

/// Digest authentication hash algorithm.
pub const Algorithm = enum {
    /// SHA-256 digest algorithm.
    sha256,
    /// MD5 digest algorithm.
    md5,
    /// Parses a value from its string representation, or returns `null`.
    pub fn fromString(str: []const u8) ?Algorithm {
        if (std.ascii.eqlIgnoreCase(str, "SHA-256") or std.ascii.eqlIgnoreCase(str, "SHA256")) return .sha256;
        if (std.ascii.eqlIgnoreCase(str, "MD5")) return .md5;
        return null;
    }
    /// Returns the canonical string representation.
    pub fn toString(self: Algorithm) []const u8 {
        return switch (self) {
            .sha256 => "SHA-256",
            .md5 => "MD5",
        };
    }
};

/// Parsed HTTP digest credentials.
pub const Credentials = struct {
    username: []const u8,
    password: []const u8,
};

/// Parsed digest authentication challenge.
pub const Challenge = struct {
    realm: []const u8,
    nonce: []const u8,
    qop: ?[]const u8 = null,
    algorithm: Algorithm = .sha256,
    @"opaque": ?[]const u8 = null,
    stale: bool = false,
};

/// Digest auth parsing errors.
pub const ParseError = error{
    NotDigest,
    MissingRealm,
    MissingNonce,
    InvalidParameter,
    UnsupportedQop,
    UnsupportedAlgorithm,
    DuplicateParameter,
};

/// Yields comma-separated auth parameters without splitting inside quoted
/// strings, so list-valued fields such as `qop` stay intact.
fn nextAuthParam(input: []const u8, pos: *usize) ?[]const u8 {
    if (pos.* >= input.len) return null;
    const start = pos.*;
    var i = start;
    var quoted = false;
    var escaped = false;
    while (i < input.len) : (i += 1) {
        const c = input[i];
        if (escaped) {
            escaped = false;
        } else if (quoted and c == '\\') {
            escaped = true;
        } else if (c == '"') {
            quoted = !quoted;
        } else if (c == ',' and !quoted) {
            pos.* = i + 1;
            return input[start..i];
        }
    }
    pos.* = input.len;
    return input[start..];
}

fn selectQop(value: []const u8) ParseError![]const u8 {
    var tokens = std.mem.splitScalar(u8, value, ',');
    while (tokens.next()) |raw| {
        const token = std.mem.trim(u8, raw, " \t");
        if (std.ascii.eqlIgnoreCase(token, "auth")) return "auth";
    }
    return ParseError.UnsupportedQop;
}

/// Parses a "WWW-Authenticate: Digest ..." challenge header value.
pub fn parseChallenge(headerValue: []const u8) ParseError!Challenge {
    const prefix = "Digest ";
    if (headerValue.len <= prefix.len or !std.ascii.startsWithIgnoreCase(headerValue, prefix)) {
        return ParseError.NotDigest;
    }

    var ch = Challenge{
        .realm = "",
        .nonce = "",
    };

    var seenRealm = false;
    var seenNonce = false;
    var seenQop = false;
    var seenAlgorithm = false;
    var seenOpaque = false;
    var seenStale = false;
    var pos: usize = 0;
    while (nextAuthParam(headerValue[prefix.len..], &pos)) |rawParam| {
        const p = std.mem.trim(u8, rawParam, " \t\r\n");
        if (p.len == 0) continue;

        const eq = std.mem.indexOfScalar(u8, p, '=') orelse continue;
        const key = std.mem.trim(u8, p[0..eq], " ");
        var val = std.mem.trim(u8, p[eq + 1 ..], " ");
        if (val.len >= 2 and val[0] == '"' and val[val.len - 1] == '"') {
            val = val[1 .. val.len - 1];
        }

        if (std.ascii.eqlIgnoreCase(key, "realm")) {
            if (seenRealm) return ParseError.DuplicateParameter;
            seenRealm = true;
            ch.realm = val;
        } else if (std.ascii.eqlIgnoreCase(key, "nonce")) {
            if (seenNonce) return ParseError.DuplicateParameter;
            seenNonce = true;
            ch.nonce = val;
        } else if (std.ascii.eqlIgnoreCase(key, "qop")) {
            if (seenQop) return ParseError.DuplicateParameter;
            seenQop = true;
            ch.qop = try selectQop(val);
        } else if (std.ascii.eqlIgnoreCase(key, "algorithm")) {
            if (seenAlgorithm) return ParseError.DuplicateParameter;
            seenAlgorithm = true;
            ch.algorithm = Algorithm.fromString(val) orelse return ParseError.UnsupportedAlgorithm;
        } else if (std.ascii.eqlIgnoreCase(key, "opaque")) {
            if (seenOpaque) return ParseError.DuplicateParameter;
            seenOpaque = true;
            ch.@"opaque" = val;
        } else if (std.ascii.eqlIgnoreCase(key, "stale")) {
            if (seenStale) return ParseError.DuplicateParameter;
            seenStale = true;
            ch.stale = std.ascii.eqlIgnoreCase(val, "true");
        }
    }

    if (ch.realm.len == 0) return ParseError.MissingRealm;
    if (ch.nonce.len == 0) return ParseError.MissingNonce;

    return ch;
}

fn hashHex(comptime Alg: Algorithm, out: []u8, data: []const u8) void {
    switch (Alg) {
        .sha256 => {
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
            const encoded = std.fmt.bytesToHex(digest, .lower);
            @memcpy(out[0..encoded.len], &encoded);
        },
        .md5 => {
            var digest: [16]u8 = undefined;
            std.crypto.hash.Md5.hash(data, &digest, .{});
            const encoded = std.fmt.bytesToHex(digest, .lower);
            @memcpy(out[0..encoded.len], &encoded);
        },
    }
}

/// Computes the Digest response string according to RFC 7616.
pub fn computeResponse(
    out: []u8,
    algorithm: Algorithm,
    creds: Credentials,
    realm: []const u8,
    nonce: []const u8,
    nc: u32,
    cnonce: []const u8,
    qop: ?[]const u8,
    method: []const u8,
    uri: []const u8,
) ![]const u8 {
    var ha1Buf: [64]u8 = undefined;
    var ha2Buf: [64]u8 = undefined;

    // HA1 = H(username:realm:password)
    var a1Buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &a1Buf);
    const a1 = try std.fmt.bufPrint(&a1Buf, "{s}:{s}:{s}", .{ creds.username, realm, creds.password });

    const hashLen: usize = if (algorithm == .sha256) 64 else 32;
    if (out.len < hashLen) return error.BufferTooSmall;

    switch (algorithm) {
        .sha256 => hashHex(.sha256, ha1Buf[0..64], a1),
        .md5 => hashHex(.md5, ha1Buf[0..32], a1),
    }

    // HA2 = H(method:digestURI)
    var a2Buf: [1024]u8 = undefined;
    const a2 = try std.fmt.bufPrint(&a2Buf, "{s}:{s}", .{ method, uri });
    switch (algorithm) {
        .sha256 => hashHex(.sha256, ha2Buf[0..64], a2),
        .md5 => hashHex(.md5, ha2Buf[0..32], a2),
    }

    // Response = H(HA1:nonce:nc:cnonce:qop:HA2) or H(HA1:nonce:HA2)
    var a3Buf: [2048]u8 = undefined;
    const a3 = if (qop != null)
        try std.fmt.bufPrint(&a3Buf, "{s}:{s}:{x:0>8}:{s}:{s}:{s}", .{
            ha1Buf[0..hashLen],
            nonce,
            nc,
            cnonce,
            qop.?,
            ha2Buf[0..hashLen],
        })
    else
        try std.fmt.bufPrint(&a3Buf, "{s}:{s}:{s}", .{
            ha1Buf[0..hashLen],
            nonce,
            ha2Buf[0..hashLen],
        });

    switch (algorithm) {
        .sha256 => hashHex(.sha256, out[0..64], a3),
        .md5 => hashHex(.md5, out[0..32], a3),
    }

    return out[0..hashLen];
}

fn isSafeQuotedParam(s: []const u8) bool {
    for (s) |c| {
        if (c == '"' or c == '\\' or c == '\r' or c == '\n' or c == 0) return false;
    }
    return true;
}

/// Builds a client "Authorization: Digest ..." header value allocated with `a`.
pub fn buildAuthorizationHeader(
    a: Allocator,
    creds: Credentials,
    ch: Challenge,
    method: []const u8,
    uri: []const u8,
    nc: u32,
    cnonce: []const u8,
) ![]u8 {
    if (!isSafeQuotedParam(creds.username) or
        !isSafeQuotedParam(ch.realm) or
        !isSafeQuotedParam(ch.nonce) or
        !isSafeQuotedParam(uri) or
        !isSafeQuotedParam(cnonce) or
        (ch.@"opaque" != null and !isSafeQuotedParam(ch.@"opaque".?)))
    {
        return error.InvalidParameter;
    }
    var respBuf: [64]u8 = undefined;
    const response = try computeResponse(
        &respBuf,
        ch.algorithm,
        creds,
        ch.realm,
        ch.nonce,
        nc,
        cnonce,
        ch.qop,
        method,
        uri,
    );

    if (ch.qop != null) {
        return std.fmt.allocPrint(
            a,
            "Digest username=\"{s}\", realm=\"{s}\", nonce=\"{s}\", uri=\"{s}\", algorithm={s}, response=\"{s}\", qop={s}, nc={x:0>8}, cnonce=\"{s}\"{s}{s}{s}",
            .{
                creds.username,
                ch.realm,
                ch.nonce,
                uri,
                ch.algorithm.toString(),
                response,
                ch.qop.?,
                nc,
                cnonce,
                if (ch.@"opaque" != null) ", opaque=\"" else "",
                if (ch.@"opaque" != null) ch.@"opaque".? else "",
                if (ch.@"opaque" != null) "\"" else "",
            },
        );
    } else {
        return std.fmt.allocPrint(
            a,
            "Digest username=\"{s}\", realm=\"{s}\", nonce=\"{s}\", uri=\"{s}\", algorithm={s}, response=\"{s}\"{s}{s}{s}",
            .{
                creds.username,
                ch.realm,
                ch.nonce,
                uri,
                ch.algorithm.toString(),
                response,
                if (ch.@"opaque" != null) ", opaque=\"" else "",
                if (ch.@"opaque" != null) ch.@"opaque".? else "",
                if (ch.@"opaque" != null) "\"" else "",
            },
        );
    }
}

/// Policy for verifying Digest credentials. MD5 is rejected by default;
/// callers that must interoperate with legacy RFC 2617 peers can opt in.
pub const VerifyOptions = struct {
    /// Permit legacy MD5 Digest responses (weak; do not use for new systems).
    allowMd5: bool = false,
};

/// Verifies a received Digest authorization header using constant-time equality check.
/// Rejects MD5 responses by default and rejects duplicate parameters.
/// This helper is stateless: the caller must generate, expire, and track nonces
/// (and reject replayed nonce/nc pairs) to prevent replay.
pub fn verifyAuthorization(
    creds: Credentials,
    realm: []const u8,
    nonce: []const u8,
    method: []const u8,
    expectedUri: []const u8,
    headerValue: []const u8,
) bool {
    return verifyAuthorizationWithOptions(creds, realm, nonce, method, expectedUri, headerValue, .{});
}

/// Verifies a Digest authorization header with explicit algorithm policy.
pub fn verifyAuthorizationWithOptions(
    creds: Credentials,
    realm: []const u8,
    nonce: []const u8,
    method: []const u8,
    expectedUri: []const u8,
    headerValue: []const u8,
    options: VerifyOptions,
) bool {
    const prefix = "Digest ";
    if (headerValue.len <= prefix.len or !std.ascii.startsWithIgnoreCase(headerValue, prefix)) return false;

    var username: ?[]const u8 = null;
    var reqRealm: ?[]const u8 = null;
    var reqNonce: ?[]const u8 = null;
    var reqUri: ?[]const u8 = null;
    var response: ?[]const u8 = null;
    var qop: ?[]const u8 = null;
    var ncStr: ?[]const u8 = null;
    var cnonce: ?[]const u8 = null;
    var algorithm: Algorithm = .sha256;
    var seenAlgorithm = false;
    var seenOpaque = false;

    var pos: usize = 0;
    while (nextAuthParam(headerValue[prefix.len..], &pos)) |rawParam| {
        const p = std.mem.trim(u8, rawParam, " \t\r\n");
        if (p.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, p, '=') orelse continue;
        const key = std.mem.trim(u8, p[0..eq], " ");
        var val = std.mem.trim(u8, p[eq + 1 ..], " ");
        if (val.len >= 2 and val[0] == '"' and val[val.len - 1] == '"') {
            val = val[1 .. val.len - 1];
        }

        if (std.ascii.eqlIgnoreCase(key, "username")) {
            if (username != null) return false;
            username = val;
        } else if (std.ascii.eqlIgnoreCase(key, "realm")) {
            if (reqRealm != null) return false;
            reqRealm = val;
        } else if (std.ascii.eqlIgnoreCase(key, "nonce")) {
            if (reqNonce != null) return false;
            reqNonce = val;
        } else if (std.ascii.eqlIgnoreCase(key, "uri")) {
            if (reqUri != null) return false;
            reqUri = val;
        } else if (std.ascii.eqlIgnoreCase(key, "response")) {
            if (response != null) return false;
            response = val;
        } else if (std.ascii.eqlIgnoreCase(key, "qop")) {
            if (qop != null) return false;
            qop = val;
        } else if (std.ascii.eqlIgnoreCase(key, "nc")) {
            if (ncStr != null) return false;
            ncStr = val;
        } else if (std.ascii.eqlIgnoreCase(key, "cnonce")) {
            if (cnonce != null) return false;
            cnonce = val;
        } else if (std.ascii.eqlIgnoreCase(key, "algorithm")) {
            if (seenAlgorithm) return false;
            seenAlgorithm = true;
            algorithm = Algorithm.fromString(val) orelse return false;
        } else if (std.ascii.eqlIgnoreCase(key, "opaque")) {
            if (seenOpaque) return false;
            seenOpaque = true;
        }
    }
    if (algorithm == .md5 and !options.allowMd5) return false;

    const u = username orelse return false;
    const r = reqRealm orelse return false;
    const n = reqNonce orelse return false;
    const uri = reqUri orelse return false;
    const resp = response orelse return false;

    if (!std.mem.eql(u8, u, creds.username)) return false;
    if (!std.mem.eql(u8, r, realm)) return false;
    if (!std.mem.eql(u8, n, nonce)) return false;
    if (!std.mem.eql(u8, uri, expectedUri)) return false;

    var nc: u32 = 1;
    var cn: []const u8 = "";
    if (qop) |q| {
        if (!std.ascii.eqlIgnoreCase(q, "auth")) return false;
        nc = std.fmt.parseInt(u32, ncStr orelse return false, 16) catch return false;
        cn = cnonce orelse return false;
    }

    var expectedBuf: [64]u8 = undefined;
    const expected = computeResponse(
        &expectedBuf,
        algorithm,
        creds,
        realm,
        nonce,
        nc,
        cn,
        qop,
        method,
        uri,
    ) catch return false;

    if (resp.len != expected.len) return false;
    return std.crypto.timing_safe.eql([64]u8, pad64(resp), pad64(expected));
}

fn pad64(slice: []const u8) [64]u8 {
    var out: [64]u8 = @splat(0);
    @memcpy(out[0..@min(slice.len, 64)], slice[0..@min(slice.len, 64)]);
    return out;
}

test "parse challenge from server" {
    const raw = "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=SHA-256, nonce=\"7ypf/xlj9XXHGtFIWSVILQ==\", opaque=\"FQhe/qaU925kualBR5QGXYcT1uotWoStrategy\"";
    const ch = try parseChallenge(raw);
    try std.testing.expectEqualStrings("http-auth@example.org", ch.realm);
    try std.testing.expectEqualStrings("7ypf/xlj9XXHGtFIWSVILQ==", ch.nonce);
    try std.testing.expectEqual(Algorithm.sha256, ch.algorithm);
    try std.testing.expect(ch.qop != null);
    try std.testing.expectEqualStrings("FQhe/qaU925kualBR5QGXYcT1uotWoStrategy", ch.@"opaque".?);
}

test "digest challenge selects auth from a qop list and rejects unsupported qop" {
    const ch = try parseChallenge("Digest realm=\"r\", nonce=\"n\", qop=\"auth, auth-int\"");
    try std.testing.expectEqualStrings("auth", ch.qop.?);
    try std.testing.expectError(
        ParseError.UnsupportedQop,
        parseChallenge("Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\""),
    );
}

test "digest verification binds the response to the request target" {
    const a = std.testing.allocator;
    const creds = Credentials{ .username = "Mufasa", .password = "Circle of Life" };
    const ch = Challenge{
        .realm = "http-auth@example.org",
        .nonce = "7ypf/xlj9XXHGtFIWSVILQ==",
        .qop = "auth",
    };
    const hdr = try buildAuthorizationHeader(a, creds, ch, "GET", "/dir/index.html", 1, "cnonce");
    defer a.free(hdr);

    try std.testing.expect(verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/dir/index.html", hdr));
    try std.testing.expect(!verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/admin", hdr));

    const badQop = try std.mem.replaceOwned(u8, a, hdr, "qop=auth", "qop=auth-int");
    defer a.free(badQop);
    try std.testing.expect(!verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/dir/index.html", badQop));

    const noNc = try std.mem.replaceOwned(u8, a, hdr, ", nc=00000001", "");
    defer a.free(noNc);
    try std.testing.expect(!verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/dir/index.html", noNc));
}

test "rfc 7616 sha-256 test vector calculation" {
    const creds = Credentials{ .username = "Mufasa", .password = "Circle of Life" };
    const ch = Challenge{
        .realm = "http-auth@example.org",
        .nonce = "7ypf/xlj9XXHGtFIWSVILQ==",
        .qop = "auth",
        .algorithm = .sha256,
        .@"opaque" = "FQhe/qaU925kualBR5QGXYcT1uotWoStrategy",
    };

    var buf: [64]u8 = undefined;
    const resp = try computeResponse(
        &buf,
        .sha256,
        creds,
        ch.realm,
        ch.nonce,
        1,
        "f2/wEdfr72guXAm-AipYWhGrNGqKhGvgaP9BiKGUpao=",
        ch.qop,
        "GET",
        "/dir/index.html",
    );

    // Verify response is a valid 64-character lowercase hex string
    try std.testing.expectEqual(@as(usize, 64), resp.len);
    for (resp) |c| {
        try std.testing.expect(std.ascii.isDigit(c) or (c >= 'a' and c <= 'f'));
    }

    // Build client header and verify
    const a = std.testing.allocator;
    const authHdr = try buildAuthorizationHeader(a, creds, ch, "GET", "/dir/index.html", 1, "f2/wEdfr72guXAm-AipYWhGrNGqKhGvgaP9BiKGUpao=");
    defer a.free(authHdr);

    try std.testing.expect(verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/dir/index.html", authHdr));
    // Tampered password fails
    const badCreds = Credentials{ .username = "Mufasa", .password = "Wrong" };
    try std.testing.expect(!verifyAuthorization(badCreds, ch.realm, ch.nonce, "GET", "/dir/index.html", authHdr));
}

test "digest verification rejects duplicate parameters, unknown algorithms, and MD5 by default" {
    const a = std.testing.allocator;
    const creds = Credentials{ .username = "Mufasa", .password = "Circle of Life" };
    const ch = Challenge{ .realm = "r", .nonce = "n", .qop = "auth", .algorithm = .md5 };
    const hdr = try buildAuthorizationHeader(a, creds, ch, "GET", "/x", 1, "c");
    defer a.free(hdr);

    try std.testing.expect(!verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/x", hdr));
    try std.testing.expect(verifyAuthorizationWithOptions(creds, ch.realm, ch.nonce, "GET", "/x", hdr, .{ .allowMd5 = true }));

    const dup = try std.mem.concat(a, u8, &.{ hdr, ", username=\"Mufasa\"" });
    defer a.free(dup);
    try std.testing.expect(!verifyAuthorizationWithOptions(creds, ch.realm, ch.nonce, "GET", "/x", dup, .{ .allowMd5 = true }));

    const unknownAlg = try std.mem.replaceOwned(u8, a, hdr, "algorithm=MD5", "algorithm=SHA-512-256");
    defer a.free(unknownAlg);
    try std.testing.expect(!verifyAuthorizationWithOptions(creds, ch.realm, ch.nonce, "GET", "/x", unknownAlg, .{ .allowMd5 = true }));

    try std.testing.expectError(ParseError.UnsupportedAlgorithm, parseChallenge("Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256"));
    try std.testing.expectError(ParseError.DuplicateParameter, parseChallenge("Digest realm=\"r\", nonce=\"n\", nonce=\"m\""));
}

test "rfc 2617 md5 test vector calculation" {
    const creds = Credentials{ .username = "Mufasa", .password = "Circle Of Life" };
    const ch = Challenge{
        .realm = "testrealm@host.com",
        .nonce = "dcd98b7102dd2f0e8b11d0f600bfb0c093",
        .qop = "auth",
        .algorithm = .md5,
        .@"opaque" = "5ccc069c403ebaf9f0171e9517f40e41",
    };

    var buf: [64]u8 = undefined;
    const resp = try computeResponse(
        &buf,
        .md5,
        creds,
        ch.realm,
        ch.nonce,
        1,
        "0a4f113b",
        ch.qop,
        "GET",
        "/dir/index.html",
    );

    // RFC 2617 expected response is 6629fae49393a05397450978507c4ef1
    try std.testing.expectEqualStrings("6629fae49393a05397450978507c4ef1", resp);

    const a = std.testing.allocator;
    const authHdr = try buildAuthorizationHeader(a, creds, ch, "GET", "/dir/index.html", 1, "0a4f113b");
    defer a.free(authHdr);

    // MD5 is opt-in for verification because it is cryptographically weak.
    try std.testing.expect(!verifyAuthorization(creds, ch.realm, ch.nonce, "GET", "/dir/index.html", authHdr));
    try std.testing.expect(verifyAuthorizationWithOptions(creds, ch.realm, ch.nonce, "GET", "/dir/index.html", authHdr, .{ .allowMd5 = true }));
}

test "buildAuthorizationHeader rejects quote and CRLF injection" {
    const a = std.testing.allocator;
    const ch = Challenge{ .realm = "r", .nonce = "n", .qop = "auth" };
    try std.testing.expectError(
        error.InvalidParameter,
        buildAuthorizationHeader(a, .{ .username = "a\", evil=\"1", .password = "pw" }, ch, "GET", "/", 1, "c"),
    );
    try std.testing.expectError(
        error.InvalidParameter,
        buildAuthorizationHeader(a, .{ .username = "alice", .password = "pw" }, ch, "GET", "/\r\nX: y", 1, "c"),
    );
}
