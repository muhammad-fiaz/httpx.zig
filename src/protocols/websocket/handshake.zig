//! WebSocket handshake (RFC 6455 section 4): HTTP/1.1 Upgrade exchange,
//! Sec-WebSocket-Accept computation, client request building, server validation.
//!
//! References:
//!   - RFC 6455 Section 4 — Opening Handshake
//!   - RFC 6455 Section 1.3 — WebSocket Accept (magic GUID)

const std = @import("std");
const Allocator = std.mem.Allocator;
pub const frame = @import("frame.zig");
pub const deflate = @import("deflate.zig");
const parseMod = @import("../../common/root.zig").parse;
const semantics = @import("../http1/common/semantics.zig");

/// Magic GUID from RFC 6455 section 1.3 used in Sec-WebSocket-Accept.
pub const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// Handshake

/// Computes Sec-WebSocket-Accept from the client's Sec-WebSocket-Key.
pub fn computeAccept(key: []const u8, out: *[28]u8) void {
    var sha = std.crypto.hash.Sha1.init(.{});
    sha.update(key);
    sha.update(GUID);
    var digest: [20]u8 = undefined;
    sha.final(&digest);
    _ = std.base64.standard.Encoder.encode(out, &digest);
}

/// Errors from building a client upgrade request.
pub const BuildError = error{ InvalidRequest, OutOfMemory };

/// Header fields the handshake manages itself. Caller-supplied extra headers
/// may not replace or duplicate them.
pub fn isReservedHeaderName(name: []const u8) bool {
    const reserved = [_][]const u8{
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-protocol",
        "sec-websocket-extensions",
        "authorization",
        "content-length",
        "transfer-encoding",
    };
    for (reserved) |item| {
        if (std.ascii.eqlIgnoreCase(name, item)) return true;
    }
    return false;
}

/// Validates one caller-supplied header name/value pair before serialization.
pub fn validateExtraHeader(name: []const u8, value: []const u8) bool {
    if (!parseMod.isToken(name) or isReservedHeaderName(name)) return false;
    for (value) |c| {
        if (!parseMod.isFieldValueChar(c)) return false;
    }
    return true;
}

fn validateExtraHeaderLine(line: []const u8) bool {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return false;
    const name = line[0..colon];
    const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
    return validateExtraHeader(name, value);
}

fn appendFmt(out: *std.ArrayList(u8), allocator: Allocator, comptime fmt: []const u8, args: anytype) BuildError!void {
    const text = std.fmt.allocPrint(allocator, fmt, args) catch return error.OutOfMemory;
    defer allocator.free(text);
    out.appendSlice(allocator, text) catch return error.OutOfMemory;
}

/// Structured options for a client upgrade request. Handshake-managed fields
/// are passed separately from caller-supplied extra header lines.
pub const UpgradeRequestOptions = struct {
    extraHeaders: []const []const u8 = &.{},
    subprotocols: []const []const u8 = &.{},
    extensions: ?[]const u8 = null,
    authorization: ?[]const u8 = null,
};

fn validFieldValue(value: []const u8) bool {
    for (value) |c| {
        if (!parseMod.isFieldValueChar(c)) return false;
    }
    return true;
}

/// Builds a client handshake request head (without leading CRLF).
/// Rejects invalid authorities, request targets, keys, and header lines so
/// caller-supplied values cannot inject additional request lines.
pub fn buildUpgradeRequest(
    allocator: Allocator,
    host: []const u8,
    path: []const u8,
    keyB64: []const u8,
    extraHeaders: []const []const u8,
) BuildError![]u8 {
    return buildUpgradeRequestWithOptions(allocator, host, path, keyB64, .{ .extraHeaders = extraHeaders });
}

/// Builds a client handshake request with structured optional fields.
pub fn buildUpgradeRequestWithOptions(
    allocator: Allocator,
    host: []const u8,
    path: []const u8,
    keyB64: []const u8,
    options: UpgradeRequestOptions,
) BuildError![]u8 {
    if (!semantics.validAuthority(host)) return error.InvalidRequest;
    if (path.len == 0 or path[0] != '/') return error.InvalidRequest;
    for (path) |c| {
        if (c <= 0x20 or c == 0x7F) return error.InvalidRequest;
    }
    const decodedLen = std.base64.standard.Decoder.calcSizeForSlice(keyB64) catch return error.InvalidRequest;
    if (decodedLen != 16) return error.InvalidRequest;
    var decodedKey: [16]u8 = undefined;
    std.base64.standard.Decoder.decode(&decodedKey, keyB64) catch return error.InvalidRequest;
    for (options.extraHeaders) |line| {
        if (!validateExtraHeaderLine(line)) return error.InvalidRequest;
    }
    for (options.subprotocols) |protocol| {
        if (!parseMod.isToken(protocol)) return error.InvalidRequest;
    }
    if (options.extensions) |value| {
        if (value.len == 0 or !validFieldValue(value)) return error.InvalidRequest;
    }
    if (options.authorization) |value| {
        if (value.len == 0 or !validFieldValue(value)) return error.InvalidRequest;
    }

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    try appendFmt(&out, allocator, "GET {s} HTTP/1.1\r\n", .{path});
    try appendFmt(&out, allocator, "Host: {s}\r\n", .{host});
    out.appendSlice(allocator, "Upgrade: websocket\r\nConnection: Upgrade\r\n") catch return error.OutOfMemory;
    try appendFmt(&out, allocator, "Sec-WebSocket-Key: {s}\r\n", .{keyB64});
    out.appendSlice(allocator, "Sec-WebSocket-Version: 13\r\n") catch return error.OutOfMemory;
    if (options.authorization) |value| {
        try appendFmt(&out, allocator, "Authorization: {s}\r\n", .{value});
    }
    if (options.subprotocols.len > 0) {
        out.appendSlice(allocator, "Sec-WebSocket-Protocol: ") catch return error.OutOfMemory;
        for (options.subprotocols, 0..) |protocol, index| {
            if (index != 0) out.appendSlice(allocator, ", ") catch return error.OutOfMemory;
            out.appendSlice(allocator, protocol) catch return error.OutOfMemory;
        }
        out.appendSlice(allocator, "\r\n") catch return error.OutOfMemory;
    }
    if (options.extensions) |value| {
        try appendFmt(&out, allocator, "Sec-WebSocket-Extensions: {s}\r\n", .{value});
    }
    for (options.extraHeaders) |line| {
        out.appendSlice(allocator, line) catch return error.OutOfMemory;
        out.appendSlice(allocator, "\r\n") catch return error.OutOfMemory;
    }
    out.appendSlice(allocator, "\r\n") catch return error.OutOfMemory;
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

/// Validates server's 101 response head. Returns true if upgrade accepted.
pub fn validateUpgradeResponse(responseHead: []const u8, expectedAccept: *const [28]u8) bool {
    // The reason phrase is optional (RFC 9112 Section 4): "HTTP/1.1 101"
    // followed by CRLF is a complete status line.
    const statusPrefix = "HTTP/1.1 101";
    if (!std.mem.startsWith(u8, responseHead, statusPrefix)) return false;
    if (responseHead.len > statusPrefix.len) {
        const after = responseHead[statusPrefix.len];
        if (after != ' ' and after != '\r' and after != '\n') return false;
    }
    if (!hasHeaderToken(responseHead, "Upgrade", "websocket")) return false;
    if (!hasHeaderToken(responseHead, "Connection", "Upgrade")) return false;

    // Match the header field itself, not the first occurrence of the text:
    // another field's value must not be able to impersonate the accept token,
    // and duplicate Sec-WebSocket-Accept fields are rejected as ambiguous.
    var acceptCount: usize = 0;
    var acceptMatch = false;
    var pos: usize = 0;
    while (pos < responseHead.len) {
        const end = std.mem.indexOfPos(u8, responseHead, pos, "\r\n") orelse responseHead.len;
        const line = responseHead[pos..end];
        if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
            const fieldName = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(fieldName, "Sec-WebSocket-Accept")) {
                acceptCount += 1;
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                acceptMatch = std.mem.eql(u8, val, expectedAccept);
            }
        }
        pos = if (end < responseHead.len) end + 2 else responseHead.len;
    }
    return acceptCount == 1 and acceptMatch;
}

/// Counts occurrences of header field `name` (case-insensitive) in a header block.
pub fn headerCount(head: []const u8, name: []const u8) usize {
    var count: usize = 0;
    var pos: usize = 0;
    while (pos < head.len) {
        const end = std.mem.indexOfPos(u8, head, pos, "\r\n") orelse head.len;
        const line = head[pos..end];
        if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
            const fieldName = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(fieldName, name)) count += 1;
        }
        pos = if (end < head.len) end + 2 else head.len;
    }
    return count;
}

/// First value of the named field (case-insensitive), trimmed of OWS.
pub fn headerValue(head: []const u8, name: []const u8) ?[]const u8 {
    var pos: usize = 0;
    while (pos < head.len) {
        const end = std.mem.indexOfPos(u8, head, pos, "\r\n") orelse head.len;
        const line = head[pos..end];
        if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
            const fieldName = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(fieldName, name)) {
                return std.mem.trim(u8, line[colon + 1 ..], " \t");
            }
        }
        pos = if (end < head.len) end + 2 else head.len;
    }
    return null;
}

/// Finds a header and verifies one comma-separated token, case-insensitively.
/// WebSocket handshake headers use token lists rather than exact whole-value
/// matching because intermediaries may append connection options.
fn hasHeaderToken(head: []const u8, name: []const u8, wanted: []const u8) bool {
    var pos: usize = 0;
    while (pos < head.len) {
        const end = std.mem.indexOfPos(u8, head, pos, "\r\n") orelse return false;
        const line = head[pos..end];
        if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
            const fieldName = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(fieldName, name)) {
                if (parseMod.hasToken(line[colon + 1 ..], wanted)) return true;
            }
        }
        pos = end + 2;
    }
    return false;
}

test "accept computation matches RFC example" {
    // RFC 6455 section 1.3 example
    var accept: [28]u8 = undefined;
    computeAccept("dGhlIHNhbXBsZSBub25jZQ==", &accept);
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept);
}

test "upgrade request contains required headers" {
    const a = std.testing.allocator;
    const req = try buildUpgradeRequest(a, "srv.example.com", "/chat", "dGhlIHNhbXBsZSBub25jZQ==", &.{});
    defer a.free(req);

    try std.testing.expect(std.mem.indexOf(u8, req, "GET /chat HTTP/1.1\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Upgrade: websocket\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req, "Sec-WebSocket-Version: 13\r\n") != null);
}

test "validate upgrade response accepts correct accept" {
    const resp = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "\r\n";
    try std.testing.expect(validateUpgradeResponse(resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    try std.testing.expect(!validateUpgradeResponse(resp, "AAAAAAAAAAAAAAAAAAAAAAAAAAA="));
}

test "upgrade response requires protocol-switch headers" {
    const resp = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    try std.testing.expect(!validateUpgradeResponse(resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}

test "upgrade response accepts a status line without a reason phrase" {
    const resp = "HTTP/1.1 101\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: keep-alive, Upgrade\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    try std.testing.expect(validateUpgradeResponse(resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    // A longer status code sharing the prefix is not a 101.
    try std.testing.expect(!validateUpgradeResponse("HTTP/1.1 1010 Nope\r\n\r\n", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}

test "upgrade response cannot be spoofed by accept-like text in another field" {
    const resp = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "X-Note: Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "Sec-WebSocket-Accept: wrong\r\n\r\n";
    try std.testing.expect(!validateUpgradeResponse(resp, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}

test "upgrade request rejects CRLF injection and reserved headers" {
    const a = std.testing.allocator;
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    try std.testing.expectError(error.InvalidRequest, buildUpgradeRequest(a, "srv.example.com", "/chat", key, &.{"X-Test: ok\r\nInjected: yes"}));
    try std.testing.expectError(error.InvalidRequest, buildUpgradeRequest(a, "srv.example.com", "/chat", key, &.{"Host: evil.example"}));
    try std.testing.expectError(error.InvalidRequest, buildUpgradeRequest(a, "srv.example.com", "/chat", key, &.{"Sec-WebSocket-Key: bad"}));
    try std.testing.expectError(error.InvalidRequest, buildUpgradeRequest(a, "srv.example.com", "/chat\r\nX: y", key, &.{}));
    try std.testing.expectError(error.InvalidRequest, buildUpgradeRequest(a, "srv.example.com\r\nX: y", "/chat", key, &.{}));
    try std.testing.expectError(error.InvalidRequest, buildUpgradeRequest(a, "srv.example.com", "/chat", "not-base64", &.{}));
}

test "upgrade request accepts valid extra headers" {
    const a = std.testing.allocator;
    const req = try buildUpgradeRequest(a, "srv.example.com:8080", "/chat?x=1", "dGhlIHNhbXBsZSBub25jZQ==", &.{"X-Test: ok"});
    defer a.free(req);
    try std.testing.expect(std.mem.indexOf(u8, req, "X-Test: ok\r\n") != null);
}

test "upgrade response rejects duplicate Sec-WebSocket-Accept headers" {
    const dupMixed = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "Sec-WebSocket-Accept: wrong\r\n\r\n";
    try std.testing.expect(!validateUpgradeResponse(dupMixed, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    const dupSame = "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    try std.testing.expect(!validateUpgradeResponse(dupSame, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
}
