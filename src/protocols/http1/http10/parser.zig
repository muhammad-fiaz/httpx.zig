//! HTTP/1.0 message parsing policy (RFC 1945, RFC 9112 §2.3).
//!
//! HTTP/1.0 requires no Host field, defaults to non-persistent connections,
//! and forbids `Transfer-Encoding: chunked`. Parsing primitives are shared
//! from `../common/root.zig`; this module enforces the 1.0 decisions.

const common = @import("../common/root.zig");

pub const ParseError = common.ParseError;
pub const Options = common.Options;
pub const HeadResult = common.HeadResult;
pub const Field = common.Field;
pub const FramingDecision = common.FramingDecision;

/// HTTP/1.0 requests do not require a Host field.
pub const requiresHost = false;
/// HTTP/1.0 has no chunked transfer coding.
pub const allowsChunked = false;
/// HTTP/1.0 connections close unless `Connection: keep-alive` is negotiated.
pub const defaultKeepAlive = false;

/// Parses a request head and requires the wire version to be HTTP/1.0.
pub fn parseRequestHead(buf: []const u8, opts: Options) ParseError!HeadResult {
    const head = try common.parser.parseRequestHead(buf, opts);
    if (head.minorVersion != 0) return ParseError.UnsupportedHttpVersion;
    return head;
}

/// Parses a response head and requires the wire version to be HTTP/1.0.
pub fn parseResponseHead(buf: []const u8, opts: Options) ParseError!HeadResult {
    const head = try common.parser.parseResponseHead(buf, opts);
    if (head.minorVersion != 0) return ParseError.UnsupportedHttpVersion;
    return head;
}

/// Validates request-target and Host rules for HTTP/1.0.
pub fn validateRequest(method: []const u8, target: []const u8, fields: []const Field) bool {
    return common.semantics.validRequestTargetAndHost(method, target, 0, fields);
}

/// Decides body framing with HTTP/1.0 rules (`chunked` is rejected).
pub fn decideFraming(fields: []const Field, isResponse: bool, status: u16, requestMethod: []const u8) ParseError!FramingDecision {
    return common.parser.framingFull(fields, .{
        .isResponse = isResponse,
        .status = status,
        .requestMethod = requestMethod,
        .isHttp10 = true,
    });
}

/// HTTP/1.0 defaults to close; only an explicit `Connection: keep-alive` keeps it open.
pub fn shouldKeepAlive(headers: anytype) bool {
    return common.semantics.shouldKeepAlive(.http10, headers);
}

test "HTTP/1.0 framing rejects chunked and defaults to close" {
    const cl = [_]Field{.{ .name = "Content-Length", .value = "5" }};
    try std.testing.expectEqual(common.Framing.contentLength, (try decideFraming(cl[0..], true, 200, "GET")).framing);

    const te = [_]Field{.{ .name = "Transfer-Encoding", .value = "chunked" }};
    try std.testing.expectError(ParseError.AmbiguousFraming, decideFraming(te[0..], true, 200, "GET"));

    const none = [_]Field{};
    try std.testing.expect(!shouldKeepAlive(none[0..]));
    const ka = [_]Field{.{ .name = "Connection", .value = "keep-alive" }};
    try std.testing.expect(shouldKeepAlive(ka[0..]));

    try std.testing.expectError(ParseError.UnsupportedHttpVersion, parseRequestHead("GET / HTTP/1.1\r\nHost: x\r\n\r\n", .{}));
    const req = try parseRequestHead("GET / HTTP/1.0\r\n\r\n", .{});
    try std.testing.expectEqual(@as(u8, 0), req.minorVersion);
    try std.testing.expect(validateRequest("GET", "/", &none));
}

const std = @import("std");
