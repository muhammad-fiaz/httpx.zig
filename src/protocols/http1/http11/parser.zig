//! HTTP/1.1 message parsing policy (RFC 9110/9112).
//!
//! HTTP/1.1 requires exactly one Host field, supports chunked transfer
//! coding with trailer filtering, and defaults to persistent connections.
//! Parsing primitives are shared from `../common/root.zig`.

const common = @import("../common/root.zig");

pub const ParseError = common.ParseError;
pub const Options = common.Options;
pub const HeadResult = common.HeadResult;
pub const Field = common.Field;
pub const FramingDecision = common.FramingDecision;

/// HTTP/1.1 requests require exactly one Host field (RFC 9112 §3.2).
pub const requiresHost = true;
/// HTTP/1.1 supports the `chunked` transfer coding.
pub const allowsChunked = true;
/// HTTP/1.1 connections stay open unless `Connection: close` is sent.
pub const defaultKeepAlive = true;

/// Parses a request head and requires the wire version to be HTTP/1.1.
pub fn parseRequestHead(buf: []const u8, opts: Options) ParseError!HeadResult {
    const head = try common.parser.parseRequestHead(buf, opts);
    if (head.minorVersion != 1) return ParseError.UnsupportedHttpVersion;
    return head;
}

/// Parses a response head and requires the wire version to be HTTP/1.1.
pub fn parseResponseHead(buf: []const u8, opts: Options) ParseError!HeadResult {
    const head = try common.parser.parseResponseHead(buf, opts);
    if (head.minorVersion != 1) return ParseError.UnsupportedHttpVersion;
    return head;
}

/// Validates request-target and exactly-one-Host rules for HTTP/1.1.
pub fn validateRequest(method: []const u8, target: []const u8, fields: []const Field) bool {
    return common.semantics.validRequestTargetAndHost(method, target, 1, fields);
}

/// Decides body framing with HTTP/1.1 rules (chunked allowed).
pub fn decideFraming(fields: []const Field, isResponse: bool, status: u16, requestMethod: []const u8) ParseError!FramingDecision {
    return common.parser.framingFull(fields, .{
        .isResponse = isResponse,
        .status = status,
        .requestMethod = requestMethod,
        .isHttp10 = false,
    });
}

/// HTTP/1.1 defaults to persistent; `Connection: close` terminates it.
pub fn shouldKeepAlive(headers: anytype) bool {
    return common.semantics.shouldKeepAlive(.http11, headers);
}

test "HTTP/1.1 framing allows chunked and requires Host" {
    const te = [_]Field{.{ .name = "Transfer-Encoding", .value = "chunked" }};
    try std.testing.expectEqual(common.Framing.chunked, (try decideFraming(te[0..], true, 200, "GET")).framing);

    const none = [_]Field{};
    try std.testing.expect(shouldKeepAlive(none[0..]));
    const close = [_]Field{.{ .name = "Connection", .value = "close" }};
    try std.testing.expect(!shouldKeepAlive(close[0..]));

    try std.testing.expectError(ParseError.UnsupportedHttpVersion, parseRequestHead("GET / HTTP/1.0\r\n\r\n", .{}));
    const noHost = [_]Field{};
    try std.testing.expect(!validateRequest("GET", "/", &noHost));
    const host = [_]Field{.{ .name = "Host", .value = "example.com" }};
    try std.testing.expect(validateRequest("GET", "/", host[0..]));
}

const std = @import("std");
