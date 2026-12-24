//! HTTP/1.1 message serialization policy.
//!
//! Forces the `HTTP/1.1` version token, requires a Host field, and supports
//! chunked transfer coding. Wire serialization is shared with HTTP/1.0
//! through `../common/root.zig`.

const common = @import("../common/root.zig");

pub const Error = common.WriteError;
pub const Header = common.Header;
pub const RequestOptions = common.RequestOptions;
pub const ResponseOptions = common.ResponseOptions;

/// Serializes an HTTP/1.1 request (Host is mandatory).
pub fn buildRequest(
    allocator: std.mem.Allocator,
    method: []const u8,
    target: []const u8,
    body: ?[]const u8,
    opts: RequestOptions,
) Error![]u8 {
    var o = opts;
    o.minorVersion = 1;
    return common.writer.buildRequest(allocator, method, target, body, o);
}

/// Serializes an HTTP/1.1 response.
pub fn buildResponse(
    allocator: std.mem.Allocator,
    statusCode: u16,
    reason: []const u8,
    body: ?[]const u8,
    opts: ResponseOptions,
    methodHead: bool,
) Error![]u8 {
    var o = opts;
    o.minorVersion = 1;
    return common.writer.buildResponse(allocator, statusCode, reason, body, o, methodHead);
}

test "HTTP/1.1 writer emits 1.1, requires Host, and supports chunked" {
    const a = std.testing.allocator;
    const req = try buildRequest(a, "GET", "/", null, .{ .host = "example.com" });
    defer a.free(req);
    try std.testing.expect(std.mem.startsWith(u8, req, "GET / HTTP/1.1\r\nHost: example.com\r\n"));
    try std.testing.expectError(Error.InvalidHeader, buildRequest(a, "GET", "/", null, .{}));

    const resp = try buildResponse(a, 200, "OK", "hi", .{ .chunked = true }, false);
    defer a.free(resp);
    try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, resp, "Transfer-Encoding: chunked") != null);
}

const std = @import("std");
