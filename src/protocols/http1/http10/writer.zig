//! HTTP/1.0 message serialization policy.
//!
//! Forces the `HTTP/1.0` version token and rejects features HTTP/1.0 does not
//! support (chunked transfer coding). Wire serialization is shared with
//! HTTP/1.1 through `../common/root.zig`.

const common = @import("../common/root.zig");

pub const Error = common.WriteError;
pub const Header = common.Header;
pub const RequestOptions = common.RequestOptions;
pub const ResponseOptions = common.ResponseOptions;

/// Serializes an HTTP/1.0 request. `chunked` is rejected.
pub fn buildRequest(
    allocator: std.mem.Allocator,
    method: []const u8,
    target: []const u8,
    body: ?[]const u8,
    opts: RequestOptions,
) Error![]u8 {
    if (opts.chunked) return Error.UnsupportedForVersion;
    var o = opts;
    o.minorVersion = 0;
    return common.writer.buildRequest(allocator, method, target, body, o);
}

/// Serializes an HTTP/1.0 response. `chunked` is rejected.
pub fn buildResponse(
    allocator: std.mem.Allocator,
    statusCode: u16,
    reason: []const u8,
    body: ?[]const u8,
    opts: ResponseOptions,
    methodHead: bool,
) Error![]u8 {
    if (opts.chunked) return Error.UnsupportedForVersion;
    var o = opts;
    o.minorVersion = 0;
    return common.writer.buildResponse(allocator, statusCode, reason, body, o, methodHead);
}

test "HTTP/1.0 writer emits 1.0 and rejects chunked" {
    const a = std.testing.allocator;
    const req = try buildRequest(a, "GET", "/", null, .{});
    defer a.free(req);
    try std.testing.expect(std.mem.startsWith(u8, req, "GET / HTTP/1.0\r\n"));
    try std.testing.expectError(Error.UnsupportedForVersion, buildRequest(a, "POST", "/", null, .{ .chunked = true }));

    const resp = try buildResponse(a, 200, "OK", "hi", .{ .headers = &.{.{ .name = "Content-Length", .value = "2" }} }, false);
    defer a.free(resp);
    try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.0 200 OK\r\n"));
    try std.testing.expectError(Error.UnsupportedForVersion, buildResponse(a, 200, "OK", "hi", .{ .chunked = true }, false));
}

const std = @import("std");
