//! HTTP/1 module entry point: version-neutral dispatch over HTTP/1.0 and
//! HTTP/1.1 modules sharing one wire engine.
//!
//! - `common/root.zig` owns parsing primitives, serialization, framing.
//! - `http10/root.zig` and `http11/root.zig` own version-specific policy.
//!
//! Runtime parsers accept either version; the version-specific modules
//! enforce strict 1.0/1.1 rules when a caller pins one.

pub const common = @import("common/root.zig");
pub const http10 = @import("http10/root.zig");
pub const http11 = @import("http11/root.zig");

pub const Version = common.Version;
pub const Options = common.Options;
pub const ParseError = common.ParseError;
pub const HeadResult = common.HeadResult;
pub const Field = common.Field;
pub const Framing = common.Framing;
pub const FramingDecision = common.FramingDecision;
pub const ChunkedDecoder = common.ChunkedDecoder;
pub const WriteError = common.WriteError;
pub const Header = common.Header;
pub const RequestOptions = common.RequestOptions;
pub const ResponseOptions = common.ResponseOptions;

/// Parses either HTTP/1.0 or HTTP/1.1 request heads (version-neutral).
pub const parseRequestHead = common.parser.parseRequestHead;
/// Parses either HTTP/1.0 or HTTP/1.1 response heads (version-neutral).
pub const parseResponseHead = common.parser.parseResponseHead;
/// True when `minorVersion` is a supported HTTP/1.x version.
pub fn supportsMinor(minorVersion: u8) bool {
    return minorVersion == 0 or minorVersion == 1;
}
/// Maps a runtime minor version to the semantics `Version`.
pub fn versionForMinor(minorVersion: u8) ?Version {
    return switch (minorVersion) {
        0 => .http10,
        1 => .http11,
        else => null,
    };
}
/// Version-aware framing decision.
pub fn decideFraming(version: Version, fields: []const Field, isResponse: bool, status: u16, requestMethod: []const u8) ParseError!FramingDecision {
    return switch (version) {
        .http10 => http10.decideFraming(fields, isResponse, status, requestMethod),
        .http11 => http11.decideFraming(fields, isResponse, status, requestMethod),
    };
}
/// Version-aware persistence decision.
pub fn shouldKeepAlive(version: Version, headers: anytype) bool {
    return switch (version) {
        .http10 => http10.shouldKeepAlive(headers),
        .http11 => http11.shouldKeepAlive(headers),
    };
}
/// Dispatches request serialization to the selected version module.
pub fn buildRequest(allocator: @import("std").mem.Allocator, method: []const u8, target: []const u8, body: ?[]const u8, opts: RequestOptions) WriteError![]u8 {
    return if (opts.minorVersion == 0)
        http10.buildRequest(allocator, method, target, body, opts)
    else
        http11.buildRequest(allocator, method, target, body, opts);
}
/// Dispatches response serialization to the selected version module.
pub fn buildResponse(allocator: @import("std").mem.Allocator, statusCode: u16, reason: []const u8, body: ?[]const u8, opts: ResponseOptions, methodHead: bool) WriteError![]u8 {
    return if (opts.minorVersion == 0)
        http10.buildResponse(allocator, statusCode, reason, body, opts, methodHead)
    else
        http11.buildResponse(allocator, statusCode, reason, body, opts, methodHead);
}

test "HTTP/1 dispatch selects version modules" {
    try std.testing.expect(supportsMinor(0));
    try std.testing.expect(supportsMinor(1));
    try std.testing.expect(!supportsMinor(2));
    try std.testing.expectEqual(Version.http10, versionForMinor(0).?);
    try std.testing.expectEqual(Version.http11, versionForMinor(1).?);

    const a = std.testing.allocator;
    const r10 = try buildRequest(a, "GET", "/", null, .{ .minorVersion = 0 });
    defer a.free(r10);
    try std.testing.expect(std.mem.startsWith(u8, r10, "GET / HTTP/1.0\r\n"));
    const r11 = try buildRequest(a, "GET", "/", null, .{ .host = "example.com" });
    defer a.free(r11);
    try std.testing.expect(std.mem.startsWith(u8, r11, "GET / HTTP/1.1\r\n"));
}

const std = @import("std");
