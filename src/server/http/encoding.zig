//! HTTP response content-coding integration for the server.
//!
//! Negotiation uses `common/http/negotiate.zig`, codecs live in
//! `src/compression/`, and this module connects the two for response bodies.

const std = @import("std");
const Allocator = std.mem.Allocator;
const contentNegotiation = @import("../../common/http/root.zig").contentNegotiation;
const compression = @import("../../compression/root.zig");

/// How a response body should be sent.
pub const ResponseCoding = struct {
    /// Bytes to write to the wire.
    body: []const u8,
    /// `Content-Encoding` value describing `body`, or null when unencoded.
    contentEncoding: ?[]const u8,
    /// True when the body is eligible for content negotiation, so the response
    /// should carry `Vary: Accept-Encoding` even when identity is selected.
    varyAcceptEncoding: bool,
};

/// Maps an HTTP content coding to the compression algorithm that implements it.
fn algorithmFor(encoding: contentNegotiation.Encoding) compression.Algorithm {
    return switch (encoding) {
        .zstd => .zstd,
        .br => .brotli,
        .gzip => .gzip,
        // HTTP `deflate` is the zlib-wrapped format (RFC 9110 Section 8.4.2).
        .deflate => .zlib,
        .identity => .identity,
    };
}

/// Minimum response body size before `preferSmaller` attempts compression.
/// Below 256 bytes, headers plus body fit inside a single sub-MSS TCP segment
/// and codec framing plus CPU cost outweigh wire savings across zstd/br/gzip/deflate.
pub const minCompressSize: usize = 256;

/// Decides how to encode a response body given the client's `Accept-Encoding`.
///
/// Returns an unencoded view when no coding is offered, when identity wins
/// negotiation, when the body is empty, when it is larger than `maxInput`, or
/// when `preferSmaller` is set and the body is smaller than `minCompressSize`
/// (while still returning `error.NotAcceptable` if `identity` is disallowed).
/// When `contentEncoding` is non-null the caller owns `body` and must free it
/// with `allocator`; otherwise `body` borrows the input unchanged.
pub fn encodeResponseBody(
    allocator: Allocator,
    body: []const u8,
    acceptEncoding: ?[]const u8,
    config: compression.Config,
    maxInput: usize,
) !ResponseCoding {
    const varies = body.len > 0 and body.len <= maxInput;
    const unencoded: ResponseCoding = .{ .body = body, .contentEncoding = null, .varyAcceptEncoding = varies };
    if (!varies) return unencoded;

    const header = acceptEncoding orelse return unencoded;
    const selected = contentNegotiation.negotiate(header) orelse return error.NotAcceptable;
    if (selected == .identity) return unencoded;
    if (config.preferSmaller and body.len < minCompressSize and
        std.mem.indexOf(u8, header, "q=0") == null and
        contentNegotiation.quality(header, .identity) > 0)
    {
        return unencoded;
    }

    var cfg = config;
    cfg.preferSmaller = false;
    const result = try compression.compressWithConfig(allocator, algorithmFor(selected), body, cfg);
    if (config.preferSmaller and result.bytes.len >= body.len) {
        if (contentNegotiation.quality(header, .identity) > 0) {
            allocator.free(result.bytes);
            return unencoded;
        }
        return .{ .body = result.bytes, .contentEncoding = selected.token(), .varyAcceptEncoding = true };
    }
    return .{ .body = result.bytes, .contentEncoding = selected.token(), .varyAcceptEncoding = true };
}

test "response encoding negotiates, falls back, and rejects unacceptable headers" {
    const a = std.testing.allocator;
    const compressible = compression.common.repeated("compressible response payload ", 64);

    const zstd = try encodeResponseBody(a, compressible, "gzip, zstd", .{}, 1024 * 1024);
    defer a.free(zstd.body);
    try std.testing.expectEqualStrings("zstd", zstd.contentEncoding.?);
    try std.testing.expect(zstd.varyAcceptEncoding);
    const back = try compression.decompressLimited(a, .zstd, zstd.body, compressible.len);
    defer a.free(back);
    try std.testing.expectEqualStrings(compressible, back);

    const identity = try encodeResponseBody(a, compressible, "identity", .{}, 1024 * 1024);
    try std.testing.expect(identity.contentEncoding == null);
    try std.testing.expectEqualStrings(compressible, identity.body);

    try std.testing.expectError(error.NotAcceptable, encodeResponseBody(a, compressible, "*;q=0, identity;q=0", .{}, 1024 * 1024));

    const tooBig = try encodeResponseBody(a, compressible, "gzip", .{}, 4);
    try std.testing.expect(tooBig.contentEncoding == null);
    try std.testing.expect(!tooBig.varyAcceptEncoding);

    const tinyIdentityFallback = try encodeResponseBody(a, "x", "gzip", .{}, 1024);
    try std.testing.expect(tinyIdentityFallback.contentEncoding == null);
    try std.testing.expect(tinyIdentityFallback.varyAcceptEncoding);
}

test "response encoding honors HTTP deflate as zlib container" {
    const a = std.testing.allocator;
    const compressible = compression.common.repeated("deflate content coding payload ", 64);
    const coded = try encodeResponseBody(a, compressible, "deflate", .{}, 1024 * 1024);
    defer a.free(coded.body);
    try std.testing.expectEqualStrings("deflate", coded.contentEncoding.?);
    const back = try compression.decompressLimited(a, .zlib, coded.body, compressible.len);
    defer a.free(back);
    try std.testing.expectEqualStrings(compressible, back);
}
