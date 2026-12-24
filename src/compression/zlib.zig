//! Zlib compression (RFC 1950) using the shared DEFLATE engine.
//!
//! HTTP `Content-Encoding: deflate` uses this zlib-wrapped format.

const std = @import("std");
const Allocator = std.mem.Allocator;
const flate = @import("flate.zig");
const common = @import("common.zig");
const Error = common.Error;

/// Compresses `data` into a zlib stream. Caller owns the result.
pub fn compress(allocator: Allocator, data: []const u8) Error![]u8 {
    return flate.compress(allocator, .zlib, data);
}

/// Decompresses a zlib stream with the default output ceiling.
pub fn decompress(allocator: Allocator, data: []const u8) Error![]u8 {
    return decompressLimited(allocator, data, common.MAX_DECOMPRESSED_SIZE);
}

/// Decompresses a zlib stream while enforcing a maximum output size.
pub fn decompressLimited(allocator: Allocator, data: []const u8, maxSize: usize) Error![]u8 {
    return flate.decompressLimited(allocator, .zlib, data, maxSize);
}

test "zlib roundtrip, empty, large, malformed, and bounded" {
    const a = std.testing.allocator;
    const original = common.repeated("zlib independent roundtrip payload ", 64);
    const coded = try compress(a, original);
    defer a.free(coded);
    const back = try decompress(a, coded);
    defer a.free(back);
    try std.testing.expectEqualStrings(original, back);

    const empty = try compress(a, "");
    defer a.free(empty);
    const emptyBack = try decompressLimited(a, empty, 0);
    defer a.free(emptyBack);
    try std.testing.expectEqualStrings("", emptyBack);

    try std.testing.expectError(Error.CorruptData, decompressLimited(a, "", 1024));
    try std.testing.expectError(Error.CorruptData, decompressLimited(a, "\x78\x9c\xff", 1024));
    try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, coded, original.len - 1));
    try std.testing.expectError(Error.CorruptData, decompressLimited(a, coded[0 .. coded.len / 2], original.len));

    const large = try a.alloc(u8, 2 * 1024 * 1024);
    defer a.free(large);
    for (large, 0..) |*b, i| b.* = @intCast((i * 17) & 0xff);
    for (0..large.len) |i| {
        if (large[i] % 4 == 0) large[i] = 'z';
    }
    const largeCoded = try compress(a, large);
    defer a.free(largeCoded);
    const largeBack = try decompressLimited(a, largeCoded, large.len);
    defer a.free(largeBack);
    try std.testing.expectEqualSlices(u8, large, largeBack);
}
