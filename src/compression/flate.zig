//! Shared DEFLATE-family engine built on `std.compress.flate`.
//!
//! `gzip.zig`, `zlib.zig`, and `deflate.zig` supply the container format while
//! this module owns buffer setup, window allocation, bounded decompression,
//! and error mapping.

const std = @import("std");
const Allocator = std.mem.Allocator;
const flate = std.compress.flate;
const common = @import("common.zig");
const Error = common.Error;
const Container = flate.Container;

/// Compresses `data` into a new buffer with the requested DEFLATE container.
pub fn compress(allocator: Allocator, container: Container, data: []const u8) Error![]u8 {
    const initialCapacity = std.math.add(usize, data.len, 64) catch return Error.OutOfMemory;
    var output = std.Io.Writer.Allocating.initCapacity(allocator, initialCapacity) catch
        return Error.OutOfMemory;
    defer output.deinit();
    const history = allocator.alloc(u8, flate.max_window_len * 2) catch return Error.OutOfMemory;
    defer allocator.free(history);

    var compressor = flate.Compress.init(&output.writer, history, container, .default) catch
        return Error.CorruptData;
    compressor.writer.writeAll(data) catch return Error.CorruptData;
    flate.Compress.finish(&compressor) catch return Error.CorruptData;
    return output.toOwnedSlice() catch Error.OutOfMemory;
}

/// Decompresses `data` under a hard output bound without materializing output
/// beyond `maxSize`.
pub fn decompressLimited(allocator: Allocator, container: Container, data: []const u8, maxSize: usize) Error![]u8 {
    if (data.len == 0) return Error.CorruptData;
    var inReader = std.Io.Reader.fixed(data);
    const window = allocator.alloc(u8, flate.max_window_len) catch return Error.OutOfMemory;
    defer allocator.free(window);
    var decomp = flate.Decompress.init(&inReader, container, window);
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = decomp.reader.readSliceShort(&buf) catch return Error.CorruptData;
        if (n == 0) break;
        const newLen = std.math.add(usize, out.items.len, n) catch return Error.DecompressedTooLarge;
        if (newLen > maxSize) return Error.DecompressedTooLarge;
        out.appendSlice(allocator, buf[0..n]) catch return Error.OutOfMemory;
    }
    return out.toOwnedSlice(allocator) catch Error.OutOfMemory;
}

test "flate shared engine honors raw, zlib, and gzip containers" {
    const a = std.testing.allocator;
    const original = "shared flate engine data repeated repeated repeated";
    inline for (.{ Container.raw, Container.zlib, Container.gzip }) |container| {
        const coded = try compress(a, container, original);
        defer a.free(coded);
        const back = try decompressLimited(a, container, coded, original.len);
        defer a.free(back);
        try std.testing.expectEqualStrings(original, back);
        try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, container, coded, original.len - 1));
        try std.testing.expectError(Error.CorruptData, decompressLimited(a, container, coded[0 .. coded.len / 2], original.len));
    }
}
