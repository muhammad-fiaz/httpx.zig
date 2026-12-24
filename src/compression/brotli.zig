//! Brotli codec integration backed by the existing `brotli` dependency.
//!
//! The wrapper owns dependency-specific calls, option translation, error
//! mapping, and bounded decompression while exposing streaming types for
//! callers that need incremental operation.

const std = @import("std");
const Allocator = std.mem.Allocator;
const dep = @import("brotli");
const common = @import("common.zig");
const Error = common.Error;

/// Brotli quality used by default on the HTTP path.
pub const defaultQuality: u32 = 5;
/// Maximum supported brotli quality.
pub const maxQuality: u32 = dep.maxQuality;
/// Minimum supported brotli quality.
pub const minQuality: u32 = dep.minQuality;
/// Default Brotli window size in bits.
pub const defaultWindowBits: u32 = dep.defaultWindow;
/// Minimum supported Brotli window size in bits.
pub const minWindowBits: u32 = dep.minWindowBits;
/// Maximum supported Brotli window size in bits.
pub const maxWindowBits: u32 = dep.maxWindowBits;
/// Streaming compressor type from the `brotli` dependency.
pub const StreamingCompressor = dep.StreamingCompressor;
/// Streaming decompressor type from the `brotli` dependency.
pub const StreamingDecompressor = dep.StreamingDecompressor;
/// Reusable one-shot compressor type.
pub const Compressor = dep.Compressor;
/// Reusable one-shot decompressor type.
pub const Decompressor = dep.Decompressor;

/// Options for one-shot Brotli compression.
pub const Options = struct {
    /// Encoder quality 0..11. Lower values are faster; higher values compress more.
    quality: u32 = defaultQuality,
    /// Encoder window size in bits 10..24.
    windowBits: u32 = defaultWindowBits,
};

fn mapError(err: anyerror) Error {
    if (err == error.OutOfMemory) return Error.OutOfMemory;
    if (err == error.ResourceLimitExceeded or err == error.OutputLimitExceeded) return Error.DecompressedTooLarge;
    return Error.CorruptData;
}

/// Compresses `data` with explicit options into an owned Brotli stream.
pub fn compressWithOptions(allocator: Allocator, data: []const u8, options: Options) Error![]u8 {
    const quality = @min(options.quality, dep.maxQuality);
    const lgWin = std.math.clamp(options.windowBits, dep.minWindowBits, dep.maxWindowBits);
    return dep.compressWithOptions(allocator, data, .{
        .quality = quality,
        .lgWin = lgWin,
    }) catch |err| return mapError(err);
}

/// Compresses `data` with default options.
pub fn compress(allocator: Allocator, data: []const u8) Error![]u8 {
    return compressWithOptions(allocator, data, .{});
}

/// Decompresses a Brotli stream with the default output ceiling.
pub fn decompress(allocator: Allocator, data: []const u8) Error![]u8 {
    return decompressLimited(allocator, data, common.MAX_DECOMPRESSED_SIZE);
}

/// Decompresses a Brotli stream under a hard output bound.
///
/// The bound is handed to the decoder as `maxOutputSize`, so the dependency
/// rejects output past `maxSize` instead of allocating it first.
pub fn decompressLimited(allocator: Allocator, data: []const u8, maxSize: usize) Error![]u8 {
    if (data.len == 0) return Error.CorruptData;
    var decoder = dep.Decompressor.init(allocator, .{ .maxOutputSize = maxSize });
    defer decoder.deinit();
    return decoder.decompress(data) catch |err| return mapError(err);
}

test "brotli independent roundtrip, empty, large, malformed, and bounded" {
    const a = std.testing.allocator;
    const original = common.repeated("brotli independent roundtrip payload ", 64);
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
    try std.testing.expectError(Error.CorruptData, decompressLimited(a, "\xde\xad\xbe\xef", 1024));
    try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, coded, original.len - 1));
    try std.testing.expectError(Error.CorruptData, decompressLimited(a, coded[0 .. coded.len / 2], original.len));

    const large = try a.alloc(u8, 2 * 1024 * 1024);
    defer a.free(large);
    var prng = std.Random.DefaultPrng.init(99);
    prng.random().bytes(large);
    for (0..large.len / 64) |i| @memset(large[i * 64 ..][0..32], 'b');
    const largeCoded = try compress(a, large);
    defer a.free(largeCoded);
    const largeBack = try decompressLimited(a, largeCoded, large.len);
    defer a.free(largeBack);
    try std.testing.expectEqualSlices(u8, large, largeBack);
}

test "brotli streaming compression and decompression" {
    const a = std.testing.allocator;
    const original = common.repeated("brotli streaming chunk ", 64);
    const half = original.len / 2;

    var compressor = StreamingCompressor.init(a, .{ .quality = defaultQuality, .lgWin = defaultWindowBits });
    defer compressor.deinit();
    const part1 = try compressor.process(original[0..half]);
    defer a.free(part1);
    const part2 = try compressor.process(original[half..]);
    defer a.free(part2);
    const tail = try compressor.finishAlloc();
    defer a.free(tail);

    const frame = try a.alloc(u8, part1.len + part2.len + tail.len);
    defer a.free(frame);
    @memcpy(frame[0..part1.len], part1);
    @memcpy(frame[part1.len..][0..part2.len], part2);
    @memcpy(frame[part1.len + part2.len ..][0..tail.len], tail);

    const decoded = try decompressLimited(a, frame, original.len);
    defer a.free(decoded);
    try std.testing.expectEqualStrings(original, decoded);

    var decompressor = StreamingDecompressor.init(a, .{ .maxOutputSize = original.len });
    defer decompressor.deinit();
    try decompressor.feed(frame[0 .. frame.len / 2]);
    try decompressor.feed(frame[frame.len / 2 ..]);
    decompressor.endInput();

    var streamed = std.ArrayList(u8).empty;
    defer streamed.deinit(a);
    var buf: [256]u8 = undefined;
    while (true) {
        const n = try decompressor.take(&buf);
        if (n == 0) break;
        try streamed.appendSlice(a, buf[0..n]);
    }
    try std.testing.expectEqualStrings(original, streamed.items);
}
