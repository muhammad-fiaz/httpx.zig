//! Zstandard codec integration backed by the existing `zstd` dependency.
//!
//! The wrapper keeps dependency-specific calls and error mapping in one place
//! while exposing its streaming, context, and dictionary capabilities.

const std = @import("std");
const Allocator = std.mem.Allocator;
const dep = @import("zstd");
const common = @import("common.zig");
const Error = common.Error;

/// Default Zstandard compression level from the dependency.
pub const defaultLevel: i32 = dep.CLEVEL_DEFAULT;
/// Maximum window size accepted by the dependency's default decoder.
pub const maxWindowSize: usize = 1 << 27;
/// Streaming compressor type from the `zstd` dependency.
pub const StreamingCompressor = dep.StreamingCompressor;
/// Streaming decompressor type from the `zstd` dependency.
pub const StreamingDecompressor = dep.StreamingDecompressor;
/// Reusable compression context type.
pub const CompressionContext = dep.CompressionContext;
/// Reusable decompression context type.
pub const DecompressionContext = dep.DecompressionContext;
pub const Compressor = dep.CompressionContext;
pub const Decompressor = dep.DecompressionContext;
/// Dependency encoder type for advanced lifecycle control.
pub const Encoder = dep.Encoder;
/// Dependency decoder type for advanced lifecycle control.
pub const Decoder = dep.Decoder;
/// Full dependency compression options for advanced callers.
pub const CompressionOptions = dep.CompressionOptions;
/// Full dependency decompression options for advanced callers.
pub const DecompressionOptions = dep.DecompressionOptions;
/// Zstandard dictionary type.
pub const Dictionary = dep.Dictionary;

/// Options for one-shot Zstandard compression.
pub const Options = struct {
    /// Numeric compression level (negative selects faster modes, 1..22 normal range).
    level: i32 = defaultLevel,
};

fn mapError(err: anyerror) Error {
    if (err == error.OutOfMemory) return Error.OutOfMemory;
    return Error.CorruptData;
}

/// Compresses `data` at the given level into an owned Zstandard frame.
pub fn compressWithLevel(allocator: Allocator, data: []const u8, level: i32) Error![]u8 {
    return dep.compressWithLevel(allocator, data, level) catch |err| return mapError(err);
}

/// Compresses `data` with explicit options into an owned Zstandard frame.
pub fn compressWithOptions(allocator: Allocator, data: []const u8, options: Options) Error![]u8 {
    return dep.compressWithOptions(allocator, data, .{ .level = options.level }) catch |err| return mapError(err);
}

/// Compresses `data` with default options.
pub fn compress(allocator: Allocator, data: []const u8) Error![]u8 {
    return compressWithLevel(allocator, data, defaultLevel);
}

/// Decompresses all Zstandard frames with the default output ceiling.
pub fn decompress(allocator: Allocator, data: []const u8) Error![]u8 {
    return decompressLimited(allocator, data, common.MAX_DECOMPRESSED_SIZE);
}

/// Reports the dependency's upper bound for the decompressed size of `data`.
pub fn decompressBound(allocator: Allocator, data: []const u8) Error!usize {
    return dep.decompressBound(allocator, data) catch |err| return mapError(err);
}

/// Decompresses all concatenated and skippable Zstandard frames while
/// rejecting outputs beyond `maxSize` or `common.MAX_DECOMPRESSION_RATIO`.
pub fn decompressLimited(allocator: Allocator, data: []const u8, maxSize: usize) Error![]u8 {
    return decompressLimitedWithRatio(allocator, data, maxSize, common.MAX_DECOMPRESSION_RATIO);
}

/// Decompresses all concatenated and skippable Zstandard frames while
/// enforcing both `maxSize` and `maxRatio` (applied once output exceeds 64 KiB).
pub fn decompressLimitedWithRatio(allocator: Allocator, data: []const u8, maxSize: usize, maxRatio: usize) Error![]u8 {
    if (data.len == 0) return Error.CorruptData;
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var input = data;
    var buf: [8192]u8 = undefined;
    var framesDecoded: usize = 0;

    while (input.len > 0) {
        if (input.len < 4) return Error.CorruptData;
        const magic = std.mem.readInt(u32, input[0..4], .little);
        // RFC 8878 §3.1.2: Skippable frame magic range 0x184D2A50..0x184D2A5F.
        if (magic >= 0x184D2A50 and magic <= 0x184D2A5F) {
            if (input.len < 8) return Error.CorruptData;
            const frameSize: usize = std.mem.readInt(u32, input[4..8], .little);
            if (frameSize > input.len - 8) return Error.CorruptData;
            input = input[8 + frameSize ..];
            framesDecoded += 1;
            continue;
        }
        if (!dep.isZstdFrame(input)) return Error.CorruptData;

        var decompressor = StreamingDecompressor.init(allocator);
        defer decompressor.deinit();
        var frameDone = false;
        while (!frameDone) {
            const r = decompressor.decompressStream(&buf, input) catch |err| return mapError(err);
            input = input[r.inConsumed..];
            if (r.outProduced > 0) {
                const new_len = std.math.add(usize, out.items.len, r.outProduced) catch return Error.DecompressedTooLarge;
                if (new_len > maxSize) return Error.DecompressedTooLarge;
                if (maxRatio > 0 and new_len > 64 * 1024 and new_len / data.len > maxRatio) {
                    return Error.DecompressedTooLarge;
                }
                out.appendSlice(allocator, buf[0..r.outProduced]) catch return Error.OutOfMemory;
            }
            if (!r.needsMore and r.outProduced == 0) {
                frameDone = true;
            } else if (r.inConsumed == 0 and r.outProduced == 0) {
                return Error.CorruptData;
            }
        }
        framesDecoded += 1;
    }

    if (framesDecoded == 0) return Error.CorruptData;
    return out.toOwnedSlice(allocator) catch Error.OutOfMemory;
}

/// Reports whether `data` starts with a regular Zstandard frame magic number.
pub fn isFrame(data: []const u8) bool {
    return dep.isZstdFrame(data);
}

test "zstd independent roundtrip, empty, large, malformed, and bounded" {
    const a = std.testing.allocator;
    const original = common.repeated("zstd independent roundtrip payload ", 64);
    const coded = try compress(a, original);
    defer a.free(coded);
    try std.testing.expect(isFrame(coded));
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
    var prng = std.Random.DefaultPrng.init(77);
    prng.random().bytes(large);
    for (0..large.len / 64) |i| @memset(large[i * 64 ..][0..32], 'q');
    const largeCoded = try compress(a, large);
    defer a.free(largeCoded);
    const largeBack = try decompressLimited(a, largeCoded, large.len);
    defer a.free(largeBack);
    try std.testing.expectEqualSlices(u8, large, largeBack);
}

test "zstd streaming wrapper encodes chunks into a valid frame" {
    const a = std.testing.allocator;
    const original = common.repeated("zstd streaming chunk ", 64);
    const half = original.len / 2;

    var compressor = try StreamingCompressor.init(a, defaultLevel);
    defer compressor.deinit();
    var frame = std.ArrayList(u8).empty;
    defer frame.deinit(a);

    var out: [65536]u8 = undefined;
    const first = try compressor.compressStream(&out, original[0..half], .cont);
    try frame.appendSlice(a, out[0..first.outProduced]);
    const second = try compressor.compressStream(&out, original[half..], .end);
    try frame.appendSlice(a, out[0..second.outProduced]);

    const back = try decompressLimited(a, frame.items, original.len);
    defer a.free(back);
    try std.testing.expectEqualStrings(original, back);
}

test "zstd streaming decompressor handles chunked output" {
    const a = std.testing.allocator;
    const original = common.repeated("zstd streaming decode ", 64);
    const coded = try compress(a, original);
    defer a.free(coded);

    var decompressor = StreamingDecompressor.init(a);
    defer decompressor.deinit();
    const out = try a.alloc(u8, original.len);
    defer a.free(out);

    var consumed: usize = 0;
    var produced: usize = 0;
    var attempts: usize = 0;
    while (attempts < 256) : (attempts += 1) {
        const r = try decompressor.decompressStream(out[produced..], coded[consumed..]);
        consumed += r.inConsumed;
        produced += r.outProduced;
        if (!r.needsMore) break;
        if (r.inConsumed == 0 and r.outProduced == 0) break;
    }
    try std.testing.expectEqualStrings(original, out[0..produced]);
}

test "zstd decodes concatenated and skippable frames and enforces ratio limit" {
    const a = std.testing.allocator;
    const f1 = try compress(a, "first-frame-");
    defer a.free(f1);
    const f2 = try compress(a, "second-frame");
    defer a.free(f2);

    var combined: std.ArrayList(u8) = .empty;
    defer combined.deinit(a);
    // Skippable frame before f1
    try combined.appendSlice(a, &[_]u8{ 0x50, 0x2A, 0x4D, 0x18, 0x03, 0x00, 0x00, 0x00, 'm', 'e', 't' });
    try combined.appendSlice(a, f1);
    // Skippable frame between f1 and f2
    try combined.appendSlice(a, &[_]u8{ 0x5F, 0x2A, 0x4D, 0x18, 0x02, 0x00, 0x00, 0x00, 0x01, 0x02 });
    try combined.appendSlice(a, f2);

    const decoded = try decompressLimited(a, combined.items, 1024);
    defer a.free(decoded);
    try std.testing.expectEqualStrings("first-frame-second-frame", decoded);

    // Truncated skippable frame must fail.
    try std.testing.expectError(Error.CorruptData, decompressLimited(a, &[_]u8{ 0x50, 0x2A, 0x4D, 0x18, 0x10, 0x00, 0x00, 0x00, 'x' }, 1024));

    // Ratio limit rejects highly compressible bomb (> 64 KiB output).
    const zeros = try a.alloc(u8, 128 * 1024);
    defer a.free(zeros);
    @memset(zeros, 0);
    const bomb = try compress(a, zeros);
    defer a.free(bomb);
    try std.testing.expectError(Error.DecompressedTooLarge, decompressLimitedWithRatio(a, bomb, 256 * 1024, 10));
}
