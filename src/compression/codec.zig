//! High-level compression dispatcher across the algorithms in this module.

const std = @import("std");
const Allocator = std.mem.Allocator;
const common = @import("common.zig");
const Error = common.Error;
const Algorithm = common.Algorithm;
const Config = common.Config;
const Compressed = common.Compressed;
const gzip = @import("gzip.zig");
const deflate = @import("deflate.zig");
const zlib = @import("zlib.zig");
const zstdCodec = @import("zstd.zig");
const brotli = @import("brotli.zig");

/// Compresses `data`, always applying `algorithm`.
///
/// The returned slice carries exactly `algorithm`; this function never
/// substitutes another codec. Use `compressWithConfig` when a coding that did
/// not shrink the payload should fall back to identity.
pub fn compress(allocator: Allocator, algorithm: Algorithm, data: []const u8) Error![]u8 {
    const result = try compressWithConfig(allocator, algorithm, data, .{ .preferSmaller = false });
    return result.bytes;
}

/// Compresses `data` with `config`, reporting the algorithm actually used.
///
/// With `Config.preferSmaller` the result may be `.identity` even though a real
/// algorithm was requested and succeeded; `result.encoding` is authoritative.
pub fn compressWithConfig(allocator: Allocator, algorithm: Algorithm, data: []const u8, config: Config) Error!Compressed {
    try common.validateConfig(config);
    if (algorithm == .identity) {
        return .{ .encoding = .identity, .bytes = allocator.dupe(u8, data) catch return Error.OutOfMemory };
    }

    const coded = switch (algorithm) {
        .zstd => try zstdCodec.compressWithLevel(allocator, data, config.zstdLevel),
        .brotli => try brotli.compressWithOptions(allocator, data, .{
            .quality = config.brotliQuality,
            .windowBits = config.brotliWindowBits,
        }),
        .gzip => try gzip.compress(allocator, data),
        .deflate => try deflate.compress(allocator, data),
        .zlib => try zlib.compress(allocator, data),
        .identity => unreachable,
    };

    if (config.preferSmaller and coded.len >= data.len) {
        allocator.free(coded);
        return .{ .encoding = .identity, .bytes = allocator.dupe(u8, data) catch return Error.OutOfMemory };
    }
    return .{ .encoding = algorithm, .bytes = coded };
}

/// Decompresses with the given algorithm, bounded by `MAX_DECOMPRESSED_SIZE`.
pub fn decompress(allocator: Allocator, algorithm: Algorithm, data: []const u8) Error![]u8 {
    return decompressLimited(allocator, algorithm, data, common.MAX_DECOMPRESSED_SIZE);
}

/// Decompresses content while rejecting expansion beyond `maxSize`.
pub fn decompressLimited(allocator: Allocator, algorithm: Algorithm, data: []const u8, maxSize: usize) Error![]u8 {
    if (algorithm == .identity) return common.dupeBounded(allocator, data, maxSize);
    // Every real coding emits at least one byte, so an empty coded body is
    // truncated input, not a valid empty payload.
    if (data.len == 0) return Error.CorruptData;
    return switch (algorithm) {
        .identity => unreachable,
        .zstd => zstdCodec.decompressLimited(allocator, data, maxSize),
        .brotli => brotli.decompressLimited(allocator, data, maxSize),
        .gzip => gzip.decompressLimited(allocator, data, maxSize),
        .deflate => deflate.decompressLimited(allocator, data, maxSize),
        .zlib => zlib.decompressLimited(allocator, data, maxSize),
    };
}

/// Unified incremental streaming compressor across all supported codecs
/// (`gzip`, `deflate`, `zlib`, `brotli`, `zstd`, `identity`).
pub const StreamCompressor = struct {
    allocator: Allocator,
    algorithm: Algorithm,
    config: Config,
    maxInputBytes: usize = common.MAX_DECOMPRESSED_SIZE,
    input: std.ArrayList(u8) = .empty,

    /// Initializes a streaming compressor for `algorithm`.
    pub fn init(allocator: Allocator, algorithm: Algorithm, config: Config) Error!StreamCompressor {
        try common.validateConfig(config);
        return .{ .allocator = allocator, .algorithm = algorithm, .config = config };
    }

    /// Releases buffered input state.
    pub fn deinit(self: *StreamCompressor) void {
        self.input.deinit(self.allocator);
    }

    /// Appends an input chunk to the compression stream.
    pub fn write(self: *StreamCompressor, chunk: []const u8) Error!void {
        if (chunk.len == 0) return;
        const nextLen = std.math.add(usize, self.input.items.len, chunk.len) catch return Error.DecompressedTooLarge;
        if (nextLen > self.maxInputBytes) return Error.DecompressedTooLarge;
        self.input.appendSlice(self.allocator, chunk) catch return Error.OutOfMemory;
    }

    /// Finalizes the stream and returns the compressed bytes owned by `allocator`.
    pub fn finish(self: *StreamCompressor) Error![]u8 {
        var cfg = self.config;
        cfg.preferSmaller = false;
        const res = try compressWithConfig(self.allocator, self.algorithm, self.input.items, cfg);
        self.input.clearRetainingCapacity();
        return res.bytes;
    }
};

/// Unified incremental streaming decompressor across all supported codecs
/// (`gzip`, `deflate`, `zlib`, `brotli`, `zstd`, `identity`) with output cap enforcement.
pub const StreamDecompressor = struct {
    allocator: Allocator,
    algorithm: Algorithm,
    maxOutputBytes: usize,
    maxInputBytes: usize = common.MAX_DECOMPRESSED_SIZE,
    input: std.ArrayList(u8) = .empty,

    /// Initializes a bounded streaming decompressor for `algorithm`.
    pub fn init(allocator: Allocator, algorithm: Algorithm, maxOutputBytes: usize) StreamDecompressor {
        return .{
            .allocator = allocator,
            .algorithm = algorithm,
            .maxOutputBytes = maxOutputBytes,
        };
    }

    /// Releases buffered input state.
    pub fn deinit(self: *StreamDecompressor) void {
        self.input.deinit(self.allocator);
    }

    /// Appends a compressed chunk to the decompression stream.
    pub fn write(self: *StreamDecompressor, chunk: []const u8) Error!void {
        if (chunk.len == 0) return;
        const nextLen = std.math.add(usize, self.input.items.len, chunk.len) catch return Error.DecompressedTooLarge;
        if (nextLen > self.maxInputBytes) return Error.DecompressedTooLarge;
        self.input.appendSlice(self.allocator, chunk) catch return Error.OutOfMemory;
    }

    /// Finalizes the stream and returns the decompressed bytes owned by `allocator`.
    pub fn finish(self: *StreamDecompressor) Error![]u8 {
        const out = try decompressLimited(self.allocator, self.algorithm, self.input.items, self.maxOutputBytes);
        self.input.clearRetainingCapacity();
        return out;
    }
};

test "StreamCompressor and StreamDecompressor roundtrip all algorithms in chunks" {
    const a = std.testing.allocator;
    const payload = common.repeated("streaming codec chunk payload ", 24);
    inline for (.{ Algorithm.gzip, .deflate, .zlib, .brotli, .zstd, .identity }) |alg| {
        var sc = try StreamCompressor.init(a, alg, .{});
        defer sc.deinit();
        try sc.write(payload[0 .. payload.len / 2]);
        try sc.write(payload[payload.len / 2 ..]);
        const coded = try sc.finish();
        defer a.free(coded);

        var sd = StreamDecompressor.init(a, alg, payload.len);
        defer sd.deinit();
        try sd.write(coded[0 .. coded.len / 2]);
        try sd.write(coded[coded.len / 2 ..]);
        const plain = try sd.finish();
        defer a.free(plain);
        try std.testing.expectEqualStrings(payload, plain);
    }
}

test "codec dispatcher roundtrips every algorithm" {
    const a = std.testing.allocator;
    const original = common.repeated("codec dispatcher payload repeated repeated repeated ", 16);
    inline for (.{ Algorithm.zstd, .brotli, .gzip, .deflate, .zlib, .identity }) |algorithm| {
        const coded = try compress(a, algorithm, original);
        defer a.free(coded);
        const back = try decompressLimited(a, algorithm, coded, original.len);
        defer a.free(back);
        try std.testing.expectEqualStrings(original, back);
    }
}

test "codec configuration fallback and validation" {
    const a = std.testing.allocator;
    const result = try compressWithConfig(a, .zstd, "12345678", .{});
    defer a.free(result.bytes);
    try std.testing.expectEqual(Algorithm.identity, result.encoding);

    const forced = try compressWithConfig(a, .zstd, "no", .{ .preferSmaller = false });
    defer a.free(forced.bytes);
    try std.testing.expectEqual(Algorithm.zstd, forced.encoding);

    try std.testing.expectError(Error.InvalidConfig, compressWithConfig(a, .zstd, "x", .{ .brotliQuality = 99 }));
    try std.testing.expectError(Error.InvalidConfig, compressWithConfig(a, .zstd, "x", .{ .brotliWindowBits = 99 }));
}

test "decompressLimited enforces output bounds" {
    const a = std.testing.allocator;
    const original = "bounded output data";
    try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, .identity, original, 4));
    inline for (.{ Algorithm.zstd, .brotli, .gzip, .deflate, .zlib }) |algorithm| {
        const coded = try compress(a, algorithm, original);
        defer a.free(coded);
        try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, algorithm, coded, original.len - 1));
    }
}

test "malformed and truncated input fails cleanly" {
    const a = std.testing.allocator;
    const garbage = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x13, 0x37 };
    inline for (.{ Algorithm.zstd, .brotli, .gzip, .deflate, .zlib }) |algorithm| {
        try std.testing.expectError(Error.CorruptData, decompressLimited(a, algorithm, &garbage, 4096));
        try std.testing.expectError(Error.CorruptData, decompressLimited(a, algorithm, "", 4096));
        const good = try compress(a, algorithm, "a payload long enough to truncate meaningfully");
        defer a.free(good);
        try std.testing.expectError(Error.CorruptData, decompressLimited(a, algorithm, good[0 .. good.len / 2], 4096));
    }
}

test "large payloads round trip through every algorithm" {
    const a = std.testing.allocator;
    const original = try a.alloc(u8, 2 * 1024 * 1024);
    defer a.free(original);
    var prng = std.Random.DefaultPrng.init(4242);
    prng.random().bytes(original);
    for (0..original.len / 64) |i| @memset(original[i * 64 ..][0..32], 'a' + @as(u8, @intCast(i % 26)));

    inline for (.{ Algorithm.zstd, .brotli, .gzip, .deflate, .zlib }) |algorithm| {
        const coded = try compress(a, algorithm, original);
        defer a.free(coded);
        const back = try decompressLimited(a, algorithm, coded, original.len);
        defer a.free(back);
        try std.testing.expectEqualSlices(u8, original, back);
    }
}

fn compressAllocationFailureImpl(allocator: Allocator) !void {
    const out = try compress(allocator, .gzip, "allocation failure payload");
    allocator.free(out);
}

test "compression propagates allocation failure without leaking" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, compressAllocationFailureImpl, .{});
}

test "StreamCompressor and StreamDecompressor enforce maxInputBytes" {
    const a = std.testing.allocator;
    var sc = try StreamCompressor.init(a, .gzip, .{});
    defer sc.deinit();
    sc.maxInputBytes = 8;
    try sc.write("1234");
    try std.testing.expectError(Error.DecompressedTooLarge, sc.write("56789"));

    var sd = StreamDecompressor.init(a, .gzip, 64);
    defer sd.deinit();
    sd.maxInputBytes = 8;
    try sd.write("1234");
    try std.testing.expectError(Error.DecompressedTooLarge, sd.write("56789"));
}
