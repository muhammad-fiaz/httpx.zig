//! Shared compression types, configuration, and bounded-copy helpers.
//!
//! Codec modules and the high-level dispatcher use these definitions. HTTP
//! content negotiation stays in `common/http/negotiate.zig`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");
const zstdMod = @import("zstd.zig");
const brotliMod = @import("brotli.zig");

/// Error set for compression and decompression operations.
pub const Error = error{
    CorruptData,
    OutOfMemory,
    DecompressedTooLarge,
    InvalidConfig,
};

/// Default upper bound for decompressed payloads.
pub const MAX_DECOMPRESSED_SIZE: usize = 64 * 1024 * 1024;
/// Default maximum decompression expansion ratio checked for outputs > 64 KiB.
pub const MAX_DECOMPRESSION_RATIO: usize = 1000;

/// Compression algorithms exposed by this module.
///
/// `.deflate` is raw RFC 1951 DEFLATE, `.zlib` is the RFC 1950 zlib container
/// (used by HTTP `Content-Encoding: deflate`), `.gzip` is RFC 1952 gzip,
/// `.zstd` is Zstandard, and `.brotli` is RFC 7932 Brotli.
pub const Algorithm = enum {
    /// Zstandard compression.
    zstd,
    /// Brotli compression.
    brotli,
    /// gzip compression.
    gzip,
    /// DEFLATE compression.
    deflate,
    /// zlib-wrapped DEFLATE compression.
    zlib,
    /// No compression.
    identity,
    /// Returns the HTTP content-coding token for this algorithm.
    pub fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .zstd => "zstd",
            .brotli => "brotli",
            .gzip => "gzip",
            .deflate => "deflate",
            .zlib => "zlib",
            .identity => "identity",
        };
    }
};

/// Backward-compatible alias for `Algorithm`.
pub const Encoding = Algorithm;

/// Default Brotli quality used when callers do not override it.
pub const defaultBrotliQuality: u32 = brotliMod.defaultQuality;

/// Typed compression settings. Every field has a default, so `.{}` is valid.
///
/// `zstdLevel` is passed to the Zstandard codec, `brotliQuality` (0..11) and
/// `brotliWindowBits` (10..24) configure Brotli, and `preferSmaller` makes the
/// high-level API return identity bytes when a coding does not shrink the
/// payload.
pub const ConfigSchema = z.objectOf(.{
    .zstdLevel = z.withDefault(z.integer(i32, .{}), zstdMod.defaultLevel),
    .brotliQuality = z.withDefault(z.integer(u32, .{ .min = 0, .max = 11 }), defaultBrotliQuality),
    .brotliWindowBits = z.withDefault(z.integer(u32, .{ .min = 10, .max = 24 }), brotliMod.defaultWindowBits),
    .preferSmaller = z.withDefault(z.boolean(.{}), true),
}, .{});

/// Compression configuration with production defaults.
pub const Config = ConfigSchema.Value;

/// Validates a compression configuration against the shared schema.
pub fn validateConfig(config: Config) Error!void {
    var scratch: [2048]u8 = undefined;
    const issue = z.checkFirst(ConfigSchema, config, &scratch, .{}) catch return Error.InvalidConfig;
    if (issue != null) return Error.InvalidConfig;
}

/// Outcome of a compression attempt.
///
/// `encoding` is the algorithm the `bytes` actually carry. It is `.identity`
/// when the payload was passed through unchanged, so callers cannot label
/// modified bytes with the wrong coding.
pub const Compressed = struct {
    /// Algorithm that produced `bytes`.
    encoding: Algorithm,
    /// Owned compressed or copied bytes.
    bytes: []u8,

    /// Reports whether a real coding was applied.
    pub fn isCoded(self: Compressed) bool {
        return self.encoding != .identity;
    }
};

/// Builds a comptime slice repeating `pattern` `count` times.
pub fn repeated(comptime pattern: []const u8, comptime count: usize) []const u8 {
    const arr = comptime blk: {
        var out: [pattern.len * count]u8 = undefined;
        for (0..count) |i| @memcpy(out[i * pattern.len ..][0..pattern.len], pattern);
        break :blk out;
    };
    return &arr;
}

/// Copies identity bytes while enforcing an output limit.
pub fn dupeBounded(allocator: Allocator, data: []const u8, maxSize: usize) Error![]u8 {
    if (data.len > maxSize) return Error.DecompressedTooLarge;
    return allocator.dupe(u8, data) catch Error.OutOfMemory;
}
