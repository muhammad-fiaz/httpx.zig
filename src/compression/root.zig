//! Compression algorithms and codec APIs.
//!
//! Algorithms live in focused files: `gzip.zig`, `zlib.zig`, `deflate.zig`,
//! `zstd.zig`, and `brotli.zig`. `flate.zig` shares DEFLATE-family buffer and
//! streaming logic, `common.zig` holds shared configuration and result types,
//! and `codec.zig` dispatches the high-level API. HTTP content negotiation is
//! in `common/http/negotiate.zig`, not in this module.

const std = @import("std");

/// Shared compression errors, algorithm enum, configuration, and result types.
pub const common = @import("common.zig");
/// Shared DEFLATE-family engine used by gzip, zlib, and raw deflate.
pub const flate = @import("flate.zig");
/// Gzip compression (RFC 1952).
pub const gzip = @import("gzip.zig");
/// Raw DEFLATE compression (RFC 1951).
pub const deflate = @import("deflate.zig");
/// Zlib compression (RFC 1950), also used by HTTP `deflate`.
pub const zlib = @import("zlib.zig");
/// Zstandard codec integration backed by the existing `zstd` dependency.
pub const zstd = @import("zstd.zig");
/// Brotli codec integration backed by the existing `brotli` dependency.
pub const brotli = @import("brotli.zig");
/// High-level algorithm dispatcher.
pub const codec = @import("codec.zig");

/// Errors reported by compression operations.
pub const Error = common.Error;
/// Default upper bound for decompressed payloads.
pub const MAX_DECOMPRESSED_SIZE = common.MAX_DECOMPRESSED_SIZE;
/// Compression algorithms supported by this module.
pub const Algorithm = common.Algorithm;
pub const Encoding = common.Algorithm;
/// Default Brotli quality used when callers do not override it.
pub const defaultBrotliQuality = common.defaultBrotliQuality;
/// Schema describing compression configuration.
pub const ConfigSchema = common.ConfigSchema;
/// Compression configuration with production defaults.
pub const Config = common.Config;
/// Compressed payload with the algorithm actually applied.
pub const Compressed = common.Compressed;

/// Compresses data with the requested algorithm.
pub const compress = codec.compress;
/// Compresses data with configuration and reports the algorithm applied.
pub const compressWithConfig = codec.compressWithConfig;
/// Decompresses data with the given algorithm.
pub const decompress = codec.decompress;
/// Decompresses data while enforcing a maximum output size.
pub const decompressLimited = codec.decompressLimited;
/// Unified incremental streaming compressor across all codecs.
pub const StreamCompressor = codec.StreamCompressor;
/// Unified incremental streaming decompressor across all codecs.
pub const StreamDecompressor = codec.StreamDecompressor;

comptime {
    _ = gzip;
    _ = deflate;
    _ = zlib;
    _ = zstd;
    _ = brotli;
    _ = flate;
    _ = codec;
}
