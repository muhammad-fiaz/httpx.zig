//! RFC 8879 — TLS Certificate Compression (`compress_certificate`).
//!
//! Compresses and decompresses TLS 1.3 `Certificate` handshake bodies using
//! zlib (1), brotli (2), or zstd (3) with strict output-size bounds.

const std = @import("std");
const Allocator = std.mem.Allocator;
const compression = @import("../../../compression/root.zig");

/// Maximum permitted uncompressed Certificate message size (256 KiB).
pub const maxUncompressedCertLen: usize = 256 * 1024;

/// RFC 8879 CertificateCompressionAlgorithm wire identifiers.
pub const Algorithm = enum(u16) {
    zlib = 1,
    brotli = 2,
    zstd = 3,
    _,

    pub fn fromWire(code: u16) ?Algorithm {
        return switch (code) {
            1 => .zlib,
            2 => .brotli,
            3 => .zstd,
            else => null,
        };
    }
};

/// Default advertised certificate compression preference order.
pub const DEFAULT_ALGORITHMS = [_]Algorithm{ .brotli, .zstd, .zlib };

/// Compresses a raw TLS 1.3 `Certificate` body (without the 4-byte handshake header).
pub fn compress(allocator: Allocator, alg: Algorithm, rawCertBody: []const u8) ![]u8 {
    if (rawCertBody.len == 0 or rawCertBody.len > maxUncompressedCertLen) return error.InvalidCertificate;
    return switch (alg) {
        .zlib => compression.zlib.compress(allocator, rawCertBody) catch return error.CompressionFailed,
        .brotli => compression.brotli.compress(allocator, rawCertBody, .{}) catch return error.CompressionFailed,
        .zstd => compression.zstd.compress(allocator, rawCertBody, .{}) catch return error.CompressionFailed,
        _ => error.UnsupportedAlgorithm,
    };
}

/// Decompresses a `CompressedCertificate` payload and enforces exact `expectedLen`.
pub fn decompress(allocator: Allocator, alg: Algorithm, compressed: []const u8, expectedLen: usize) ![]u8 {
    if (expectedLen == 0 or expectedLen > maxUncompressedCertLen) return error.ProtocolViolation;
    const out = switch (alg) {
        .zlib => compression.zlib.decompressLimited(allocator, compressed, expectedLen) catch return error.ProtocolViolation,
        .brotli => compression.brotli.decompressLimited(allocator, compressed, expectedLen) catch return error.ProtocolViolation,
        .zstd => compression.zstd.decompressLimited(allocator, compressed, expectedLen) catch return error.ProtocolViolation,
        _ => return error.UnsupportedAlgorithm,
    };
    errdefer allocator.free(out);
    if (out.len != expectedLen) return error.ProtocolViolation;
    return out;
}

test "RFC 8879 certificate compression roundtrips across zlib, brotli, and zstd" {
    const a = std.testing.allocator;
    const sample = @embedFile("../testdata/localhostCert.pem");
    for (DEFAULT_ALGORITHMS) |alg| {
        const comp = try compress(a, alg, sample);
        defer a.free(comp);
        const dec = try decompress(a, alg, comp, sample.len);
        defer a.free(dec);
        try std.testing.expectEqualStrings(sample, dec);
        try std.testing.expectError(error.ProtocolViolation, decompress(a, alg, comp, sample.len + 1));
    }
    try std.testing.expectError(error.ProtocolViolation, decompress(a, .zlib, "bad", maxUncompressedCertLen + 1));
}
