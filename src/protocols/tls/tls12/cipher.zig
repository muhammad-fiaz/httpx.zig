//! TLS 1.2 (RFC 5246 / RFC 5289 / RFC 7905 / RFC 8422) AEAD cipher suites
//! and named ECDHE groups.

const std = @import("std");

/// Modern forward-secret ECDHE AEAD cipher suites supported by the native
/// TLS 1.2 engine (ECDSA and RSA certificate authentication).
pub const CipherSuite = enum(u16) {
    ecdhe_ecdsa_aes_128_gcm_sha256 = 0xC02B,
    ecdhe_ecdsa_aes_256_gcm_sha384 = 0xC02C,
    ecdhe_ecdsa_chacha20_poly1305_sha256 = 0xCCA9,
    ecdhe_rsa_aes_128_gcm_sha256 = 0xC02F,
    ecdhe_rsa_aes_256_gcm_sha384 = 0xC030,
    ecdhe_rsa_chacha20_poly1305_sha256 = 0xCCA8,

    /// AEAD key length in bytes.
    pub fn keyLen(self: CipherSuite) usize {
        return switch (self) {
            .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_128_gcm_sha256 => 16,
            else => 32,
        };
    }

    /// Implicit fixed IV (salt) length derived from the key block.
    pub fn fixedIvLen(self: CipherSuite) usize {
        return switch (self) {
            .ecdhe_ecdsa_aes_128_gcm_sha256,
            .ecdhe_ecdsa_aes_256_gcm_sha384,
            .ecdhe_rsa_aes_128_gcm_sha256,
            .ecdhe_rsa_aes_256_gcm_sha384,
            => 4,
            .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_rsa_chacha20_poly1305_sha256 => 12,
        };
    }

    /// Explicit nonce transmitted per record (0 for ChaCha20-Poly1305).
    pub fn explicitNonceLen(self: CipherSuite) usize {
        return switch (self) {
            .ecdhe_ecdsa_aes_128_gcm_sha256,
            .ecdhe_ecdsa_aes_256_gcm_sha384,
            .ecdhe_rsa_aes_128_gcm_sha256,
            .ecdhe_rsa_aes_256_gcm_sha384,
            => 8,
            .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_rsa_chacha20_poly1305_sha256 => 0,
        };
    }

    /// AEAD authentication tag length (16 bytes for all supported suites).
    pub fn tagLen(_: CipherSuite) usize {
        return 16;
    }

    /// True when the suite PRF and handshake transcript use SHA-384.
    pub fn usesSha384(self: CipherSuite) bool {
        return self == .ecdhe_ecdsa_aes_256_gcm_sha384 or self == .ecdhe_rsa_aes_256_gcm_sha384;
    }

    /// True when the suite authenticates with an RSA certificate.
    pub fn isRsa(self: CipherSuite) bool {
        return switch (self) {
            .ecdhe_rsa_aes_128_gcm_sha256,
            .ecdhe_rsa_aes_256_gcm_sha384,
            .ecdhe_rsa_chacha20_poly1305_sha256,
            => true,
            else => false,
        };
    }

    /// Parses a 16-bit wire cipher suite code, returning null if unsupported.
    pub fn fromWire(code: u16) ?CipherSuite {
        return switch (code) {
            0xC02B => .ecdhe_ecdsa_aes_128_gcm_sha256,
            0xC02C => .ecdhe_ecdsa_aes_256_gcm_sha384,
            0xCCA9 => .ecdhe_ecdsa_chacha20_poly1305_sha256,
            0xC02F => .ecdhe_rsa_aes_128_gcm_sha256,
            0xC030 => .ecdhe_rsa_aes_256_gcm_sha384,
            0xCCA8 => .ecdhe_rsa_chacha20_poly1305_sha256,
            else => null,
        };
    }
};

/// Default server/client preference order.
pub const DEFAULT_SUITES = [_]CipherSuite{
    .ecdhe_ecdsa_aes_128_gcm_sha256,
    .ecdhe_rsa_aes_128_gcm_sha256,
    .ecdhe_ecdsa_aes_256_gcm_sha384,
    .ecdhe_rsa_aes_256_gcm_sha384,
    .ecdhe_ecdsa_chacha20_poly1305_sha256,
    .ecdhe_rsa_chacha20_poly1305_sha256,
};

/// Supported ECDHE named curves (RFC 8422).
pub const NamedCurve = enum(u16) {
    secp256r1 = 0x0017,
    secp384r1 = 0x0018,
    x25519 = 0x001D,

    pub fn fromWire(code: u16) ?NamedCurve {
        return switch (code) {
            0x0017 => .secp256r1,
            0x0018 => .secp384r1,
            0x001D => .x25519,
            else => null,
        };
    }
};

/// Default offered named curves (X25519 preferred, P-256 and P-384 fallbacks).
pub const DEFAULT_CURVES = [_]NamedCurve{ .x25519, .secp256r1, .secp384r1 };

/// Signature algorithm identifiers (RFC 5246 §7.4.1.4.1, RFC 8446 §4.2.3).
pub const sigAlgEcdsaP256Sha256: u16 = 0x0403;
pub const sigAlgEcdsaP384Sha384: u16 = 0x0503;
pub const sigAlgRsaPkcs1Sha256: u16 = 0x0401;
pub const sigAlgRsaPkcs1Sha384: u16 = 0x0501;
pub const sigAlgRsaPkcs1Sha512: u16 = 0x0601;
pub const sigAlgRsaPssRsaeSha256: u16 = 0x0804;
pub const sigAlgRsaPssRsaeSha384: u16 = 0x0805;
pub const sigAlgRsaPssRsaeSha512: u16 = 0x0806;
pub const sigAlgEd25519: u16 = 0x0807;

/// Derived bidirectional AEAD keys and implicit IVs for one TLS 1.2 session.
pub const TrafficKeys = struct {
    clientKey: [32]u8 = @splat(0),
    serverKey: [32]u8 = @splat(0),
    clientIv: [12]u8 = @splat(0),
    serverIv: [12]u8 = @splat(0),
    suite: CipherSuite,

    pub fn clientKeySlice(self: *const TrafficKeys) []const u8 {
        return self.clientKey[0..self.suite.keyLen()];
    }

    pub fn serverKeySlice(self: *const TrafficKeys) []const u8 {
        return self.serverKey[0..self.suite.keyLen()];
    }

    pub fn clientIvSlice(self: *const TrafficKeys) []const u8 {
        return self.clientIv[0..self.suite.fixedIvLen()];
    }

    pub fn serverIvSlice(self: *const TrafficKeys) []const u8 {
        return self.serverIv[0..self.suite.fixedIvLen()];
    }

    pub fn zero(self: *TrafficKeys) void {
        std.crypto.secureZero(u8, &self.clientKey);
        std.crypto.secureZero(u8, &self.serverKey);
        std.crypto.secureZero(u8, &self.clientIv);
        std.crypto.secureZero(u8, &self.serverIv);
    }
};

test "cipher suite wire roundtrip and sizes" {
    for (DEFAULT_SUITES) |s| {
        try std.testing.expectEqual(s, CipherSuite.fromWire(@backingInt(s)).?);
        try std.testing.expectEqual(@as(usize, 16), s.tagLen());
    }
    try std.testing.expect(CipherSuite.fromWire(0x002F) == null);
    try std.testing.expectEqual(@as(usize, 12), CipherSuite.ecdhe_ecdsa_chacha20_poly1305_sha256.fixedIvLen());
    try std.testing.expectEqual(@as(usize, 0), CipherSuite.ecdhe_ecdsa_chacha20_poly1305_sha256.explicitNonceLen());
    try std.testing.expect(CipherSuite.ecdhe_rsa_aes_128_gcm_sha256.isRsa());
    try std.testing.expect(!CipherSuite.ecdhe_ecdsa_aes_128_gcm_sha256.isRsa());
}
