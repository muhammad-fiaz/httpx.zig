//! QUIC-TLS key derivation (RFC 9001).
//!
//! Initial packet secrets are derived from the destination connection ID
//! using HKDF-SHA256 with the version-specific salts. Application secrets
//! arrive from the TLS 1.3 handshake layer (see tlsEngine.zig); this
//! module provides the QUIC-specific label machinery both paths share.
//!
//! Constants follow RFC 9001 and RFC 9369.

const std = @import("std");
const z = @import("zigantic");
const hmac = std.crypto.auth.hmac;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

/// QUIC crypto errors.
pub const Error = error{UnsupportedVersion};

/// AEAD key length for AES-128-GCM.
pub const keyLen128 = 16;
/// AEAD key length for AES-256-GCM and ChaCha20-Poly1305.
pub const keyLen256 = 32;
/// Nonce construction IV length in bytes.
pub const ivLen = 12;

/// QUIC v1 initial salt.
pub const initialSaltV1 = [_]u8{
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
    0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
};

/// QUIC v2 initial salt (RFC 9369).
pub const initialSaltV2 = [_]u8{
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb,
    0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
};

/// Returns the QUIC initial salt for `version`.
pub fn saltForVersion(version: u32) Error![20]u8 {
    return switch (version) {
        0x00000001 => initialSaltV1,
        0x6B3343CF => initialSaltV2,
        else => Error.UnsupportedVersion,
    };
}

/// HKDF-Expand-Label from TLS 1.3 (RFC 8446 section 7.1):
/// info = uint16(len) || uint8(6 + label.len) || "tls13 " || label || 0x00
pub fn hkdfExpandLabel(prk: [32]u8, comptime label: []const u8, out: []u8) void {
    const fullLabel = "tls13 " ++ label;
    var infoBuf: [2 + 1 + 64 + 1]u8 = undefined;
    const infoLen = 2 + 1 + fullLabel.len + 1;
    var w: usize = 0;

    const total: u16 = @intCast(out.len);
    infoBuf[w] = @intCast(total >> 8);
    infoBuf[w + 1] = @intCast(total & 0xFF);
    w += 2;
    infoBuf[w] = @intCast(fullLabel.len);
    w += 1;
    @memcpy(infoBuf[w..][0..fullLabel.len], fullLabel);
    w += fullLabel.len;
    infoBuf[w] = 0;
    w += 1;

    HkdfSha256.expand(out, infoBuf[0..infoLen], prk);
}

/// Derives a secret from a parent secret with a label suffix
/// ("client in"/"server in"/"quic ku"...).
pub fn deriveSecret(prk: [32]u8, comptime label: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    hkdfExpandLabel(prk, label, &out);
    return out;
}

/// HKDF-Expand-Label with an explicit transcript-hash context
/// (RFC 8446 Section 7.1 Derive-Secret).
pub fn deriveSecretWithContext(prk: [32]u8, comptime label: []const u8, contextHash: *const [32]u8) [32]u8 {
    const fullLabel = "tls13 " ++ label;
    var infoBuf: [2 + 1 + 64 + 1 + 32]u8 = undefined;
    var w: usize = 0;
    infoBuf[w] = 0;
    infoBuf[w + 1] = 32;
    w += 2;
    infoBuf[w] = @intCast(fullLabel.len);
    w += 1;
    @memcpy(infoBuf[w..][0..fullLabel.len], fullLabel);
    w += fullLabel.len;
    infoBuf[w] = 32;
    w += 1;
    @memcpy(infoBuf[w..][0..32], contextHash);
    w += 32;
    var out: [32]u8 = undefined;
    HkdfSha256.expand(&out, infoBuf[0..w], prk);
    return out;
}

/// QUIC packet protection cipher suite.
pub const Cipher = enum { aes128Gcm, aes256Gcm, chacha20Poly1305 };

/// Validation schema for `ProtectionKeys`.
const ProtectionKeysSchema = z.objectOf(.{
    // AEAD key (16 bytes for AES-128-GCM, 32 for AES-256-GCM/ChaCha20-Poly1305).
    .key = z.withDefault(z.fixedArray(z.integer(u8, .{}), 32, .{}), @as([32]u8, @splat(0))),
    .keyLen = z.withDefault(z.positiveInt(usize, .{ .max = 32 }), keyLen128),
    // Nonce construction IV (12 bytes).
    .iv = z.fixedArray(z.integer(u8, .{}), ivLen, .{}),
    // Header-protection key (16 bytes for AES, 32 for ChaCha20).
    .hp = z.withDefault(z.fixedArray(z.integer(u8, .{}), 32, .{}), @as([32]u8, @splat(0))),
    .hpLen = z.withDefault(z.positiveInt(usize, .{ .max = 32 }), keyLen128),
    .cipher = z.withDefault(z.enumType(Cipher, .{}), .aes128Gcm),
}, .{});
/// Packet-protection keys for one direction at one encryption level.
pub const ProtectionKeys = ProtectionKeysSchema.Value;

/// Derives {key, iv, hp} from a secret using QUIC labels (AES-128-GCM, 16-byte key).
pub fn deriveProtectionKeys(secret: [32]u8) ProtectionKeys {
    return deriveProtectionKeysForVersion(secret, 0x00000001);
}

/// Derives packet protection keys using the labels defined by the QUIC version.
pub fn deriveProtectionKeysForVersion(secret: [32]u8, version: u32) ProtectionKeys {
    return deriveProtectionKeysForCipherAndVersion(secret, .aes128Gcm, version);
}

/// Derives packet protection keys for the negotiated cipher and QUIC version.
pub fn deriveProtectionKeysForCipherAndVersion(secret: [32]u8, cipher: Cipher, version: u32) ProtectionKeys {
    return if (version == 0x6B3343CF)
        deriveProtectionKeysWithLabels(secret, cipher, "quicv2 key", "quicv2 iv", "quicv2 hp")
    else
        deriveProtectionKeysWithLabels(secret, cipher, "quic key", "quic iv", "quic hp");
}

fn deriveProtectionKeysWithLabels(
    secret: [32]u8,
    cipher: Cipher,
    comptime keyLabel: []const u8,
    comptime ivLabel: []const u8,
    comptime hpLabel: []const u8,
) ProtectionKeys {
    var pk: ProtectionKeys = .{ .iv = undefined, .hp = undefined, .cipher = cipher };
    pk.keyLen = 16;
    pk.hpLen = 16;
    switch (cipher) {
        .aes128Gcm => {
            pk.keyLen = 16;
            pk.hpLen = 16;
            hkdfExpandLabel(secret, keyLabel, pk.key[0..16]);
            @memset(pk.key[16..], 0);
            hkdfExpandLabel(secret, hpLabel, pk.hp[0..16]);
            @memset(pk.hp[16..], 0);
        },
        .aes256Gcm => {
            pk.keyLen = 32;
            pk.hpLen = 16;
            hkdfExpandLabel(secret, keyLabel, pk.key[0..32]);
            hkdfExpandLabel(secret, hpLabel, pk.hp[0..16]);
            @memset(pk.hp[16..], 0);
        },
        .chacha20Poly1305 => {
            pk.keyLen = 32;
            pk.hpLen = 32;
            hkdfExpandLabel(secret, keyLabel, pk.key[0..32]);
            hkdfExpandLabel(secret, hpLabel, pk.hp[0..32]);
        },
    }
    hkdfExpandLabel(secret, ivLabel, pk.iv[0..]);
    return pk;
}

/// Derives {key, iv, hp} for the negotiated 1-RTT cipher using QUIC v1 labels.
pub fn deriveProtectionKeysForCipher(secret: [32]u8, cipher: Cipher) ProtectionKeys {
    return deriveProtectionKeysForCipherAndVersion(secret, cipher, 0x00000001);
}

/// QUIC initial secrets and packet protection keys.
pub const InitialSecrets = struct {
    client: [32]u8,
    server: [32]u8,
};
/// Endpoint side used for initial key derivation.
pub const InitialSide = enum { client, server };

/// Computes the Initial secrets for a destination connection ID.
pub fn initialSecrets(dcid: []const u8, version: u32) Error!InitialSecrets {
    const salt = try saltForVersion(version);
    const initialSecret = HkdfSha256.extract(&salt, dcid);
    return .{
        .client = deriveSecret(initialSecret, "client in"),
        .server = deriveSecret(initialSecret, "server in"),
    };
}

/// Convenience: protection keys for one side of the Initial space.
pub fn initialProtection(secrets: InitialSecrets, side: InitialSide) ProtectionKeys {
    return initialProtectionForVersion(secrets, side, 0x00000001);
}

/// Derives initial packet protection keys for `version` and `side`.
pub fn initialProtectionForVersion(secrets: InitialSecrets, side: InitialSide, version: u32) ProtectionKeys {
    return switch (side) {
        .client => deriveProtectionKeysForVersion(secrets.client, version),
        .server => deriveProtectionKeysForVersion(secrets.server, version),
    };
}

/// Key update (RFC 9001 section 6): next application secret.
pub fn nextApplicationSecret(current: [32]u8) [32]u8 {
    return nextApplicationSecretForVersion(current, 0x00000001);
}

/// Derives the next application traffic secret for `version`.
pub fn nextApplicationSecretForVersion(current: [32]u8, version: u32) [32]u8 {
    return if (version == 0x6B3343CF)
        deriveSecret(current, "quicv2 ku")
    else
        deriveSecret(current, "quic ku");
}

// Tests

test "hkdfExpandLabel produces tls13-prefixed info" {
    // Structural check: same prk+label yields deterministic equal output.
    var prk: [32]u8 = @splat(0xAB);
    var a: [16]u8 = undefined;
    var b: [16]u8 = undefined;
    hkdfExpandLabel(prk, "quic key", a[0..]);
    hkdfExpandLabel(prk, "quic key", b[0..]);
    try std.testing.expectEqualSlices(u8, &a, &b);

    // Different labels differ.
    var c: [16]u8 = undefined;
    hkdfExpandLabel(prk, "quic iv", c[0..]);
    try std.testing.expect(!std.mem.eql(u8, &a, &c));
    _ = &prk;
}

test "RFC 9001 A.1/A.2 initial secrets and keys (authoritative vectors)" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const sec = try initialSecrets(&dcid, 0x00000001);

    // clientInitialSecret
    const wantClient = [_]u8{
        0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75,
        0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03, 0x23, 0xc4,
        0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a,
        0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35, 0x7a, 0xea,
    };
    // serverInitialSecret
    const wantServer = [_]u8{
        0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd,
        0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44, 0xcc, 0x81,
        0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d,
        0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda, 0x95, 0x1b,
    };
    try std.testing.expectEqualSlices(u8, &wantClient, &sec.client);
    try std.testing.expectEqualSlices(u8, &wantServer, &sec.server);

    const cpk = initialProtection(sec, .client);
    const spk = initialProtection(sec, .server);

    const wantCkey = [_]u8{ 0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d };
    const wantCiv = [_]u8{ 0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c };
    const wantChp = [_]u8{ 0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2 };
    const wantSkey = [_]u8{ 0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c, 0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37 };
    const wantSiv = [_]u8{ 0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53, 0xb0, 0xbb, 0xa0, 0x3e };
    const wantShp = [_]u8{ 0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76, 0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14 };

    try std.testing.expectEqualSlices(u8, &wantCkey, cpk.key[0..16]);
    try std.testing.expectEqualSlices(u8, &wantCiv, &cpk.iv);
    try std.testing.expectEqualSlices(u8, &wantChp, cpk.hp[0..16]);
    try std.testing.expectEqualSlices(u8, &wantSkey, spk.key[0..16]);
    try std.testing.expectEqualSlices(u8, &wantSiv, &spk.iv);
    try std.testing.expectEqualSlices(u8, &wantShp, spk.hp[0..16]);
}

test "RFC 9369 Appendix A.1 v2 initial and application keys" {
    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const secrets = try initialSecrets(&dcid, 0x6B3343CF);
    const expectedClientSecret = [_]u8{
        0x14, 0xec, 0x9d, 0x6e, 0xb9, 0xfd, 0x7a, 0xf8,
        0x3b, 0xf5, 0xa6, 0x68, 0xbc, 0x17, 0xa7, 0xe2,
        0x83, 0x76, 0x6a, 0xad, 0xe7, 0xec, 0xd0, 0x89,
        0x1f, 0x70, 0xf9, 0xff, 0x7f, 0x4b, 0xf4, 0x7b,
    };
    try std.testing.expectEqualSlices(u8, &expectedClientSecret, &secrets.client);

    const clientKeys = initialProtectionForVersion(secrets, .client, 0x6B3343CF);
    const expectedKey = [_]u8{ 0x8b, 0x1a, 0x0b, 0xc1, 0x21, 0x28, 0x42, 0x90, 0xa2, 0x9e, 0x09, 0x71, 0xb5, 0xcd, 0x04, 0x5d };
    const expectedIv = [_]u8{ 0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f };
    const expectedHp = [_]u8{ 0x45, 0xb9, 0x5e, 0x15, 0x23, 0x5d, 0x6f, 0x45, 0xa6, 0xb1, 0x9c, 0xbc, 0xb0, 0x29, 0x4b, 0xa9 };
    try std.testing.expectEqualSlices(u8, &expectedKey, clientKeys.key[0..16]);
    try std.testing.expectEqualSlices(u8, &expectedIv, &clientKeys.iv);
    try std.testing.expectEqualSlices(u8, &expectedHp, clientKeys.hp[0..16]);

    const appSecret = [_]u8{
        0x9a, 0xc3, 0x12, 0xa7, 0xf8, 0x77, 0x46, 0x8e,
        0xbe, 0x69, 0x42, 0x27, 0x48, 0xad, 0x00, 0xa1,
        0x54, 0x43, 0xf1, 0x82, 0x03, 0xa0, 0x7d, 0x60,
        0x60, 0xf6, 0x88, 0xf3, 0x0f, 0x21, 0x63, 0x2b,
    };
    const chachaKeys = deriveProtectionKeysForCipherAndVersion(appSecret, .chacha20Poly1305, 0x6B3343CF);
    const expectedKu = [_]u8{
        0xc6, 0x93, 0x74, 0xc4, 0x9e, 0x3d, 0x2a, 0x94,
        0x66, 0xfa, 0x68, 0x9e, 0x49, 0xd4, 0x76, 0xdb,
        0x5d, 0x0d, 0xfb, 0xc8, 0x7d, 0x32, 0xce, 0xea,
        0xa6, 0x34, 0x3f, 0xd0, 0xae, 0x4c, 0x7d, 0x88,
    };
    try std.testing.expectEqualSlices(u8, &expectedKu, &nextApplicationSecretForVersion(appSecret, 0x6B3343CF));
    const expectedAppKey = [_]u8{
        0x3b, 0xfc, 0xdd, 0xd7, 0x2b, 0xcf, 0x02, 0x54,
        0x1d, 0x7f, 0xa0, 0xdd, 0x1f, 0x5f, 0x9e, 0xee,
        0xa8, 0x17, 0xe0, 0x9a, 0x69, 0x63, 0xa0, 0xe6,
        0xc7, 0xdf, 0x0f, 0x9a, 0x1b, 0xab, 0x90, 0xf2,
    };
    const expectedAppIv = [_]u8{ 0xa6, 0xb5, 0xbc, 0x6a, 0xb7, 0xda, 0xfc, 0xe3, 0x0f, 0xff, 0xf5, 0xdd };
    const expectedAppHp = [_]u8{
        0xd6, 0x59, 0x76, 0x0d, 0x2b, 0xa4, 0x34, 0xa2,
        0x26, 0xfd, 0x37, 0xb3, 0x5c, 0x69, 0xe2, 0xda,
        0x82, 0x11, 0xd1, 0x0c, 0x4f, 0x12, 0x53, 0x87,
        0x87, 0xd6, 0x56, 0x45, 0xd5, 0xd1, 0xb8, 0xe2,
    };
    try std.testing.expectEqualSlices(u8, &expectedAppKey, &chachaKeys.key);
    try std.testing.expectEqualSlices(u8, &expectedAppIv, &chachaKeys.iv);
    try std.testing.expectEqualSlices(u8, &expectedAppHp, &chachaKeys.hp);
}

/// Retry Integrity Tag (RFC 9001 Section 5.8, RFC 9369 Section 3.3.1).
/// `retryPacket` excludes the trailing 16-byte tag; `odcid` is the DCID
/// from the client's first Initial.
pub fn retryIntegrityTag(version: u32, odcid: []const u8, retryPacket: []const u8) [16]u8 {
    const key: [16]u8 = if (version == 0x6B3343CF)
        .{ 0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92 }
    else
        .{ 0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e };
    const nonce: [12]u8 = if (version == 0x6B3343CF)
        .{ 0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a }
    else
        .{ 0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb };
    var aad: [1 + 20 + 1500]u8 = undefined;
    const odcidLen = @min(odcid.len, 20);
    const bodyLen = @min(retryPacket.len, 1500);
    const n = 1 + odcidLen + bodyLen;
    aad[0] = @intCast(odcidLen);
    @memcpy(aad[1..][0..odcidLen], odcid[0..odcidLen]);
    @memcpy(aad[1 + odcidLen ..][0..bodyLen], retryPacket[0..bodyLen]);
    var tag: [16]u8 = undefined;
    var empty: [0]u8 = .{};
    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(&empty, &tag, &.{}, aad[0..n], nonce, key);
    return tag;
}

test "retry integrity tag matches RFC 9001 Appendix A.4" {
    const odcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const retry = [_]u8{
        0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5,
        0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
    };
    const expected = [_]u8{ 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba };
    const got = retryIntegrityTag(0x00000001, &odcid, &retry);
    try std.testing.expectEqualSlices(u8, &expected, &got);
}
