//! TLS 1.2 record layer (RFC 5246 §6.2, RFC 5288 §3, RFC 7905 §2).

const std = @import("std");
const cipher = @import("cipher.zig");

const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const ContentType = enum(u8) {
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,

    pub fn fromWire(b: u8) ?ContentType {
        return switch (b) {
            20 => .change_cipher_spec,
            21 => .alert,
            22 => .handshake,
            23 => .application_data,
            else => null,
        };
    }
};

pub const maxPlaintext: usize = 1 << 14; // 16384
pub const maxCiphertext: usize = maxPlaintext + 8 + 16; // explicit nonce + tag
pub const headerLen: usize = 5;
pub const maxWireLen: usize = headerLen + maxCiphertext;

pub const RecordError = error{
    SequenceOverflow,
    RecordTooLarge,
    TlsRecordError,
    InvalidKeyLength,
    InvalidIvLength,
};

fn buildAad(seqNum: u64, ct: ContentType, plainLen: usize) [13]u8 {
    var aad: [13]u8 = undefined;
    std.mem.writeInt(u64, aad[0..8], seqNum, .big);
    aad[8] = @backingInt(ct);
    aad[9] = 0x03;
    aad[10] = 0x03;
    std.mem.writeInt(u16, aad[11..13], @intCast(plainLen), .big);
    return aad;
}

fn buildChaChaNonce(fixedIv: []const u8, seqNum: u64) [12]u8 {
    var nonce: [12]u8 = undefined;
    @memcpy(&nonce, fixedIv[0..12]);
    var seqBytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &seqBytes, seqNum, .big);
    for (0..8) |i| nonce[4 + i] ^= seqBytes[i];
    return nonce;
}

/// Encodes a plaintext (unencrypted) TLS 1.2 record into `out`.
pub fn encodePlain(ct: ContentType, payload: []const u8, out: []u8) RecordError![]u8 {
    if (payload.len > maxPlaintext) return RecordError.RecordTooLarge;
    if (out.len < headerLen + payload.len) return RecordError.RecordTooLarge;
    out[0] = @backingInt(ct);
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @intCast(payload.len), .big);
    @memcpy(out[5..][0..payload.len], payload);
    return out[0 .. headerLen + payload.len];
}

/// Seals (AEAD-encrypts) one TLS 1.2 record into `out`.
pub fn seal(
    ct: ContentType,
    plaintext: []const u8,
    seqNum: u64,
    key: []const u8,
    fixedIv: []const u8,
    suite: cipher.CipherSuite,
    out: []u8,
) RecordError![]u8 {
    if (seqNum == std.math.maxInt(u64)) return RecordError.SequenceOverflow;
    if (plaintext.len > maxPlaintext) return RecordError.RecordTooLarge;
    if (key.len != suite.keyLen()) return RecordError.InvalidKeyLength;
    if (fixedIv.len != suite.fixedIvLen()) return RecordError.InvalidIvLength;

    const expLen = suite.explicitNonceLen();
    const tagLen = suite.tagLen();
    const fragLen = expLen + plaintext.len + tagLen;
    if (out.len < headerLen + fragLen) return RecordError.RecordTooLarge;

    out[0] = @backingInt(ct);
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @intCast(fragLen), .big);

    const aad = buildAad(seqNum, ct, plaintext.len);
    const ctDst = out[headerLen + expLen ..][0..plaintext.len];
    const tagDst = out[headerLen + expLen + plaintext.len ..][0..16];

    switch (suite) {
        .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_128_gcm_sha256 => {
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], fixedIv[0..4]);
            std.mem.writeInt(u64, nonce[4..12], seqNum, .big);
            @memcpy(out[headerLen..][0..8], nonce[4..12]);
            Aes128Gcm.encrypt(ctDst, tagDst, plaintext, &aad, nonce, key[0..16].*);
        },
        .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_rsa_aes_256_gcm_sha384 => {
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], fixedIv[0..4]);
            std.mem.writeInt(u64, nonce[4..12], seqNum, .big);
            @memcpy(out[headerLen..][0..8], nonce[4..12]);
            Aes256Gcm.encrypt(ctDst, tagDst, plaintext, &aad, nonce, key[0..32].*);
        },
        .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_rsa_chacha20_poly1305_sha256 => {
            const nonce = buildChaChaNonce(fixedIv, seqNum);
            ChaCha20Poly1305.encrypt(ctDst, tagDst, plaintext, &aad, nonce, key[0..32].*);
        },
    }
    return out[0 .. headerLen + fragLen];
}

/// Opens (AEAD-decrypts & authenticates) one TLS 1.2 record fragment into `out`.
pub fn open(
    ct: ContentType,
    fragment: []const u8,
    seqNum: u64,
    key: []const u8,
    fixedIv: []const u8,
    suite: cipher.CipherSuite,
    out: []u8,
) RecordError![]u8 {
    if (seqNum == std.math.maxInt(u64)) return RecordError.SequenceOverflow;
    if (key.len != suite.keyLen()) return RecordError.InvalidKeyLength;
    if (fixedIv.len != suite.fixedIvLen()) return RecordError.InvalidIvLength;

    const expLen = suite.explicitNonceLen();
    const tagLen = suite.tagLen();
    if (fragment.len < expLen + tagLen) return RecordError.TlsRecordError;
    const plainLen = fragment.len - expLen - tagLen;
    if (plainLen > maxPlaintext or plainLen > out.len) return RecordError.RecordTooLarge;

    const ctSrc = fragment[expLen .. expLen + plainLen];
    const tagSrc: [16]u8 = fragment[expLen + plainLen ..][0..16].*;
    const aad = buildAad(seqNum, ct, plainLen);
    const dst = out[0..plainLen];

    switch (suite) {
        .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_128_gcm_sha256 => {
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], fixedIv[0..4]);
            @memcpy(nonce[4..12], fragment[0..8]);
            Aes128Gcm.decrypt(dst, ctSrc, tagSrc, &aad, nonce, key[0..16].*) catch return RecordError.TlsRecordError;
        },
        .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_rsa_aes_256_gcm_sha384 => {
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], fixedIv[0..4]);
            @memcpy(nonce[4..12], fragment[0..8]);
            Aes256Gcm.decrypt(dst, ctSrc, tagSrc, &aad, nonce, key[0..32].*) catch return RecordError.TlsRecordError;
        },
        .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_rsa_chacha20_poly1305_sha256 => {
            const nonce = buildChaChaNonce(fixedIv, seqNum);
            ChaCha20Poly1305.decrypt(dst, ctSrc, tagSrc, &aad, nonce, key[0..32].*) catch return RecordError.TlsRecordError;
        },
    }
    return dst;
}

test "TLS 1.2 AEAD seal/open roundtrip and tamper rejection for all suites" {
    const keyBytes: [32]u8 = @splat(0x3C);
    const ivBytes: [12]u8 = @splat(0xA5);
    const msg = "native tls 1.2 record payload";
    var wireBuf: [maxWireLen]u8 = undefined;
    var plainBuf: [maxPlaintext]u8 = undefined;

    for (cipher.DEFAULT_SUITES) |suite| {
        const key = keyBytes[0..suite.keyLen()];
        const iv = ivBytes[0..suite.fixedIvLen()];
        const wire = try seal(.application_data, msg, 7, key, iv, suite, &wireBuf);
        try std.testing.expectEqual(@as(u8, 23), wire[0]);
        try std.testing.expectEqual(@as(u8, 0x03), wire[1]);
        try std.testing.expectEqual(@as(u8, 0x03), wire[2]);

        const frag = wire[5..];
        const opened = try open(.application_data, frag, 7, key, iv, suite, &plainBuf);
        try std.testing.expectEqualStrings(msg, opened);

        // Wrong sequence number must fail authentication.
        try std.testing.expectError(RecordError.TlsRecordError, open(.application_data, frag, 8, key, iv, suite, &plainBuf));

        // Wrong content type must fail authentication.
        try std.testing.expectError(RecordError.TlsRecordError, open(.handshake, frag, 7, key, iv, suite, &plainBuf));

        // Flipped ciphertext/tag byte must fail authentication.
        wireBuf[wire.len - 1] ^= 0x01;
        try std.testing.expectError(RecordError.TlsRecordError, open(.application_data, wireBuf[5..wire.len], 7, key, iv, suite, &plainBuf));
    }
}
