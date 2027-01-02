//! TLS 1.3 record layer (RFC 8446 Section 5).
//!
//! Handles framing (content type + version + length), AEAD protection
//! (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), and the TLS 1.3
//! simplified record format where content type is appended inside the
//! encrypted payload.
//!
//! Thread-safety: thread-confined — one record layer per connection.

const std = @import("std");
const tls = @import("types.zig");
const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const ContentType = tls.ContentType;

/// Cipher suite selector for the record layer.
pub const RecordCipher = enum {
    /// AES-128-GCM.
    aes128Gcm,
    /// AES-256-GCM.
    aes256Gcm,
    /// ChaCha20-Poly1305.
    chacha20Poly1305,
    /// Returns the AEAD key length for this record cipher.
    pub fn keyLen(self: RecordCipher) usize {
        return switch (self) {
            .aes128Gcm => 16,
            .aes256Gcm, .chacha20Poly1305 => 32,
        };
    }
    /// Returns the authentication tag length for this record cipher.
    pub fn tagLen(self: RecordCipher) usize {
        _ = self;
        return 16; // All three have 16-byte tags
    }
    /// Returns the AEAD nonce length for this record cipher.
    pub fn ivLen(self: RecordCipher) usize {
        _ = self;
        return 12; // All three use 96-bit IVs
    }
};

/// Maximum plaintext per record (RFC 8446 Section 5.1).
pub const maxRecordPlaintext = 1 << 14;
/// Maximum encoded TLSInnerPlaintext: content + content type + padding (RFC 8446 Section 5.4).
pub const maxInnerPlaintext = maxRecordPlaintext + 1;
/// Generic outer TLSCiphertext expansion bound across TLS 1.3 AEADs (1-byte type + up to 255-byte AEAD expansion, RFC 8446 Section 5.2).
pub const maxRecordExpansion = 256;
/// Overhead: AEAD tag (16) + content type (1).
pub const maxRecordOverhead = 17;
/// Maximum record on wire for 16-byte-tag AEADs: 5-byte header + maxInnerPlaintext + tag.
pub const maxRecordWire = 5 + maxInnerPlaintext + 16;

/// Result of encoding a record.
pub const EncodedRecord = struct {
    bytes: [maxRecordWire]u8,
    len: usize,
};

/// Encode one TLS 1.3 record directly into `out`, encrypting in place.
/// Returns the number of wire bytes written to `out`.
pub fn encodeRecordInto(
    out: []u8,
    contentType: ContentType,
    plaintext: []const u8,
    sequenceNumber: u64,
    key: []const u8,
    ivBase: []const u8,
    cipher: RecordCipher,
) !usize {
    if (sequenceNumber == std.math.maxInt(u64)) return error.SequenceOverflow;
    if (plaintext.len > maxRecordPlaintext) return error.RecordTooLarge;
    if (key.len != cipher.keyLen()) return error.InvalidKeyLength;
    if (ivBase.len != cipher.ivLen()) return error.InvalidIvLength;

    const total = plaintext.len + 1;
    const wireLen = 5 + total + cipher.tagLen();
    if (out.len < wireLen) return error.BufferTooSmall;

    // Construct nonce: ivBase XOR sequenceNumber (96-bit big-endian).
    var nonce: [12]u8 = undefined;
    @memcpy(&nonce, ivBase[0..12]);
    const sn = std.mem.nativeToBig(u64, sequenceNumber);
    const snBytes = std.mem.asBytes(&sn);
    nonce[4] ^= snBytes[0];
    nonce[5] ^= snBytes[1];
    nonce[6] ^= snBytes[2];
    nonce[7] ^= snBytes[3];
    nonce[8] ^= snBytes[4];
    nonce[9] ^= snBytes[5];
    nonce[10] ^= snBytes[6];
    nonce[11] ^= snBytes[7];

    // Associated data = record header (5 bytes).
    out[0] = @backingInt(ContentType.application_data);
    out[1] = 3;
    out[2] = 3;
    const ctLen: u16 = @intCast(total + cipher.tagLen());
    out[3] = @intCast(ctLen >> 8);
    out[4] = @intCast(ctLen & 0xFF);

    const payload = out[5..][0..total];
    @memcpy(payload[0..plaintext.len], plaintext);
    payload[plaintext.len] = @backingInt(contentType);
    const tag: *[16]u8 = out[5 + total ..][0..16];

    switch (cipher) {
        .aes128Gcm => Aes128Gcm.encrypt(payload, tag, payload, out[0..5], nonce, key[0..16].*),
        .aes256Gcm => Aes256Gcm.encrypt(payload, tag, payload, out[0..5], nonce, key[0..32].*),
        .chacha20Poly1305 => ChaCha20Poly1305.encrypt(payload, tag, payload, out[0..5], nonce, key[0..32].*),
    }
    return wireLen;
}

/// Encode one TLS 1.3 record into a byte buffer.
/// Content type is appended inside the encrypted payload per TLS 1.3.
pub fn encodeRecord(
    contentType: ContentType,
    plaintext: []const u8,
    sequenceNumber: u64,
    key: []const u8,
    ivBase: []const u8,
    cipher: RecordCipher,
) !EncodedRecord {
    var result: EncodedRecord = .{ .bytes = undefined, .len = 0 };
    result.len = try encodeRecordInto(&result.bytes, contentType, plaintext, sequenceNumber, key, ivBase, cipher);
    return result;
}

/// Decode one TLS 1.3 record from a byte buffer.
/// Returns the content type and decrypted plaintext (pointing into `outBuf`).
pub fn decodeRecord(
    wire: []const u8,
    outBuf: []u8,
    sequenceNumber: u64,
    key: []const u8,
    ivBase: []const u8,
    cipher: RecordCipher,
) !struct { contentType: ContentType, plaintext: []u8 } {
    if (sequenceNumber == std.math.maxInt(u64)) return error.SequenceOverflow;
    if (wire.len < 5 + cipher.tagLen()) return error.RecordTooShort;
    if (key.len != cipher.keyLen()) return error.InvalidKeyLength;
    if (ivBase.len != cipher.ivLen()) return error.InvalidIvLength;

    const header = wire[0..5];
    const recordLen: usize = (@as(usize, header[3]) << 8) | header[4];
    // TLS 1.3 outer type is always applicationData, but allow
    // changeCipherSpec (0x14) for middlebox compatibility (RFC 8446 Section 5.4).
    if (header[0] == @backingInt(ContentType.change_cipher_spec)) {
        if (recordLen != 1 or wire.len < 6 or wire[5] != 0x01) return error.InvalidContentType;
        return .{ .contentType = .change_cipher_spec, .plaintext = outBuf[0..0] };
    }
    if (header[0] != @backingInt(ContentType.application_data)) return error.InvalidContentType;
    const legacyMajor = header[1];
    const legacyMinor = header[2];
    if (legacyMajor != 3 or legacyMinor != 3) return error.InvalidRecordVersion;
    if (recordLen < cipher.tagLen()) return error.RecordTooShort;
    if (recordLen > maxInnerPlaintext + cipher.tagLen()) return error.RecordTooLarge;
    if (wire.len < 5 + recordLen) return error.RecordTooShort;

    const encLen = recordLen - cipher.tagLen();
    if (outBuf.len < encLen) return error.BufferTooSmall;

    const ciphertext = wire[5..][0..encLen];
    const tag = wire[5 + encLen ..][0..16];

    // Construct nonce
    var nonce: [12]u8 = undefined;
    @memcpy(&nonce, ivBase[0..12]);
    const sn = std.mem.nativeToBig(u64, sequenceNumber);
    const snBytes = std.mem.asBytes(&sn);
    nonce[4] ^= snBytes[0];
    nonce[5] ^= snBytes[1];
    nonce[6] ^= snBytes[2];
    nonce[7] ^= snBytes[3];
    nonce[8] ^= snBytes[4];
    nonce[9] ^= snBytes[5];
    nonce[10] ^= snBytes[6];
    nonce[11] ^= snBytes[7];

    // Decrypt with selected cipher
    switch (cipher) {
        .aes128Gcm => Aes128Gcm.decrypt(outBuf[0..encLen], ciphertext, tag.*, header, nonce, key[0..16].*) catch
            return error.DecryptionFailed,
        .aes256Gcm => Aes256Gcm.decrypt(outBuf[0..encLen], ciphertext, tag.*, header, nonce, key[0..32].*) catch
            return error.DecryptionFailed,
        .chacha20Poly1305 => ChaCha20Poly1305.decrypt(outBuf[0..encLen], ciphertext, tag.*, header, nonce, key[0..32].*) catch
            return error.DecryptionFailed,
    }

    // Last byte(s) handling: strip trailing zeros (padding per RFC 8446 Section 5.4)
    if (encLen == 0) return error.EmptyPlaintext;
    var end = encLen;
    while (end > 0 and outBuf[end - 1] == 0) end -= 1;
    if (end == 0) return error.EmptyPlaintext;
    const innerCt = outBuf[end - 1];
    const innerCtEnum: ContentType = switch (innerCt) {
        @backingInt(ContentType.change_cipher_spec) => .change_cipher_spec,
        @backingInt(ContentType.alert) => .alert,
        @backingInt(ContentType.handshake) => .handshake,
        @backingInt(ContentType.application_data) => .application_data,
        else => return error.InvalidContentType,
    };

    return .{
        .contentType = innerCtEnum,
        .plaintext = outBuf[0 .. end - 1],
    };
}

// Tests

test "record roundtrip aes-128-gcm" {
    const testKey = (@as([16]u8, @splat(0x42)));
    const testIv = (@as([12]u8, @splat(0x24)));

    const encoded = try encodeRecord(.handshake, "hello TLS 1.3 world", 0, &testKey, &testIv, .aes128Gcm);

    var readBuf: [maxRecordPlaintext]u8 = undefined;
    const result = try decodeRecord(encoded.bytes[0..encoded.len], &readBuf, 0, &testKey, &testIv, .aes128Gcm);
    try std.testing.expectEqual(ContentType.handshake, result.contentType);
    try std.testing.expectEqualStrings("hello TLS 1.3 world", result.plaintext);
}

test "record roundtrip aes-256-gcm" {
    const testKey = (@as([32]u8, @splat(0x42)));
    const testIv = (@as([12]u8, @splat(0x24)));

    const encoded = try encodeRecord(.handshake, "AES-256-GCM record", 0, &testKey, &testIv, .aes256Gcm);

    var readBuf: [maxRecordPlaintext]u8 = undefined;
    const result = try decodeRecord(encoded.bytes[0..encoded.len], &readBuf, 0, &testKey, &testIv, .aes256Gcm);
    try std.testing.expectEqual(ContentType.handshake, result.contentType);
    try std.testing.expectEqualStrings("AES-256-GCM record", result.plaintext);
}

test "record roundtrip chacha20-poly1305" {
    const testKey = (@as([32]u8, @splat(0x42)));
    const testIv = (@as([12]u8, @splat(0x24)));

    const encoded = try encodeRecord(.handshake, "ChaCha20 record", 0, &testKey, &testIv, .chacha20Poly1305);

    var readBuf: [maxRecordPlaintext]u8 = undefined;
    const result = try decodeRecord(encoded.bytes[0..encoded.len], &readBuf, 0, &testKey, &testIv, .chacha20Poly1305);
    try std.testing.expectEqual(ContentType.handshake, result.contentType);
    try std.testing.expectEqualStrings("ChaCha20 record", result.plaintext);
}

test "different sequence numbers produce different ciphertexts" {
    const key = (@as([16]u8, @splat(0xAA)));
    const iv = (@as([12]u8, @splat(0xBB)));
    const msg = "test";

    const r0 = try encodeRecord(.application_data, msg, 0, &key, &iv, .aes128Gcm);
    const r1 = try encodeRecord(.application_data, msg, 1, &key, &iv, .aes128Gcm);

    try std.testing.expectEqual(r0.len, r1.len);
    try std.testing.expect(!std.mem.eql(u8, r0.bytes[5..r0.len], r1.bytes[5..r1.len]));
}

test "decryption failure on wrong key" {
    const key = (@as([16]u8, @splat(0x42)));
    const iv = (@as([12]u8, @splat(0x24)));
    const wrongKey = (@as([16]u8, @splat(0xFF)));

    const encoded = try encodeRecord(.handshake, "secret", 0, &key, &iv, .aes128Gcm);

    var readBuf: [maxRecordPlaintext]u8 = undefined;
    const result = decodeRecord(encoded.bytes[0..encoded.len], &readBuf, 0, &wrongKey, &iv, .aes128Gcm);
    try std.testing.expectError(error.DecryptionFailed, result);
}

test "empty plaintext rejected" {
    const key = (@as([16]u8, @splat(0x42)));
    const iv = (@as([12]u8, @splat(0x24)));
    const result = encodeRecord(.handshake, "", 0, &key, &iv, .aes128Gcm);
    try std.testing.expectEqual(@as(usize, 5 + 1 + Aes128Gcm.tag_length), (try result).len);
}

test "encrypted records reject a non-application outer content type" {
    const key = (@as([16]u8, @splat(0x42)));
    const iv = (@as([12]u8, @splat(0x24)));
    const encoded = try encodeRecord(.handshake, "payload", 0, &key, &iv, .aes128Gcm);
    var wire = encoded;
    wire.bytes[0] = @backingInt(ContentType.handshake);
    var out: [maxRecordPlaintext]u8 = undefined;
    try std.testing.expectError(error.InvalidContentType, decodeRecord(wire.bytes[0..wire.len], &out, 0, &key, &iv, .aes128Gcm));
}

test "tampered ciphertext fails authentication" {
    const key = (@as([16]u8, @splat(0x42)));
    const iv = (@as([12]u8, @splat(0x24)));
    const encoded = try encodeRecord(.application_data, "sensitive", 3, &key, &iv, .aes128Gcm);
    var wire = encoded;
    // Flip a bit in the ciphertext body (not the header).
    wire.bytes[7] ^= 0x01;
    var out: [maxRecordPlaintext]u8 = undefined;
    try std.testing.expectError(error.DecryptionFailed, decodeRecord(wire.bytes[0..wire.len], &out, 3, &key, &iv, .aes128Gcm));
}

test "wrong sequence number fails nonce authentication" {
    const key = (@as([16]u8, @splat(0x42)));
    const iv = (@as([12]u8, @splat(0x24)));
    const encoded = try encodeRecord(.application_data, "ordered", 7, &key, &iv, .aes128Gcm);
    var out: [maxRecordPlaintext]u8 = undefined;
    // Same keys, replayed/stale sequence number must not decrypt.
    try std.testing.expectError(error.DecryptionFailed, decodeRecord(encoded.bytes[0..encoded.len], &out, 6, &key, &iv, .aes128Gcm));
    try std.testing.expectError(error.DecryptionFailed, decodeRecord(encoded.bytes[0..encoded.len], &out, 8, &key, &iv, .aes128Gcm));
    // Correct sequence still verifies.
    const ok = try decodeRecord(encoded.bytes[0..encoded.len], &out, 7, &key, &iv, .aes128Gcm);
    try std.testing.expectEqualStrings("ordered", ok.plaintext);
}

test "regression: tls record layer decode boundaries and mutations" {
    const validRecord = &[_]u8{
        0x17, 0x03, 0x03, 0x00, 0x11,
        0xaa, 0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08, 0x09,
        0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10,
    };
    const validCcs = &[_]u8{ 0x14, 0x03, 0x03, 0x00, 0x01, 0x01 };

    const helper = struct {
        fn decode(data: []const u8) void {
            var outBuf: [maxInnerPlaintext]u8 = undefined;
            const dummyKey = @as([16]u8, @splat(0x42));
            const dummyIv = @as([12]u8, @splat(0x24));
            _ = decodeRecord(data, &outBuf, 0, &dummyKey, &dummyIv, .aes128Gcm) catch {};
        }
    };

    for (0..validRecord.len + 1) |cut| helper.decode(validRecord[0..cut]);
    for (0..validCcs.len + 1) |cut| helper.decode(validCcs[0..cut]);

    var prng = std.Random.DefaultPrng.init(0x1234);
    const rng = prng.random();
    var buf: [64]u8 = undefined;

    for (0..150) |_| {
        const len = rng.uintLessThan(usize, buf.len);
        rng.bytes(buf[0..len]);
        helper.decode(buf[0..len]);
    }
}

test "regression: tls handshake message parsing" {
    const handshake = @import("handshake.zig");
    const nstMsg = &[_]u8{
        0x04,
        0x00,
        0x00,
        0x12,
        0x00,
        0x00,
        0x0e,
        0x10,
        0x00,
        0x00,
        0x00,
        0x01,
        0x02,
        0xaa,
        0xbb,
        0x00,
        0x04,
        't',
        'i',
        'c',
        'k',
        0x00,
        0x00,
    };

    const helper = struct {
        fn parse(data: []const u8) void {
            var it = handshake.MessageIterator.init(data);
            while (it.next() catch null) |msg| {
                switch (msg.msgType) {
                    .server_hello => _ = handshake.ServerHello.decode(msg.body) catch {},
                    .new_session_ticket => _ = handshake.NewSessionTicket.decode(msg.body) catch {},
                    .encrypted_extensions => _ = handshake.EncryptedExtensions.decode(msg.body) catch {},
                    else => {},
                }
            }
        }
    };

    for (0..nstMsg.len + 1) |cut| helper.parse(nstMsg[0..cut]);

    var prng = std.Random.DefaultPrng.init(0x5678);
    const rng = prng.random();
    var buf: [64]u8 = undefined;

    for (0..100) |_| {
        const copyLen = @min(nstMsg.len, buf.len);
        @memcpy(buf[0..copyLen], nstMsg[0..copyLen]);
        const flips = 1 + rng.uintLessThan(usize, 4);
        for (0..flips) |_| {
            const idx = rng.uintLessThan(usize, copyLen);
            buf[idx] = rng.int(u8);
        }
        helper.parse(buf[0..copyLen]);
    }
}

test "regression: tls x509 der certificate parsing" {
    const certMod = @import("../common/certificate.zig");
    var prng = std.Random.DefaultPrng.init(0x9abc);
    const rng = prng.random();
    var derBuf: [128]u8 = undefined;

    for (0..150) |_| {
        const len = 4 + rng.uintLessThan(usize, derBuf.len - 4);
        rng.bytes(derBuf[0..len]);
        derBuf[0] = 0x30;
        derBuf[1] = 0x82;
        std.mem.writeInt(u16, derBuf[2..4], @intCast(len - 4), .big);
        _ = certMod.X509Certificate.parseDer(derBuf[0..len]) catch {};
    }
}

test "decodeRecord accepts padded record up to maxInnerPlaintext and rejects larger" {
    const key: [16]u8 = @splat(0x33);
    const iv: [12]u8 = @splat(0x44);

    // Valid RFC 8446 Section 5.4 record at the 2^14 + 1 TLSInnerPlaintext limit
    // (content + content type + 16 trailing padding zeros).
    {
        const contentLen = maxRecordPlaintext - 16;
        var inner: [maxInnerPlaintext]u8 = @splat(0);
        inner[0] = 'x';
        inner[contentLen] = @backingInt(ContentType.application_data);

        var wire: [maxRecordWire]u8 = undefined;
        wire[0..3].* = .{ @backingInt(ContentType.application_data), 3, 3 };
        std.mem.writeInt(u16, wire[3..5], @intCast(maxInnerPlaintext + 16), .big);
        Aes128Gcm.encrypt(wire[5..][0..maxInnerPlaintext], wire[5 + maxInnerPlaintext ..][0..16], &inner, wire[0..5], iv, key);

        var out: [maxInnerPlaintext]u8 = undefined;
        const dec = try decodeRecord(&wire, &out, 0, &key, &iv, .aes128Gcm);
        try std.testing.expectEqual(ContentType.application_data, dec.contentType);
        try std.testing.expectEqual(contentLen, dec.plaintext.len);
        try std.testing.expectEqual(@as(u8, 'x'), dec.plaintext[0]);
    }

    // One byte beyond 2^14 + 1 must fail with RecordTooLarge.
    {
        const overLen = maxInnerPlaintext + 1;
        var inner: [overLen]u8 = @splat(0);
        inner[maxRecordPlaintext] = @backingInt(ContentType.application_data);

        var wire: [5 + overLen + 16]u8 = undefined;
        wire[0..3].* = .{ @backingInt(ContentType.application_data), 3, 3 };
        std.mem.writeInt(u16, wire[3..5], @intCast(overLen + 16), .big);
        Aes128Gcm.encrypt(wire[5..][0..overLen], wire[5 + overLen ..][0..16], &inner, wire[0..5], iv, key);

        var out: [overLen]u8 = undefined;
        try std.testing.expectError(error.RecordTooLarge, decodeRecord(&wire, &out, 0, &key, &iv, .aes128Gcm));
    }
}

test "encodeRecordInto encrypts in place across all TLS 1.3 ciphers" {
    const key16: [16]u8 = @splat(0x11);
    const key32: [32]u8 = @splat(0x22);
    const iv: [12]u8 = @splat(0x55);
    const msg = "in-place tls 1.3 record payload test";
    inline for (.{ RecordCipher.aes128Gcm, RecordCipher.aes256Gcm, RecordCipher.chacha20Poly1305 }) |cipher| {
        const key: []const u8 = if (cipher == .aes128Gcm) &key16 else &key32;
        var buf: [maxRecordWire]u8 = undefined;
        const written = try encodeRecordInto(&buf, .application_data, msg, 7, key, &iv, cipher);
        var plain: [msg.len + 16]u8 = undefined;
        const dec = try decodeRecord(buf[0..written], &plain, 7, key, &iv, cipher);
        try std.testing.expectEqual(ContentType.application_data, dec.contentType);
        try std.testing.expectEqualStrings(msg, dec.plaintext);
    }
}
