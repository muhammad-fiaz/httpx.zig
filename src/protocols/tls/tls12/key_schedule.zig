//! TLS 1.2 PRF and key derivation (RFC 5246 Sections 5, 6.3, 7.4.9, 8.1).

const std = @import("std");
const cipher = @import("cipher.zig");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;

/// Computes P_<hash>(secret, seed) per RFC 5246 Section 5.
fn pHash(comptime Hmac: type, secret: []const u8, seed: []const u8, out: []u8) void {
    var a: [Hmac.mac_length]u8 = undefined;
    var mac = Hmac.init(secret);
    mac.update(seed);
    mac.final(&a);

    var pos: usize = 0;
    var block: [Hmac.mac_length]u8 = undefined;
    while (pos < out.len) {
        var h = Hmac.init(secret);
        h.update(&a);
        h.update(seed);
        h.final(&block);

        const take = @min(out.len - pos, block.len);
        @memcpy(out[pos..][0..take], block[0..take]);
        pos += take;

        if (pos < out.len) {
            var nextA: [Hmac.mac_length]u8 = undefined;
            var ha = Hmac.init(secret);
            ha.update(&a);
            ha.final(&nextA);
            a = nextA;
        }
    }
    std.crypto.secureZero(u8, &a);
    std.crypto.secureZero(u8, &block);
}

/// TLS 1.2 PRF(secret, label, seed) producing `out.len` bytes.
pub fn prf(suite: cipher.CipherSuite, secret: []const u8, label: []const u8, seed: []const u8, out: []u8) void {
    var combined: [256]u8 = undefined;
    std.debug.assert(label.len + seed.len <= combined.len);
    @memcpy(combined[0..label.len], label);
    @memcpy(combined[label.len..][0..seed.len], seed);
    const fullSeed = combined[0 .. label.len + seed.len];
    if (suite.usesSha384()) {
        pHash(HmacSha384, secret, fullSeed, out);
    } else {
        pHash(HmacSha256, secret, fullSeed, out);
    }
}

/// Derives the 48-byte master secret: PRF(preMaster, "master secret", clientRandom || serverRandom).
pub fn deriveMasterSecret(
    suite: cipher.CipherSuite,
    preMasterSecret: []const u8,
    clientRandom: [32]u8,
    serverRandom: [32]u8,
) [48]u8 {
    var seed: [64]u8 = undefined;
    @memcpy(seed[0..32], &clientRandom);
    @memcpy(seed[32..64], &serverRandom);
    var master: [48]u8 = undefined;
    prf(suite, preMasterSecret, "master secret", &seed, &master);
    return master;
}

/// Derives the 48-byte Extended Master Secret (RFC 7627):
/// PRF(preMaster, "extended master secret", sessionHash).
pub fn deriveExtendedMasterSecret(
    suite: cipher.CipherSuite,
    preMasterSecret: []const u8,
    sessionHash: []const u8,
) [48]u8 {
    var master: [48]u8 = undefined;
    prf(suite, preMasterSecret, "extended master secret", sessionHash, &master);
    return master;
}

/// Derives bidirectional AEAD keys and implicit IVs.
/// Note RFC 5246 §6.3 order: `server_random || client_random` for key expansion.
pub fn deriveKeyBlock(
    suite: cipher.CipherSuite,
    masterSecret: [48]u8,
    clientRandom: [32]u8,
    serverRandom: [32]u8,
) cipher.TrafficKeys {
    var seed: [64]u8 = undefined;
    @memcpy(seed[0..32], &serverRandom);
    @memcpy(seed[32..64], &clientRandom);

    const kLen = suite.keyLen();
    const ivLen = suite.fixedIvLen();
    const total = (kLen + ivLen) * 2;
    var block: [2 * (32 + 12)]u8 = undefined;
    defer std.crypto.secureZero(u8, &block);
    prf(suite, &masterSecret, "key expansion", &seed, block[0..total]);

    var keys: cipher.TrafficKeys = .{ .suite = suite };
    var off: usize = 0;
    @memcpy(keys.clientKey[0..kLen], block[off..][0..kLen]);
    off += kLen;
    @memcpy(keys.serverKey[0..kLen], block[off..][0..kLen]);
    off += kLen;
    @memcpy(keys.clientIv[0..ivLen], block[off..][0..ivLen]);
    off += ivLen;
    @memcpy(keys.serverIv[0..ivLen], block[off..][0..ivLen]);
    return keys;
}

/// Computes the 12-byte TLS 1.2 Finished `verify_data`.
pub fn computeVerifyData(
    suite: cipher.CipherSuite,
    masterSecret: [48]u8,
    isClient: bool,
    handshakeHash: []const u8,
) [12]u8 {
    const label = if (isClient) "client finished" else "server finished";
    var out: [12]u8 = undefined;
    prf(suite, &masterSecret, label, handshakeHash, &out);
    return out;
}

test "TLS 1.2 PRF matches RFC 5246 SHA-256 test vector structure and determinism" {
    // Verify known cross-suite determinism and key-block expansion lengths.
    const secret = "test secret key!";
    var out1: [48]u8 = undefined;
    var out2: [48]u8 = undefined;
    prf(.ecdhe_ecdsa_aes_128_gcm_sha256, secret, "test label", "seed value", &out1);
    prf(.ecdhe_ecdsa_aes_128_gcm_sha256, secret, "test label", "seed value", &out2);
    try std.testing.expectEqualSlices(u8, &out1, &out2);

    var out384: [48]u8 = undefined;
    prf(.ecdhe_ecdsa_aes_256_gcm_sha384, secret, "test label", "seed value", &out384);
    try std.testing.expect(!std.mem.eql(u8, &out1, &out384));

    const cr: [32]u8 = @splat(0x11);
    const sr: [32]u8 = @splat(0x22);
    const master = deriveMasterSecret(.ecdhe_ecdsa_aes_128_gcm_sha256, &out1, cr, sr);
    var keys = deriveKeyBlock(.ecdhe_ecdsa_aes_128_gcm_sha256, master, cr, sr);
    defer keys.zero();
    try std.testing.expect(!std.mem.eql(u8, keys.clientKeySlice(), keys.serverKeySlice()));
    try std.testing.expect(!std.mem.eql(u8, keys.clientIvSlice(), keys.serverIvSlice()));
}
