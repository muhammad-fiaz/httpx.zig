//! Native RSA signing and verification for TLS 1.2 and TLS 1.3.
//!
//! Uses `std.crypto.ff` modular exponentiation for private-key operations and
//! `std.crypto.Certificate.rsa` for public-key verification. Private keys stay
//! in fixed-size stack buffers and are zeroed on `deinit`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const certMod = @import("certificate.zig");
const Rsa = std.crypto.Certificate.rsa;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;
const Modulus = std.crypto.ff.Modulus(4096);

/// Maximum supported RSA modulus size in bytes.
pub const max_modulus_len = 512;
const max_bits = max_modulus_len * 8;

/// Hash algorithm used with RSA signatures.
pub const HashAlg = enum { sha256, sha384, sha512 };

/// Parsed RSA private key. Holds big-endian modulus and private exponent.
pub const PrivateKey = struct {
    n_buf: [max_modulus_len]u8 = @splat(0),
    d_buf: [max_modulus_len]u8 = @splat(0),
    n_len: usize = 0,
    d_len: usize = 0,

    /// Zeroes the private key material.
    pub fn deinit(self: *PrivateKey) void {
        std.crypto.secureZero(u8, &self.n_buf);
        std.crypto.secureZero(u8, &self.d_buf);
        self.* = undefined;
    }

    /// Modulus length in bytes.
    pub fn modulusLen(self: *const PrivateKey) usize {
        return self.n_len;
    }

    /// Big-endian modulus bytes.
    pub fn modulus(self: *const PrivateKey) []const u8 {
        return self.n_buf[max_modulus_len - self.n_len ..];
    }

    fn exponent(self: *const PrivateKey) []const u8 {
        return self.d_buf[max_modulus_len - self.d_len ..];
    }
};

const Tlv = struct { tag: u8, body: []const u8, next: usize };

fn readTlv(buf: []const u8, pos: usize) !Tlv {
    if (pos + 2 > buf.len) return error.InvalidKey;
    const tag = buf[pos];
    var p = pos + 1;
    const first = buf[p];
    p += 1;
    var len: usize = 0;
    if (first & 0x80 == 0) {
        len = first;
    } else {
        const n: usize = first & 0x7f;
        if (n == 0 or n > 4 or p + n > buf.len) return error.InvalidKey;
        for (buf[p..][0..n]) |b| len = (len << 8) | b;
        p += n;
    }
    if (p + len > buf.len) return error.InvalidKey;
    return .{ .tag = tag, .body = buf[p .. p + len], .next = p + len };
}

fn readPositiveInt(der: []const u8, pos: usize) !struct { bytes: []const u8, next: usize } {
    const t = try readTlv(der, pos);
    if (t.tag != 0x02 or t.body.len == 0) return error.InvalidKey;
    var off: usize = 0;
    while (off + 1 < t.body.len and t.body[off] == 0) off += 1;
    return .{ .bytes = t.body[off..], .next = t.next };
}

fn parsePkcs1(der: []const u8, out: *PrivateKey) !void {
    const outer = try readTlv(der, 0);
    if (outer.tag != 0x30 or outer.next != der.len) return error.InvalidKey;
    const seq = outer.body;

    const version = try readPositiveInt(seq, 0);
    const n = try readPositiveInt(seq, version.next);
    const e = try readPositiveInt(seq, n.next);
    const d = try readPositiveInt(seq, e.next);
    if (n.bytes.len < 64 or n.bytes.len > max_modulus_len or d.bytes.len > max_modulus_len) return error.InvalidKey;
    if (n.bytes[n.bytes.len - 1] & 1 == 0) return error.InvalidKey;

    out.n_len = n.bytes.len;
    @memcpy(out.n_buf[max_modulus_len - n.bytes.len ..], n.bytes);
    out.d_len = d.bytes.len;
    @memcpy(out.d_buf[max_modulus_len - d.bytes.len ..], d.bytes);
}

fn parseDerKey(der: []const u8, out: *PrivateKey) !void {
    const outer = try readTlv(der, 0);
    if (outer.tag != 0x30) return error.InvalidKey;
    const seq = outer.body;
    const first = try readTlv(seq, 0);
    if (first.tag != 0x02) return error.InvalidKey;
    const second = try readTlv(seq, first.next);
    if (second.tag == 0x02) {
        // PKCS#1 RSAPrivateKey.
        try parsePkcs1(der, out);
        return;
    }
    if (second.tag != 0x30) return error.InvalidKey;
    const rsaOid = [_]u8{ 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
    if (std.mem.indexOf(u8, second.body, &rsaOid) == null) return error.InvalidKey;
    const third = try readTlv(seq, second.next);
    if (third.tag != 0x04) return error.InvalidKey;
    try parsePkcs1(third.body, out);
}

/// Parses an RSA private key from PEM ("RSA PRIVATE KEY", "PRIVATE KEY")
/// or raw DER (PKCS#1 or PKCS#8).
pub fn parsePrivateKey(allocator: Allocator, input: []const u8) !PrivateKey {
    var key: PrivateKey = .{};
    errdefer std.crypto.secureZero(u8, &key.n_buf);
    if (std.mem.indexOf(u8, input, "-----BEGIN") != null) {
        if (std.mem.indexOf(u8, input, "RSA PRIVATE KEY") != null) {
            const der = certMod.decodePemBlock(allocator, input, "RSA PRIVATE KEY") catch return error.InvalidKey;
            defer allocator.free(der);
            try parseDerKey(der, &key);
            return key;
        }
        if (std.mem.indexOf(u8, input, "PRIVATE KEY") != null) {
            const der = certMod.decodePemBlock(allocator, input, "PRIVATE KEY") catch return error.InvalidKey;
            defer allocator.free(der);
            try parseDerKey(der, &key);
            return key;
        }
        return error.InvalidKey;
    }
    try parseDerKey(input, &key);
    return key;
}

fn privateOp(key: *const PrivateKey, em: []const u8, out: []u8) !void {
    if (em.len != key.n_len or out.len < key.n_len) return error.InvalidKey;
    const mod = Modulus.fromBytes(key.modulus(), .big) catch return error.SignFailed;
    const base = Modulus.Fe.fromBytes(mod, em, .big) catch return error.SignFailed;
    const sig = mod.powWithEncodedExponent(base, key.exponent(), .big) catch return error.SignFailed;
    sig.toBytes(out[0..key.n_len], .big) catch return error.SignFailed;
}

fn pkcs1Prefix(comptime Hash: type) []const u8 {
    return switch (Hash.digest_length) {
        32 => &[_]u8{ 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 },
        48 => &[_]u8{ 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 },
        64 => &[_]u8{ 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 },
        else => unreachable,
    };
}

fn signPkcs1With(comptime Hash: type, key: *const PrivateKey, msg: []const u8, out: *[max_modulus_len]u8) !usize {
    const k = key.n_len;
    const prefix = pkcs1Prefix(Hash);
    const tLen = prefix.len + Hash.digest_length;
    if (k < tLen + 11) return error.SignFailed;
    var em_buf: [max_modulus_len]u8 = undefined;
    const em = em_buf[0..k];
    em[0] = 0x00;
    em[1] = 0x01;
    const psLen = k - tLen - 3;
    @memset(em[2 .. 2 + psLen], 0xff);
    em[2 + psLen] = 0x00;
    @memcpy(em[3 + psLen ..][0..prefix.len], prefix);
    Hash.hash(msg, em[3 + psLen + prefix.len ..][0..Hash.digest_length], .{});
    try privateOp(key, em, out);
    return k;
}

/// Signs `msg` with RSASSA-PKCS1-v1_5 and the selected hash.
pub fn signPkcs1(key: *const PrivateKey, alg: HashAlg, msg: []const u8, out: *[max_modulus_len]u8) !usize {
    return switch (alg) {
        .sha256 => signPkcs1With(Sha256, key, msg, out),
        .sha384 => signPkcs1With(Sha384, key, msg, out),
        .sha512 => signPkcs1With(Sha512, key, msg, out),
    };
}

fn mgf1(comptime Hash: type, out: []u8, seed: []const u8) void {
    var counter: u32 = 0;
    var idx: usize = 0;
    var hash = Hash.init(.{});
    while (idx < out.len) {
        hash = Hash.init(.{});
        hash.update(seed);
        var cb: [4]u8 = undefined;
        std.mem.writeInt(u32, &cb, counter, .big);
        hash.update(&cb);
        var digest: [Hash.digest_length]u8 = undefined;
        hash.final(&digest);
        const take = @min(digest.len, out.len - idx);
        @memcpy(out[idx..][0..take], digest[0..take]);
        idx += take;
        counter +%= 1;
    }
}

fn signPssWith(comptime Hash: type, key: *const PrivateKey, msg: []const u8, salt: []const u8, out: *[max_modulus_len]u8) !usize {
    const k = key.n_len;
    const hLen = Hash.digest_length;
    if (salt.len != hLen or k < hLen + hLen + 2) return error.SignFailed;

    const modBits = (k - 1) * 8 + (8 - @as(usize, @clz(key.n_buf[max_modulus_len - k])));
    const emBits = modBits - 1;
    const emLen = (emBits + 7) / 8;
    if (emLen != k) return error.SignFailed;

    var m_hash: [hLen]u8 = undefined;
    Hash.hash(msg, &m_hash, .{});

    var m_prime: [8 + hLen + hLen]u8 = undefined;
    @memset(m_prime[0..8], 0);
    @memcpy(m_prime[8..][0..hLen], &m_hash);
    @memcpy(m_prime[8 + hLen ..][0..hLen], salt);
    var h: [hLen]u8 = undefined;
    Hash.hash(&m_prime, &h, .{});

    var db_buf: [max_modulus_len]u8 = undefined;
    const db_len = emLen - hLen - 1;
    const db = db_buf[0..db_len];
    const ps_len = db_len - hLen - 1;
    @memset(db[0..ps_len], 0);
    db[ps_len] = 0x01;
    @memcpy(db[ps_len + 1 ..][0..hLen], salt);

    var mask_buf: [max_modulus_len]u8 = undefined;
    const mask = mask_buf[0..db_len];
    mgf1(Hash, mask, &h);
    for (db, mask) |*d, m| d.* ^= m;

    const zero_bits = 8 * emLen - emBits;
    if (zero_bits > 0) db[0] &= @as(u8, 0xff) >> @intCast(zero_bits);

    var em_buf: [max_modulus_len]u8 = undefined;
    const em = em_buf[0..emLen];
    @memcpy(em[0..db_len], db);
    @memcpy(em[db_len..][0..hLen], &h);
    em[emLen - 1] = 0xbc;

    try privateOp(key, em, out);
    return k;
}

/// Signs `msg` with RSASSA-PSS (salt length equals the hash length).
pub fn signPss(key: *const PrivateKey, alg: HashAlg, msg: []const u8, io: std.Io, out: *[max_modulus_len]u8) !usize {
    var salt: [64]u8 = undefined;
    const sLen: usize = switch (alg) {
        .sha256 => 32,
        .sha384 => 48,
        .sha512 => 64,
    };
    io.randomSecure(salt[0..sLen]) catch return error.SignFailed;
    return switch (alg) {
        .sha256 => signPssWith(Sha256, key, msg, salt[0..32], out),
        .sha384 => signPssWith(Sha384, key, msg, salt[0..48], out),
        .sha512 => signPssWith(Sha512, key, msg, salt[0..64], out),
    };
}

const PubKeyParts = struct { modulus: []const u8, exponent: []const u8 };

fn loadPublicKey(leafDer: []const u8) !PubKeyParts {
    const leaf = certMod.X509Certificate.parseDer(leafDer) catch return error.InvalidCertificate;
    switch (leaf.parsed.pub_key_algo) {
        .rsaEncryption, .rsassa_pss => {},
        else => return error.UnsupportedKeyType,
    }
    const parts = Rsa.PublicKey.parseDer(leaf.parsed.pubKey()) catch return error.InvalidCertificate;
    return .{ .modulus = parts.modulus, .exponent = parts.exponent };
}

/// Verifies an RSASSA-PSS signature with the RSA public key in `leafDer`.
pub fn verifyPss(leafDer: []const u8, msg: []const u8, sig: []const u8, alg: HashAlg) !void {
    const comps = try loadPublicKey(leafDer);
    switch (comps.modulus.len) {
        inline 128, 256, 384, 512 => |modulus_len| {
            if (sig.len != modulus_len) return error.InvalidSignature;
            const pk = Rsa.PublicKey.fromBytes(comps.exponent, comps.modulus) catch return error.InvalidSignature;
            const sig_arr: *const [modulus_len]u8 = @ptrCast(sig.ptr);
            switch (alg) {
                .sha256 => Rsa.PSSSignature.verify(modulus_len, sig_arr, msg, pk, Sha256) catch return error.InvalidSignature,
                .sha384 => Rsa.PSSSignature.verify(modulus_len, sig_arr, msg, pk, Sha384) catch return error.InvalidSignature,
                .sha512 => Rsa.PSSSignature.verify(modulus_len, sig_arr, msg, pk, Sha512) catch return error.InvalidSignature,
            }
        },
        else => return error.InvalidSignature,
    }
}

/// Verifies an RSASSA-PKCS1-v1_5 signature with the RSA public key in `leafDer`.
pub fn verifyPkcs1(leafDer: []const u8, msg: []const u8, sig: []const u8, alg: HashAlg) !void {
    const comps = try loadPublicKey(leafDer);
    switch (comps.modulus.len) {
        inline 128, 256, 384, 512 => |modulus_len| {
            if (sig.len != modulus_len) return error.InvalidSignature;
            const pk = Rsa.PublicKey.fromBytes(comps.exponent, comps.modulus) catch return error.InvalidSignature;
            const sig_arr: *const [modulus_len]u8 = @ptrCast(sig.ptr);
            switch (alg) {
                .sha256 => Rsa.PKCS1v1_5Signature.verify(modulus_len, sig_arr, msg, pk, Sha256) catch return error.InvalidSignature,
                .sha384 => Rsa.PKCS1v1_5Signature.verify(modulus_len, sig_arr, msg, pk, Sha384) catch return error.InvalidSignature,
                .sha512 => Rsa.PKCS1v1_5Signature.verify(modulus_len, sig_arr, msg, pk, Sha512) catch return error.InvalidSignature,
            }
        },
        else => return error.InvalidSignature,
    }
}

/// Returns true when the certificate leaf carries an RSA public key.
pub fn certificateHasRsaKey(leafDer: []const u8) bool {
    const leaf = certMod.X509Certificate.parseDer(leafDer) catch return false;
    return switch (leaf.parsed.pub_key_algo) {
        .rsaEncryption, .rsassa_pss => true,
        else => false,
    };
}

test "RSA private key signs and public key verifies PKCS1 and PSS" {
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const certPem = @embedFile("../testdata/localhostRsaCert.pem");
    const keyPem = @embedFile("../testdata/localhostRsaKey.pem");

    var key = try parsePrivateKey(allocator, keyPem);
    defer key.deinit();
    try std.testing.expect(key.modulusLen() == 256 or key.modulusLen() == 384 or key.modulusLen() == 512);

    var leafChain = try certMod.parseCertificateChainPem(allocator, certPem);
    defer leafChain.deinit();
    try std.testing.expect(certificateHasRsaKey(leafChain.certs[0]));

    var sig: [max_modulus_len]u8 = undefined;
    const msg = "httpx native rsa test message";
    const pkLen = try signPkcs1(&key, .sha256, msg, &sig);
    try verifyPkcs1(leafChain.certs[0], msg, sig[0..pkLen], .sha256);
    try std.testing.expectError(error.InvalidSignature, verifyPkcs1(leafChain.certs[0], "wrong", sig[0..pkLen], .sha256));

    const pssLen = try signPss(&key, .sha256, msg, io, &sig);
    try verifyPss(leafChain.certs[0], msg, sig[0..pssLen], .sha256);
    try std.testing.expectError(error.InvalidSignature, verifyPss(leafChain.certs[0], msg, sig[0..pssLen], .sha384));

    const pss384Len = try signPss(&key, .sha384, msg, io, &sig);
    try verifyPss(leafChain.certs[0], msg, sig[0..pss384Len], .sha384);

    const pss512Len = try signPss(&key, .sha512, msg, io, &sig);
    try verifyPss(leafChain.certs[0], msg, sig[0..pss512Len], .sha512);

    const pk512Len = try signPkcs1(&key, .sha512, msg, &sig);
    try verifyPkcs1(leafChain.certs[0], msg, sig[0..pk512Len], .sha512);
}
