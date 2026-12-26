//! Native RSA signing and verification for TLS 1.2 and TLS 1.3.
//!
//! Uses `std.crypto.ff` constant-time Montgomery modular arithmetic for RSA-CRT
//! private-key signing with CSPRNG multiplicative blinding and Bellcore
//! fault-attack verification, plus public-key verification for keys up to 8192
//! bits. Private keys stay in fixed-size stack buffers and are zeroed on `deinit`.

const std = @import("std");
const Allocator = std.mem.Allocator;
const certMod = @import("certificate.zig");
const Rsa = std.crypto.Certificate.rsa;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const Sha512 = std.crypto.hash.sha2.Sha512;
const Modulus = std.crypto.ff.Modulus(8192);
const HalfModulus = std.crypto.ff.Modulus(4096);
const BigUint = std.crypto.ff.Uint(8192);
const HalfUint = std.crypto.ff.Uint(4096);

/// Maximum supported RSA modulus size in bytes (8192 bits).
pub const max_modulus_len = 1024;
const max_prime_len = 512;
const max_pubexp_len = 16;

/// Hash algorithm used with RSA signatures.
pub const HashAlg = enum { sha256, sha384, sha512 };

/// Parsed RSA private key with full PKCS#1 CRT parameters.
pub const PrivateKey = struct {
    n_buf: [max_modulus_len]u8 = @splat(0),
    e_buf: [max_pubexp_len]u8 = @splat(0),
    d_buf: [max_modulus_len]u8 = @splat(0),
    p_buf: [max_prime_len]u8 = @splat(0),
    q_buf: [max_prime_len]u8 = @splat(0),
    dp_buf: [max_prime_len]u8 = @splat(0),
    dq_buf: [max_prime_len]u8 = @splat(0),
    qinv_buf: [max_prime_len]u8 = @splat(0),
    n_len: usize = 0,
    e_len: usize = 0,
    d_len: usize = 0,
    p_len: usize = 0,
    q_len: usize = 0,
    dp_len: usize = 0,
    dq_len: usize = 0,
    qinv_len: usize = 0,
    has_crt: bool = false,

    /// Zeroes all private key material.
    pub fn deinit(self: *PrivateKey) void {
        std.crypto.secureZero(u8, &self.n_buf);
        std.crypto.secureZero(u8, &self.e_buf);
        std.crypto.secureZero(u8, &self.d_buf);
        std.crypto.secureZero(u8, &self.p_buf);
        std.crypto.secureZero(u8, &self.q_buf);
        std.crypto.secureZero(u8, &self.dp_buf);
        std.crypto.secureZero(u8, &self.dq_buf);
        std.crypto.secureZero(u8, &self.qinv_buf);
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

    /// Big-endian public exponent bytes.
    pub fn publicExponent(self: *const PrivateKey) []const u8 {
        return self.e_buf[max_pubexp_len - self.e_len ..];
    }

    fn exponent(self: *const PrivateKey) []const u8 {
        return self.d_buf[max_modulus_len - self.d_len ..];
    }

    fn prime1(self: *const PrivateKey) []const u8 {
        return self.p_buf[max_prime_len - self.p_len ..];
    }

    fn prime2(self: *const PrivateKey) []const u8 {
        return self.q_buf[max_prime_len - self.q_len ..];
    }

    fn exponent1(self: *const PrivateKey) []const u8 {
        return self.dp_buf[max_prime_len - self.dp_len ..];
    }

    fn exponent2(self: *const PrivateKey) []const u8 {
        return self.dq_buf[max_prime_len - self.dq_len ..];
    }

    fn coefficient(self: *const PrivateKey) []const u8 {
        return self.qinv_buf[max_prime_len - self.qinv_len ..];
    }
};

const Tlv = struct { tag: u8, body: []const u8, next: usize };

fn readTlv(buf: []const u8, pos: usize) !Tlv {
    if (pos > buf.len or buf.len - pos < 2) return error.InvalidKey;
    const tag = buf[pos];
    var p = pos + 1;
    const first = buf[p];
    p += 1;
    var len: usize = 0;
    if (first & 0x80 == 0) {
        len = first;
    } else {
        const n: usize = first & 0x7f;
        if (n == 0 or n > 4 or buf.len - p < n) return error.InvalidKey;
        if (buf[p] == 0) return error.InvalidKey;
        for (buf[p..][0..n]) |b| len = (len << 8) | b;
        if (len < 128) return error.InvalidKey;
        p += n;
    }
    if (len > buf.len - p) return error.InvalidKey;
    return .{ .tag = tag, .body = buf[p .. p + len], .next = p + len };
}

fn readPositiveInt(der: []const u8, pos: usize) !struct { bytes: []const u8, next: usize } {
    const t = try readTlv(der, pos);
    if (t.tag != 0x02 or t.body.len == 0) return error.InvalidKey;
    if (t.body[0] & 0x80 != 0) return error.InvalidKey;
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
    if (n.bytes.len < 256 or n.bytes.len > max_modulus_len or d.bytes.len > max_modulus_len) return error.InvalidKey;
    if (e.bytes.len == 0 or e.bytes.len > max_pubexp_len) return error.InvalidKey;
    if (n.bytes[n.bytes.len - 1] & 1 == 0) return error.InvalidKey;

    out.n_len = n.bytes.len;
    @memcpy(out.n_buf[max_modulus_len - n.bytes.len ..], n.bytes);
    out.e_len = e.bytes.len;
    @memcpy(out.e_buf[max_pubexp_len - e.bytes.len ..], e.bytes);
    out.d_len = d.bytes.len;
    @memcpy(out.d_buf[max_modulus_len - d.bytes.len ..], d.bytes);

    // Parse CRT parameters (p, q, dp, dq, qinv) when present in PKCS#1.
    if (d.next < seq.len) {
        const p = readPositiveInt(seq, d.next) catch return;
        const q = readPositiveInt(seq, p.next) catch return;
        const dp = readPositiveInt(seq, q.next) catch return;
        const dq = readPositiveInt(seq, dp.next) catch return;
        const qinv = readPositiveInt(seq, dq.next) catch return;
        if (p.bytes.len > 0 and p.bytes.len <= max_prime_len and
            q.bytes.len > 0 and q.bytes.len <= max_prime_len and
            dp.bytes.len > 0 and dp.bytes.len <= max_prime_len and
            dq.bytes.len > 0 and dq.bytes.len <= max_prime_len and
            qinv.bytes.len > 0 and qinv.bytes.len <= max_prime_len and
            (p.bytes[p.bytes.len - 1] & 1) == 1 and
            (q.bytes[q.bytes.len - 1] & 1) == 1)
        {
            out.p_len = p.bytes.len;
            @memcpy(out.p_buf[max_prime_len - p.bytes.len ..], p.bytes);
            out.q_len = q.bytes.len;
            @memcpy(out.q_buf[max_prime_len - q.bytes.len ..], q.bytes);
            out.dp_len = dp.bytes.len;
            @memcpy(out.dp_buf[max_prime_len - dp.bytes.len ..], dp.bytes);
            out.dq_len = dq.bytes.len;
            @memcpy(out.dq_buf[max_prime_len - dq.bytes.len ..], dq.bytes);
            out.qinv_len = qinv.bytes.len;
            @memcpy(out.qinv_buf[max_prime_len - qinv.bytes.len ..], qinv.bytes);
            out.has_crt = true;
        }
    }
}

fn parseDerKey(der: []const u8, out: *PrivateKey) !void {
    const outer = try readTlv(der, 0);
    if (outer.tag != 0x30 or outer.next != der.len) return error.InvalidKey;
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
    const algOid = try readTlv(second.body, 0);
    const rsaOidBytes = [_]u8{ 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01 };
    if (algOid.tag != 0x06 or !std.mem.eql(u8, algOid.body, &rsaOidBytes)) return error.InvalidKey;
    const third = try readTlv(seq, second.next);
    if (third.tag != 0x04) return error.InvalidKey;
    try parsePkcs1(third.body, out);
}

/// Parses an RSA private key from PEM ("RSA PRIVATE KEY", "PRIVATE KEY")
/// or raw DER (PKCS#1 or PKCS#8).
pub fn parsePrivateKey(allocator: Allocator, input: []const u8) !PrivateKey {
    var key: PrivateKey = .{};
    errdefer key.deinit();
    if (std.mem.indexOf(u8, input, "-----BEGIN") != null) {
        if (std.mem.indexOf(u8, input, "RSA PRIVATE KEY") != null) {
            const der = certMod.decodePemBlock(allocator, input, "RSA PRIVATE KEY") catch return error.InvalidKey;
            defer {
                std.crypto.secureZero(u8, der);
                allocator.free(der);
            }
            try parseDerKey(der, &key);
            return key;
        }
        if (std.mem.indexOf(u8, input, "PRIVATE KEY") != null) {
            const der = certMod.decodePemBlock(allocator, input, "PRIVATE KEY") catch return error.InvalidKey;
            defer {
                std.crypto.secureZero(u8, der);
                allocator.free(der);
            }
            try parseDerKey(der, &key);
            return key;
        }
        return error.InvalidKey;
    }
    try parseDerKey(input, &key);
    return key;
}

/// Computes `prime - 2` in big-endian bytes for Fermat modular inversion (`r^(p-2) mod p`).
fn primeMinusTwo(prime: []const u8, out: *[max_prime_len]u8) ![]const u8 {
    if (prime.len == 0 or prime.len > max_prime_len) return error.SignFailed;
    @memcpy(out[0..prime.len], prime);
    var borrow: u16 = 2;
    var i: usize = prime.len;
    while (i > 0) {
        i -= 1;
        const cur: i32 = @as(i32, out[i]) - @as(i32, borrow);
        if (cur < 0) {
            out[i] = @intCast(cur + 256);
            borrow = 1;
        } else {
            out[i] = @intCast(cur);
            borrow = 0;
            break;
        }
    }
    if (borrow != 0) return error.SignFailed;
    return out[0..prime.len];
}

/// Blinded constant-time modular exponentiation modulo prime `prime` using
/// CSPRNG multiplicative blinding `r` and Fermat inverse `r^(prime-2) mod prime`.
fn blindedCrtPow(
    mod_prime: HalfModulus,
    prime_bytes: []const u8,
    exp_bytes: []const u8,
    pub_exp: []const u8,
    msg_fe: HalfModulus.Fe,
    io: std.Io,
) !HalfModulus.Fe {
    var r_bytes: [max_prime_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &r_bytes);
    var r_fe: HalfModulus.Fe = mod_prime.one();
    var attempts: usize = 0;
    while (attempts < 16) : (attempts += 1) {
        io.randomSecure(r_bytes[0..prime_bytes.len]) catch return error.SignFailed;
        const r_uint = HalfUint.fromBytes(r_bytes[0..prime_bytes.len], .big) catch continue;
        const cand = mod_prime.reduce(r_uint);
        if (!cand.isZero() and !HalfModulus.Fe.eql(cand, mod_prime.one())) {
            r_fe = cand;
            break;
        }
    } else return error.SignFailed;

    var pm2_buf: [max_prime_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &pm2_buf);
    const pm2 = try primeMinusTwo(prime_bytes, &pm2_buf);

    const r_inv = mod_prime.powWithEncodedExponent(r_fe, pm2, .big) catch return error.SignFailed;
    const blind = mod_prime.powWithEncodedPublicExponent(r_fe, pub_exp, .big) catch return error.SignFailed;
    const blinded_msg = mod_prime.mul(msg_fe, blind);
    const blinded_sig = mod_prime.powWithEncodedExponent(blinded_msg, exp_bytes, .big) catch return error.SignFailed;
    return mod_prime.mul(blinded_sig, r_inv);
}

fn privateOp(key: *const PrivateKey, em: []const u8, io: std.Io, out: []u8) !void {
    if (em.len != key.n_len or out.len < key.n_len) return error.InvalidKey;
    const mod_n = Modulus.fromBytes(key.modulus(), .big) catch return error.SignFailed;
    const em_fe = Modulus.Fe.fromBytes(mod_n, em, .big) catch return error.SignFailed;

    var sig_fe: Modulus.Fe = undefined;
    if (key.has_crt) {
        const mod_p = HalfModulus.fromBytes(key.prime1(), .big) catch return error.SignFailed;
        const mod_q = HalfModulus.fromBytes(key.prime2(), .big) catch return error.SignFailed;
        const em_uint = BigUint.fromBytes(em, .big) catch return error.SignFailed;

        const mp = mod_p.reduce(em_uint);
        const mq = mod_q.reduce(em_uint);

        const sp = try blindedCrtPow(mod_p, key.prime1(), key.exponent1(), key.publicExponent(), mp, io);
        const sq = try blindedCrtPow(mod_q, key.prime2(), key.exponent2(), key.publicExponent(), mq, io);

        var sq_bytes: [max_prime_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &sq_bytes);
        sq.toBytes(sq_bytes[0..key.q_len], .big) catch return error.SignFailed;
        const sq_uint = HalfUint.fromBytes(sq_bytes[0..key.q_len], .big) catch return error.SignFailed;
        const sq_mod_p = mod_p.reduce(sq_uint);

        const diff = mod_p.sub(sp, sq_mod_p);
        const qinv_fe = HalfModulus.Fe.fromBytes(mod_p, key.coefficient(), .big) catch return error.SignFailed;
        const h = mod_p.mul(qinv_fe, diff);

        var h_bytes: [max_prime_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &h_bytes);
        h.toBytes(h_bytes[0..key.p_len], .big) catch return error.SignFailed;

        // Garner recombination: s = sq + h * q (guaranteed < n).
        const sq_n = Modulus.Fe.fromBytes(mod_n, sq_bytes[0..key.q_len], .big) catch return error.SignFailed;
        const h_n = Modulus.Fe.fromBytes(mod_n, h_bytes[0..key.p_len], .big) catch return error.SignFailed;
        const q_n = Modulus.Fe.fromBytes(mod_n, key.prime2(), .big) catch return error.SignFailed;
        sig_fe = mod_n.add(sq_n, mod_n.mul(h_n, q_n));
    } else {
        sig_fe = mod_n.powWithEncodedExponent(em_fe, key.exponent(), .big) catch return error.SignFailed;
    }

    // Bellcore fault-attack check: verify s^e == em (mod n) before returning.
    const verified = mod_n.powWithEncodedPublicExponent(sig_fe, key.publicExponent(), .big) catch return error.SignFailed;
    if (!Modulus.Fe.eql(verified, em_fe)) return error.SignFailed;

    sig_fe.toBytes(out[0..key.n_len], .big) catch return error.SignFailed;
}

fn pkcs1Prefix(comptime Hash: type) []const u8 {
    return switch (Hash.digest_length) {
        32 => &[_]u8{ 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 },
        48 => &[_]u8{ 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 },
        64 => &[_]u8{ 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 },
        else => unreachable,
    };
}

fn signPkcs1With(comptime Hash: type, key: *const PrivateKey, msg: []const u8, io: std.Io, out: *[max_modulus_len]u8) !usize {
    const k = key.n_len;
    const prefix = pkcs1Prefix(Hash);
    const tLen = prefix.len + Hash.digest_length;
    if (k < tLen + 11) return error.SignFailed;
    var em_buf: [max_modulus_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &em_buf);
    const em = em_buf[0..k];
    em[0] = 0x00;
    em[1] = 0x01;
    const psLen = k - tLen - 3;
    @memset(em[2 .. 2 + psLen], 0xff);
    em[2 + psLen] = 0x00;
    @memcpy(em[3 + psLen ..][0..prefix.len], prefix);
    Hash.hash(msg, em[3 + psLen + prefix.len ..][0..Hash.digest_length], .{});
    try privateOp(key, em, io, out);
    return k;
}

/// Signs `msg` with RSASSA-PKCS1-v1_5 and the selected hash using blinded RSA-CRT.
pub fn signPkcs1(key: *const PrivateKey, alg: HashAlg, msg: []const u8, io: std.Io, out: *[max_modulus_len]u8) !usize {
    return switch (alg) {
        .sha256 => signPkcs1With(Sha256, key, msg, io, out),
        .sha384 => signPkcs1With(Sha384, key, msg, io, out),
        .sha512 => signPkcs1With(Sha512, key, msg, io, out),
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

fn signPssWith(comptime Hash: type, key: *const PrivateKey, msg: []const u8, salt: []const u8, io: std.Io, out: *[max_modulus_len]u8) !usize {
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
    defer std.crypto.secureZero(u8, &m_prime);
    @memset(m_prime[0..8], 0);
    @memcpy(m_prime[8..][0..hLen], &m_hash);
    @memcpy(m_prime[8 + hLen ..][0..hLen], salt);
    var h: [hLen]u8 = undefined;
    Hash.hash(&m_prime, &h, .{});

    var db_buf: [max_modulus_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &db_buf);
    const db_len = emLen - hLen - 1;
    const db = db_buf[0..db_len];
    const ps_len = db_len - hLen - 1;
    @memset(db[0..ps_len], 0);
    db[ps_len] = 0x01;
    @memcpy(db[ps_len + 1 ..][0..hLen], salt);

    var mask_buf: [max_modulus_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &mask_buf);
    const mask = mask_buf[0..db_len];
    mgf1(Hash, mask, &h);
    for (db, mask) |*d, m| d.* ^= m;

    const zero_bits = 8 * emLen - emBits;
    if (zero_bits > 0) db[0] &= @as(u8, 0xff) >> @intCast(zero_bits);

    var em_buf: [max_modulus_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &em_buf);
    const em = em_buf[0..emLen];
    @memcpy(em[0..db_len], db);
    @memcpy(em[db_len..][0..hLen], &h);
    em[emLen - 1] = 0xbc;

    try privateOp(key, em, io, out);
    return k;
}

/// Signs `msg` with RSASSA-PSS (salt length equals the hash length) using blinded RSA-CRT.
pub fn signPss(key: *const PrivateKey, alg: HashAlg, msg: []const u8, io: std.Io, out: *[max_modulus_len]u8) !usize {
    var salt: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &salt);
    const sLen: usize = switch (alg) {
        .sha256 => 32,
        .sha384 => 48,
        .sha512 => 64,
    };
    io.randomSecure(salt[0..sLen]) catch return error.SignFailed;
    return switch (alg) {
        .sha256 => signPssWith(Sha256, key, msg, salt[0..32], io, out),
        .sha384 => signPssWith(Sha384, key, msg, salt[0..48], io, out),
        .sha512 => signPssWith(Sha512, key, msg, salt[0..64], io, out),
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

fn verifyPssLarge(comptime Hash: type, modulus: []const u8, exp: []const u8, msg: []const u8, sig: []const u8) !void {
    const k = modulus.len;
    const hLen = Hash.digest_length;
    if (k < hLen + hLen + 2 or k > max_modulus_len or sig.len != k or modulus[0] == 0) return error.InvalidSignature;
    const mod_n = Modulus.fromBytes(modulus, .big) catch return error.InvalidSignature;
    const s_fe = Modulus.Fe.fromBytes(mod_n, sig, .big) catch return error.InvalidSignature;
    const em_fe = mod_n.powWithEncodedPublicExponent(s_fe, exp, .big) catch return error.InvalidSignature;
    var em_buf: [max_modulus_len]u8 = undefined;
    em_fe.toBytes(em_buf[0..k], .big) catch return error.InvalidSignature;
    const em = em_buf[0..k];
    if (em[k - 1] != 0xbc) return error.InvalidSignature;
    const modBits = (k - 1) * 8 + (8 - @as(usize, @clz(modulus[0])));
    const emBits = modBits - 1;
    const zero_bits = 8 * k - emBits;
    if (zero_bits > 0 and (em[0] >> @intCast(8 - zero_bits)) != 0) return error.InvalidSignature;
    const db_len = k - hLen - 1;
    const h = em[db_len..][0..hLen];
    var db_buf: [max_modulus_len]u8 = undefined;
    const db = db_buf[0..db_len];
    @memcpy(db, em[0..db_len]);
    var mask_buf: [max_modulus_len]u8 = undefined;
    const mask = mask_buf[0..db_len];
    mgf1(Hash, mask, h);
    for (db, mask) |*d, m| d.* ^= m;
    if (zero_bits > 0) db[0] &= @as(u8, 0xff) >> @intCast(zero_bits);
    const ps_len = db_len - hLen - 1;
    for (db[0..ps_len]) |b| if (b != 0) return error.InvalidSignature;
    if (db[ps_len] != 0x01) return error.InvalidSignature;
    const salt = db[ps_len + 1 ..][0..hLen];
    var m_hash: [hLen]u8 = undefined;
    Hash.hash(msg, &m_hash, .{});
    var m_prime: [8 + hLen + hLen]u8 = undefined;
    @memset(m_prime[0..8], 0);
    @memcpy(m_prime[8..][0..hLen], &m_hash);
    @memcpy(m_prime[8 + hLen ..][0..hLen], salt);
    var h_expected: [hLen]u8 = undefined;
    Hash.hash(&m_prime, &h_expected, .{});
    if (!std.crypto.timing_safe.eql([hLen]u8, h[0..hLen].*, h_expected)) return error.InvalidSignature;
}

fn verifyPkcs1Large(comptime Hash: type, modulus: []const u8, exp: []const u8, msg: []const u8, sig: []const u8) !void {
    const k = modulus.len;
    const prefix = pkcs1Prefix(Hash);
    const tLen = prefix.len + Hash.digest_length;
    if (k < tLen + 11 or k > max_modulus_len or sig.len != k) return error.InvalidSignature;
    const mod_n = Modulus.fromBytes(modulus, .big) catch return error.InvalidSignature;
    const s_fe = Modulus.Fe.fromBytes(mod_n, sig, .big) catch return error.InvalidSignature;
    const em_fe = mod_n.powWithEncodedPublicExponent(s_fe, exp, .big) catch return error.InvalidSignature;
    var em_buf: [max_modulus_len]u8 = undefined;
    em_fe.toBytes(em_buf[0..k], .big) catch return error.InvalidSignature;
    var expected_buf: [max_modulus_len]u8 = undefined;
    const expected = expected_buf[0..k];
    expected[0] = 0x00;
    expected[1] = 0x01;
    const psLen = k - tLen - 3;
    @memset(expected[2 .. 2 + psLen], 0xff);
    expected[2 + psLen] = 0x00;
    @memcpy(expected[3 + psLen ..][0..prefix.len], prefix);
    Hash.hash(msg, expected[3 + psLen + prefix.len ..][0..Hash.digest_length], .{});
    var diff: u8 = 0;
    for (em_buf[0..k], expected) |a, b| diff |= a ^ b;
    if (diff != 0) return error.InvalidSignature;
}

/// Verifies an RSASSA-PSS signature with the RSA public key in `leafDer` (up to 8192-bit).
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
        else => switch (alg) {
            .sha256 => try verifyPssLarge(Sha256, comps.modulus, comps.exponent, msg, sig),
            .sha384 => try verifyPssLarge(Sha384, comps.modulus, comps.exponent, msg, sig),
            .sha512 => try verifyPssLarge(Sha512, comps.modulus, comps.exponent, msg, sig),
        },
    }
}

/// Verifies an RSASSA-PKCS1-v1_5 signature with the RSA public key in `leafDer` (up to 8192-bit).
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
        else => switch (alg) {
            .sha256 => try verifyPkcs1Large(Sha256, comps.modulus, comps.exponent, msg, sig),
            .sha384 => try verifyPkcs1Large(Sha384, comps.modulus, comps.exponent, msg, sig),
            .sha512 => try verifyPkcs1Large(Sha512, comps.modulus, comps.exponent, msg, sig),
        },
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

test "RSA private key signs with blinded CRT and public key verifies PKCS1 and PSS" {
    const allocator = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const certPem = @embedFile("../testdata/localhostRsaCert.pem");
    const keyPem = @embedFile("../testdata/localhostRsaKey.pem");

    var key = try parsePrivateKey(allocator, keyPem);
    defer key.deinit();
    try std.testing.expect(key.has_crt);
    try std.testing.expect(key.modulusLen() == 256 or key.modulusLen() == 384 or key.modulusLen() == 512);

    var leafChain = try certMod.parseCertificateChainPem(allocator, certPem);
    defer leafChain.deinit();
    try std.testing.expect(certificateHasRsaKey(leafChain.certs[0]));

    var sig: [max_modulus_len]u8 = undefined;
    const msg = "httpx native rsa test message";
    const pkLen = try signPkcs1(&key, .sha256, msg, io, &sig);
    try verifyPkcs1(leafChain.certs[0], msg, sig[0..pkLen], .sha256);
    try std.testing.expectError(error.InvalidSignature, verifyPkcs1(leafChain.certs[0], "wrong", sig[0..pkLen], .sha256));

    const pssLen = try signPss(&key, .sha256, msg, io, &sig);
    try verifyPss(leafChain.certs[0], msg, sig[0..pssLen], .sha256);
    try std.testing.expectError(error.InvalidSignature, verifyPss(leafChain.certs[0], msg, sig[0..pssLen], .sha384));

    const pss384Len = try signPss(&key, .sha384, msg, io, &sig);
    try verifyPss(leafChain.certs[0], msg, sig[0..pss384Len], .sha384);

    const pss512Len = try signPss(&key, .sha512, msg, io, &sig);
    try verifyPss(leafChain.certs[0], msg, sig[0..pss512Len], .sha512);

    const pk512Len = try signPkcs1(&key, .sha512, msg, io, &sig);
    try verifyPkcs1(leafChain.certs[0], msg, sig[0..pk512Len], .sha512);
}

test "RSA rejects negative integer and trailing DER bytes" {
    var key: PrivateKey = .{};
    // Negative INTEGER (-1).
    const negInt = [_]u8{ 0x02, 0x01, 0xff };
    try std.testing.expectError(error.InvalidKey, readPositiveInt(&negInt, 0));
    // Trailing garbage after valid SEQUENCE.
    const trailing = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x00, 0x00 };
    try std.testing.expectError(error.InvalidKey, parseDerKey(&trailing, &key));
}
