//! RFC 7292: PKCS #12 Personal Information Exchange Syntax (PFX/P12).
//!
//! Provides native ASN.1 DER parsing and extraction of X.509 certificate
//! chains and private keys from PKCS#12 containers, with integrity validation,
//! bounds checking, and secure memory zeroization of private key material.
//!
//! References:
//!   - RFC 7292: PKCS #12: Personal Information Exchange Syntax v1.1
//!   - RFC 5958: Asymmetric Key Packages (PKCS #8)
//!   - RFC 5280: Internet X.509 Public Key Infrastructure Certificate

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const OID_DATA = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 }; // 1.2.840.113549.1.7.1
pub const OID_KEY_BAG = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x01 }; // 1.2.840.113549.1.12.10.1.1
pub const OID_PKCS8_SHROUDED_KEY_BAG = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x02 }; // 1.2.840.113549.1.12.10.1.2
pub const OID_CERT_BAG = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x03 }; // 1.2.840.113549.1.12.10.1.3
pub const OID_X509_CERT = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01 }; // 1.2.840.113549.1.9.22.1
pub const OID_ENCRYPTED_DATA = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06 }; // 1.2.840.113549.1.7.6
const OID_SHA1 = [_]u8{ 0x2B, 0x0E, 0x03, 0x02, 0x1A }; // 1.3.14.3.2.26
const OID_SHA256 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 }; // 2.16.840.1.101.3.4.2.1
const OID_SHA384 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02 }; // 2.16.840.1.101.3.4.2.2
const OID_SHA512 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 }; // 2.16.840.1.101.3.4.2.3
const maxCerts: usize = 64;
const maxMacIterations: u32 = 10_000_000;

/// PKCS#12 errors.
pub const Pkcs12Error = error{
    InvalidDer,
    UnsupportedVersion,
    UnexpectedTag,
    MalformedLength,
    MacVerificationFailed,
    UnsupportedAlgorithm,
    CorruptedContainer,
    OutOfMemory,
};

/// Credentials extracted from a PKCS#12 archive.
pub const ExtractedCredentials = struct {
    certificates: [][]u8,
    privateKeyDer: ?[]u8 = null,
    allocator: Allocator,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ExtractedCredentials) void {
        for (self.certificates) |cert| {
            self.allocator.free(cert);
        }
        self.allocator.free(self.certificates);
        if (self.privateKeyDer) |k| {
            std.crypto.secureZero(u8, k);
            self.allocator.free(k);
            self.privateKeyDer = null;
        }
    }
};

fn readTagLenIn(der: []const u8, pos: *usize, end: usize) Pkcs12Error!struct { tag: u8, len: usize } {
    if (pos.* >= end or end > der.len) return Pkcs12Error.InvalidDer;
    const tag = der[pos.*];
    pos.* += 1;
    if (pos.* >= end) return Pkcs12Error.InvalidDer;

    const b = der[pos.*];
    pos.* += 1;

    var len: usize = 0;
    if (b & 0x80 == 0) {
        len = b;
    } else {
        const numBytes = b & 0x7F;
        if (numBytes == 0 or numBytes > 4) return Pkcs12Error.MalformedLength;
        if (end - pos.* < numBytes) return Pkcs12Error.InvalidDer;
        if (der[pos.*] == 0) return Pkcs12Error.MalformedLength;
        for (0..numBytes) |_| {
            len = (len << 8) | der[pos.*];
            pos.* += 1;
        }
        if (len < 128) return Pkcs12Error.MalformedLength;
    }

    if (len > end - pos.*) return Pkcs12Error.InvalidDer;
    return .{ .tag = tag, .len = len };
}

/// RFC 7292 Appendix B.2 PKCS#12 KDF (id = 3 for MAC key) over a BMPString password.
fn pkcs12Kdf(comptime Hash: type, allocator: Allocator, password: []const u8, salt: []const u8, iterations: u32, id: u8, out: []u8) Pkcs12Error!void {
    const v = Hash.block_length;
    const u = Hash.digest_length;

    var passBmp = std.ArrayList(u8).empty;
    defer {
        std.crypto.secureZero(u8, passBmp.items);
        passBmp.deinit(allocator);
    }
    var view = std.unicode.Utf8View.init(password) catch return Pkcs12Error.CorruptedContainer;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp > 0xFFFF) return Pkcs12Error.UnsupportedAlgorithm;
        try passBmp.append(allocator, @intCast((cp >> 8) & 0xFF));
        try passBmp.append(allocator, @intCast(cp & 0xFF));
    }
    try passBmp.append(allocator, 0);
    try passBmp.append(allocator, 0);

    var d: [v]u8 = @splat(id);
    const sLen = if (salt.len == 0) 0 else ((salt.len + v - 1) / v) * v;
    const pLen = ((passBmp.items.len + v - 1) / v) * v;
    const iBuf = try allocator.alloc(u8, sLen + pLen);
    defer {
        std.crypto.secureZero(u8, iBuf);
        allocator.free(iBuf);
    }
    if (salt.len > 0) {
        for (0..sLen) |idx| iBuf[idx] = salt[idx % salt.len];
    }
    for (0..pLen) |idx| iBuf[sLen + idx] = passBmp.items[idx % passBmp.items.len];

    var outPos: usize = 0;
    var a: [u]u8 = undefined;
    defer std.crypto.secureZero(u8, &a);
    var b: [v]u8 = undefined;
    defer std.crypto.secureZero(u8, &b);

    while (outPos < out.len) {
        var h = Hash.init(.{});
        h.update(&d);
        h.update(iBuf);
        h.final(&a);

        var r: u32 = 1;
        while (r < iterations) : (r += 1) {
            var hr = Hash.init(.{});
            hr.update(&a);
            hr.final(&a);
        }

        const take = @min(u, out.len - outPos);
        @memcpy(out[outPos..][0..take], a[0..take]);
        outPos += take;
        if (outPos >= out.len) break;

        for (0..v) |idx| b[idx] = a[idx % u];
        var off: usize = 0;
        while (off < iBuf.len) : (off += v) {
            var carry: u16 = 1;
            var j: usize = v;
            while (j > 0) {
                j -= 1;
                const sum: u16 = @as(u16, iBuf[off + j]) + @as(u16, b[j]) + carry;
                iBuf[off + j] = @truncate(sum);
                carry = sum >> 8;
            }
        }
    }
}

fn verifyMacWith(comptime Hash: type, allocator: Allocator, safeBytes: []const u8, password: []const u8, salt: []const u8, iterations: u32, expectedDigest: []const u8) Pkcs12Error!void {
    if (expectedDigest.len != Hash.digest_length) return Pkcs12Error.MacVerificationFailed;
    var macKey: [Hash.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &macKey);
    try pkcs12Kdf(Hash, allocator, password, salt, iterations, 3, &macKey);

    const Hmac = std.crypto.auth.hmac.Hmac(Hash);
    var computed: [Hash.digest_length]u8 = undefined;
    Hmac.create(&computed, safeBytes, &macKey);
    if (!std.crypto.timing_safe.eql([Hash.digest_length]u8, computed, expectedDigest[0..Hash.digest_length].*)) {
        return Pkcs12Error.MacVerificationFailed;
    }
}

fn verifyMacData(allocator: Allocator, pfxDer: []const u8, pos: *usize, pfxEnd: usize, safeBytes: []const u8, password: []const u8) Pkcs12Error!void {
    const macSeq = try readTagLenIn(pfxDer, pos, pfxEnd);
    if (macSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const macEnd = pos.* + macSeq.len;

    const diSeq = try readTagLenIn(pfxDer, pos, macEnd);
    if (diSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const diEnd = pos.* + diSeq.len;

    const algSeq = try readTagLenIn(pfxDer, pos, diEnd);
    if (algSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const algEnd = pos.* + algSeq.len;
    const algOidTl = try readTagLenIn(pfxDer, pos, algEnd);
    if (algOidTl.tag != 0x06) return Pkcs12Error.UnexpectedTag;
    const algOid = pfxDer[pos.* .. pos.* + algOidTl.len];
    pos.* = algEnd;

    const digTl = try readTagLenIn(pfxDer, pos, diEnd);
    if (digTl.tag != 0x04) return Pkcs12Error.UnexpectedTag;
    const expectedDigest = pfxDer[pos.* .. pos.* + digTl.len];
    pos.* = diEnd;

    const saltTl = try readTagLenIn(pfxDer, pos, macEnd);
    if (saltTl.tag != 0x04) return Pkcs12Error.UnexpectedTag;
    const salt = pfxDer[pos.* .. pos.* + saltTl.len];
    pos.* += saltTl.len;

    var iterations: u32 = 1;
    if (pos.* < macEnd) {
        const itTl = try readTagLenIn(pfxDer, pos, macEnd);
        if (itTl.tag != 0x02 or itTl.len == 0 or itTl.len > 4) return Pkcs12Error.InvalidDer;
        if (pfxDer[pos.*] & 0x80 != 0) return Pkcs12Error.InvalidDer;
        iterations = 0;
        for (pfxDer[pos.* .. pos.* + itTl.len]) |b| iterations = (iterations << 8) | b;
        if (iterations == 0 or iterations > maxMacIterations) return Pkcs12Error.MalformedLength;
        pos.* += itTl.len;
    }
    if (pos.* != macEnd) return Pkcs12Error.InvalidDer;

    if (std.mem.eql(u8, algOid, &OID_SHA256)) {
        try verifyMacWith(std.crypto.hash.sha2.Sha256, allocator, safeBytes, password, salt, iterations, expectedDigest);
    } else if (std.mem.eql(u8, algOid, &OID_SHA384)) {
        try verifyMacWith(std.crypto.hash.sha2.Sha384, allocator, safeBytes, password, salt, iterations, expectedDigest);
    } else if (std.mem.eql(u8, algOid, &OID_SHA512)) {
        try verifyMacWith(std.crypto.hash.sha2.Sha512, allocator, safeBytes, password, salt, iterations, expectedDigest);
    } else if (std.mem.eql(u8, algOid, &OID_SHA1)) {
        try verifyMacWith(std.crypto.hash.Sha1, allocator, safeBytes, password, salt, iterations, expectedDigest);
    } else {
        return Pkcs12Error.UnsupportedAlgorithm;
    }
}

/// Parses a PKCS#12 (PFX) container DER and extracts contained X.509 certificates and unencrypted keys.
/// Verifies `macData` with `password` when present. Encrypted content (`OID_ENCRYPTED_DATA`)
/// and shrouded private key bags (`OID_PKCS8_SHROUDED_KEY_BAG`) return `UnsupportedAlgorithm`.
pub fn parsePkcs12(allocator: Allocator, pfxDer: []const u8, password: []const u8) Pkcs12Error!ExtractedCredentials {
    var pos: usize = 0;

    // Top-level PFX SEQUENCE
    const pfxSeq = try readTagLenIn(pfxDer, &pos, pfxDer.len);
    if (pfxSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const pfxEnd = pos + pfxSeq.len;
    if (pfxEnd != pfxDer.len) return Pkcs12Error.InvalidDer;

    // version INTEGER (must be v3)
    const verTl = try readTagLenIn(pfxDer, &pos, pfxEnd);
    if (verTl.tag != 0x02 or verTl.len != 1) return Pkcs12Error.InvalidDer;
    const version = pfxDer[pos];
    pos += 1;
    if (version != 3) return Pkcs12Error.UnsupportedVersion;

    // authSafe ContentInfo SEQUENCE
    const authSafeSeq = try readTagLenIn(pfxDer, &pos, pfxEnd);
    if (authSafeSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const authSafeEnd = pos + authSafeSeq.len;

    // contentType OBJECT IDENTIFIER
    const ctTl = try readTagLenIn(pfxDer, &pos, authSafeEnd);
    if (ctTl.tag != 0x06) return Pkcs12Error.UnexpectedTag;
    const ctOid = pfxDer[pos .. pos + ctTl.len];
    pos += ctTl.len;
    if (!std.mem.eql(u8, ctOid, &OID_DATA)) return Pkcs12Error.UnsupportedAlgorithm;

    // content [0] EXPLICIT OCTET STRING
    const cTl = try readTagLenIn(pfxDer, &pos, authSafeEnd);
    if (cTl.tag != 0xA0) return Pkcs12Error.UnexpectedTag;
    const cEnd = pos + cTl.len;

    const osTl = try readTagLenIn(pfxDer, &pos, cEnd);
    if (osTl.tag != 0x04) return Pkcs12Error.UnexpectedTag;
    const safeBytes = pfxDer[pos .. pos + osTl.len];
    pos = authSafeEnd;

    // Verify optional macData before extracting bags.
    if (pos < pfxEnd) {
        try verifyMacData(allocator, pfxDer, &pos, pfxEnd, safeBytes, password);
        if (pos != pfxEnd) return Pkcs12Error.InvalidDer;
    } else if (password.len > 0) {
        return Pkcs12Error.MacVerificationFailed;
    }

    // Parse AuthenticatedSafe SEQUENCE OF ContentInfo
    var certList = std.ArrayList([]u8).empty;
    errdefer {
        for (certList.items) |c| allocator.free(c);
        certList.deinit(allocator);
    }
    var privKey: ?[]u8 = null;
    errdefer if (privKey) |k| {
        std.crypto.secureZero(u8, k);
        allocator.free(k);
    };

    var sPos: usize = 0;
    const safeSeq = try readTagLenIn(safeBytes, &sPos, safeBytes.len);
    if (safeSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const safeEnd = sPos + safeSeq.len;
    if (safeEnd != safeBytes.len) return Pkcs12Error.InvalidDer;

    while (sPos < safeEnd) {
        const bagCiSeq = try readTagLenIn(safeBytes, &sPos, safeEnd);
        if (bagCiSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
        const bagCiEnd = sPos + bagCiSeq.len;

        // contentType
        const bagCtTl = try readTagLenIn(safeBytes, &sPos, bagCiEnd);
        if (bagCtTl.tag != 0x06) return Pkcs12Error.UnexpectedTag;
        const bagCtOid = safeBytes[sPos .. sPos + bagCtTl.len];
        sPos += bagCtTl.len;

        if (std.mem.eql(u8, bagCtOid, &OID_DATA)) {
            const bagContentTl = try readTagLenIn(safeBytes, &sPos, bagCiEnd);
            if (bagContentTl.tag != 0xA0) return Pkcs12Error.UnexpectedTag;
            const bagContentEnd = sPos + bagContentTl.len;
            const bagOctetTl = try readTagLenIn(safeBytes, &sPos, bagContentEnd);
            if (bagOctetTl.tag != 0x04) return Pkcs12Error.UnexpectedTag;
            const safeContents = safeBytes[sPos .. sPos + bagOctetTl.len];
            try extractSafeContents(allocator, safeContents, &certList, &privKey);
        } else if (std.mem.eql(u8, bagCtOid, &OID_ENCRYPTED_DATA)) {
            return Pkcs12Error.UnsupportedAlgorithm;
        }
        sPos = bagCiEnd;
    }

    return .{
        .certificates = try certList.toOwnedSlice(allocator),
        .privateKeyDer = privKey,
        .allocator = allocator,
    };
}

/// Parses SafeContents (SEQUENCE OF SafeBag) and extracts certs and keys.
fn extractSafeContents(
    allocator: Allocator,
    bytes: []const u8,
    certList: *std.ArrayList([]u8),
    privKey: *?[]u8,
) Pkcs12Error!void {
    var pos: usize = 0;
    const seq = try readTagLenIn(bytes, &pos, bytes.len);
    if (seq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
    const end = pos + seq.len;
    if (end != bytes.len) return Pkcs12Error.InvalidDer;

    while (pos < end) {
        const bagSeq = try readTagLenIn(bytes, &pos, end);
        if (bagSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
        const bagEnd = pos + bagSeq.len;

        // bagId OBJECT IDENTIFIER
        const idTl = try readTagLenIn(bytes, &pos, bagEnd);
        if (idTl.tag != 0x06) return Pkcs12Error.UnexpectedTag;
        const bagId = bytes[pos .. pos + idTl.len];
        pos += idTl.len;

        // bagValue [0] EXPLICIT
        const valTl = try readTagLenIn(bytes, &pos, bagEnd);
        if (valTl.tag != 0xA0) return Pkcs12Error.UnexpectedTag;
        const valEnd = pos + valTl.len;

        if (std.mem.eql(u8, bagId, &OID_CERT_BAG)) {
            if (certList.items.len >= maxCerts) return Pkcs12Error.MalformedLength;
            const cbSeq = try readTagLenIn(bytes, &pos, valEnd);
            if (cbSeq.tag != 0x30) return Pkcs12Error.UnexpectedTag;
            const cbEnd = pos + cbSeq.len;
            const certIdTl = try readTagLenIn(bytes, &pos, cbEnd);
            if (certIdTl.tag == 0x06 and std.mem.eql(u8, bytes[pos .. pos + certIdTl.len], &OID_X509_CERT)) {
                pos += certIdTl.len;
                const cvTl = try readTagLenIn(bytes, &pos, cbEnd);
                if (cvTl.tag != 0xA0) return Pkcs12Error.UnexpectedTag;
                const cvEnd = pos + cvTl.len;
                const certDerTl = try readTagLenIn(bytes, &pos, cvEnd);
                if (certDerTl.tag != 0x04) return Pkcs12Error.UnexpectedTag;
                const certDer = bytes[pos .. pos + certDerTl.len];
                const dup = try allocator.dupe(u8, certDer);
                errdefer allocator.free(dup);
                try certList.append(allocator, dup);
            }
        } else if (std.mem.eql(u8, bagId, &OID_KEY_BAG)) {
            const keyDer = bytes[pos..valEnd];
            if (keyDer.len == 0) return Pkcs12Error.InvalidDer;
            if (privKey.* == null) {
                privKey.* = try allocator.dupe(u8, keyDer);
            }
        } else if (std.mem.eql(u8, bagId, &OID_PKCS8_SHROUDED_KEY_BAG)) {
            return Pkcs12Error.UnsupportedAlgorithm;
        }
        pos = bagEnd;
    }
}

// Tests

test "reject non-v3 pkcs12 container" {
    const a = std.testing.allocator;
    // PFX with version = 2
    const badVer = [_]u8{
        0x30, 0x05, // SEQUENCE
        0x02, 0x01, 0x02, // INTEGER 2
        0x30, 0x00, // authSafe
    };
    try std.testing.expectError(Pkcs12Error.UnsupportedVersion, parsePkcs12(a, &badVer, ""));
}

test "extract certificates from synthetic unencrypted pkcs12" {
    const a = std.testing.allocator;

    // Build minimal synthetic PFX containing one CertBag with X.509 cert
    const fakeCert = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x01 }; // 5 bytes

    // CertBag inner:
    // CertBag SEQUENCE:
    //   OID_X509_CERT (10 bytes: 0x06, 0x08, ...)
    //   certValue [0] EXPLICIT:
    //     OCTET STRING (0x04, 0x05, fakeCert)
    var cbInner: [64]u8 = undefined;
    var cbPos: usize = 0;
    // OID_X509_CERT
    cbInner[cbPos] = 0x06;
    cbPos += 1;
    cbInner[cbPos] = @intCast(OID_X509_CERT.len);
    cbPos += 1;
    @memcpy(cbInner[cbPos .. cbPos + OID_X509_CERT.len], &OID_X509_CERT);
    cbPos += OID_X509_CERT.len;
    // certValue [0] EXPLICIT
    cbInner[cbPos] = 0xA0;
    cbPos += 1;
    cbInner[cbPos] = 2 + @as(u8, @intCast(fakeCert.len));
    cbPos += 1;
    // OCTET STRING
    cbInner[cbPos] = 0x04;
    cbPos += 1;
    cbInner[cbPos] = @intCast(fakeCert.len);
    cbPos += 1;
    @memcpy(cbInner[cbPos .. cbPos + fakeCert.len], &fakeCert);
    cbPos += fakeCert.len;

    // SafeBag:
    // OID_CERT_BAG
    // bagValue [0] EXPLICIT (cbInner sequence)
    var bagBuf: [128]u8 = undefined;
    var bPos: usize = 0;
    bagBuf[bPos] = 0x06;
    bPos += 1;
    bagBuf[bPos] = @intCast(OID_CERT_BAG.len);
    bPos += 1;
    @memcpy(bagBuf[bPos .. bPos + OID_CERT_BAG.len], &OID_CERT_BAG);
    bPos += OID_CERT_BAG.len;

    // bagValue [0]
    bagBuf[bPos] = 0xA0;
    bPos += 1;
    bagBuf[bPos] = 2 + @as(u8, @intCast(cbPos));
    bPos += 1;
    bagBuf[bPos] = 0x30;
    bPos += 1;
    bagBuf[bPos] = @intCast(cbPos);
    bPos += 1;
    @memcpy(bagBuf[bPos .. bPos + cbPos], cbInner[0..cbPos]);
    bPos += cbPos;

    // SafeContents SEQUENCE
    var scBuf: [140]u8 = undefined;
    var scPos: usize = 0;
    scBuf[scPos] = 0x30;
    scPos += 1;
    scBuf[scPos] = 2 + @as(u8, @intCast(bPos));
    scPos += 1;
    scBuf[scPos] = 0x30;
    scPos += 1;
    scBuf[scPos] = @intCast(bPos);
    scPos += 1;
    @memcpy(scBuf[scPos .. scPos + bPos], bagBuf[0..bPos]);
    scPos += bPos;

    // AuthenticatedSafe SEQUENCE OF ContentInfo
    var asBuf: [180]u8 = undefined;
    var asPos: usize = 0;
    asBuf[asPos] = 0x30;
    asPos += 1;
    asBuf[asPos] = 2 + @as(u8, @intCast(OID_DATA.len)) + 2 + 2 + @as(u8, @intCast(scPos));
    asPos += 1;
    // ContentInfo OID_DATA
    asBuf[asPos] = 0x06;
    asPos += 1;
    asBuf[asPos] = @intCast(OID_DATA.len);
    asPos += 1;
    @memcpy(asBuf[asPos .. asPos + OID_DATA.len], &OID_DATA);
    asPos += OID_DATA.len;
    // content [0]
    asBuf[asPos] = 0xA0;
    asPos += 1;
    asBuf[asPos] = 2 + @as(u8, @intCast(scPos));
    asPos += 1;
    asBuf[asPos] = 0x04;
    asPos += 1;
    asBuf[asPos] = @intCast(scPos);
    asPos += 1;
    @memcpy(asBuf[asPos .. asPos + scPos], scBuf[0..scPos]);
    asPos += scPos;

    // Wrap in outer AuthenticatedSafe SEQUENCE
    var outerAsBuf: [200]u8 = undefined;
    var oAsPos: usize = 0;
    outerAsBuf[oAsPos] = 0x30;
    oAsPos += 1;
    outerAsBuf[oAsPos] = @intCast(asPos);
    oAsPos += 1;
    @memcpy(outerAsBuf[oAsPos .. oAsPos + asPos], asBuf[0..asPos]);
    oAsPos += asPos;

    // Top-level PFX
    var pfxBuf: [256]u8 = undefined;
    var pfxPos: usize = 0;
    pfxBuf[pfxPos] = 0x30; // PFX SEQUENCE
    pfxPos += 1;
    pfxBuf[pfxPos] = 3 + 2 + 2 + @as(u8, @intCast(OID_DATA.len)) + 2 + 2 + @as(u8, @intCast(oAsPos));
    pfxPos += 1;
    // version = 3
    pfxBuf[pfxPos] = 0x02;
    pfxPos += 1;
    pfxBuf[pfxPos] = 0x01;
    pfxPos += 1;
    pfxBuf[pfxPos] = 0x03;
    pfxPos += 1;
    // authSafe ContentInfo
    pfxBuf[pfxPos] = 0x30;
    pfxPos += 1;
    pfxBuf[pfxPos] = 2 + @as(u8, @intCast(OID_DATA.len)) + 2 + 2 + @as(u8, @intCast(oAsPos));
    pfxPos += 1;
    pfxBuf[pfxPos] = 0x06;
    pfxPos += 1;
    pfxBuf[pfxPos] = @intCast(OID_DATA.len);
    pfxPos += 1;
    @memcpy(pfxBuf[pfxPos .. pfxPos + OID_DATA.len], &OID_DATA);
    pfxPos += OID_DATA.len;
    pfxBuf[pfxPos] = 0xA0;
    pfxPos += 1;
    pfxBuf[pfxPos] = 2 + @as(u8, @intCast(oAsPos));
    pfxPos += 1;
    pfxBuf[pfxPos] = 0x04;
    pfxPos += 1;
    pfxBuf[pfxPos] = @intCast(oAsPos);
    pfxPos += 1;
    @memcpy(pfxBuf[pfxPos .. pfxPos + oAsPos], outerAsBuf[0..oAsPos]);
    pfxPos += oAsPos;

    var creds = try parsePkcs12(a, pfxBuf[0..pfxPos], "");
    defer creds.deinit();

    try std.testing.expectEqual(@as(usize, 1), creds.certificates.len);
    try std.testing.expectEqualSlices(u8, &fakeCert, creds.certificates[0]);
    try std.testing.expectError(Pkcs12Error.MacVerificationFailed, parsePkcs12(a, pfxBuf[0..pfxPos], "secret"));
}

test "pkcs12 verifies SHA-256 macData and rejects wrong password and shrouded bags" {
    const a = std.testing.allocator;
    const salt = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const safeBytes = [_]u8{ 0x30, 0x00 };

    var macKey: [32]u8 = undefined;
    try pkcs12Kdf(std.crypto.hash.sha2.Sha256, a, "pw", &salt, 10, 3, &macKey);
    var digest: [32]u8 = undefined;
    std.crypto.auth.hmac.Hmac(std.crypto.hash.sha2.Sha256).create(&digest, &safeBytes, &macKey);

    var pfx: [160]u8 = undefined;
    const bodyStart: usize = 2;
    var p: usize = bodyStart;
    @memcpy(pfx[p..][0..3], &[_]u8{ 0x02, 0x01, 0x03 });
    p += 3;
    pfx[p] = 0x30;
    pfx[p + 1] = 2 + OID_DATA.len + 4 + safeBytes.len;
    p += 2;
    pfx[p] = 0x06;
    pfx[p + 1] = OID_DATA.len;
    p += 2;
    @memcpy(pfx[p..][0..OID_DATA.len], &OID_DATA);
    p += OID_DATA.len;
    pfx[p] = 0xA0;
    pfx[p + 1] = 2 + safeBytes.len;
    p += 2;
    pfx[p] = 0x04;
    pfx[p + 1] = safeBytes.len;
    p += 2;
    @memcpy(pfx[p..][0..safeBytes.len], &safeBytes);
    p += safeBytes.len;
    const algLen: usize = 2 + OID_SHA256.len;
    const diLen: usize = (2 + algLen) + (2 + 32);
    const macLen: usize = (2 + diLen) + (2 + salt.len) + 3;
    pfx[p] = 0x30;
    pfx[p + 1] = @intCast(macLen);
    p += 2;
    pfx[p] = 0x30;
    pfx[p + 1] = @intCast(diLen);
    p += 2;
    pfx[p] = 0x30;
    pfx[p + 1] = @intCast(algLen);
    p += 2;
    pfx[p] = 0x06;
    pfx[p + 1] = OID_SHA256.len;
    p += 2;
    @memcpy(pfx[p..][0..OID_SHA256.len], &OID_SHA256);
    p += OID_SHA256.len;
    pfx[p] = 0x04;
    pfx[p + 1] = 32;
    p += 2;
    @memcpy(pfx[p..][0..32], &digest);
    p += 32;
    pfx[p] = 0x04;
    pfx[p + 1] = salt.len;
    p += 2;
    @memcpy(pfx[p..][0..salt.len], &salt);
    p += salt.len;
    @memcpy(pfx[p..][0..3], &[_]u8{ 0x02, 0x01, 10 });
    p += 3;
    pfx[0] = 0x30;
    pfx[1] = @intCast(p - bodyStart);

    var okCreds = try parsePkcs12(a, pfx[0..p], "pw");
    defer okCreds.deinit();
    try std.testing.expectEqual(@as(usize, 0), okCreds.certificates.len);
    try std.testing.expectError(Pkcs12Error.MacVerificationFailed, parsePkcs12(a, pfx[0..p], "wrong"));

    var sBuf: [64]u8 = undefined;
    var sp: usize = 0;
    const bagInnerLen = 2 + OID_PKCS8_SHROUDED_KEY_BAG.len + 3;
    sBuf[sp] = 0x30;
    sBuf[sp + 1] = @intCast(2 + bagInnerLen);
    sp += 2;
    sBuf[sp] = 0x30;
    sBuf[sp + 1] = @intCast(bagInnerLen);
    sp += 2;
    sBuf[sp] = 0x06;
    sBuf[sp + 1] = OID_PKCS8_SHROUDED_KEY_BAG.len;
    sp += 2;
    @memcpy(sBuf[sp..][0..OID_PKCS8_SHROUDED_KEY_BAG.len], &OID_PKCS8_SHROUDED_KEY_BAG);
    sp += OID_PKCS8_SHROUDED_KEY_BAG.len;
    @memcpy(sBuf[sp..][0..3], &[_]u8{ 0xA0, 0x01, 0x00 });
    sp += 3;
    var certs = std.ArrayList([]u8).empty;
    defer certs.deinit(a);
    var pk: ?[]u8 = null;
    try std.testing.expectError(Pkcs12Error.UnsupportedAlgorithm, extractSafeContents(a, sBuf[0..sp], &certs, &pk));
}
