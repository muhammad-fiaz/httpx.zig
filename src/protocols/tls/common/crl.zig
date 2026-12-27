//! RFC 5280 X.509 Certificate Revocation List (CRL) parsing and verification.
//!
//! Validates DER framing, configurable size limit, issuer DN match,
//! cryptographic signature against the issuer certificate, validity window
//! (`thisUpdate` / `nextUpdate`), and certificate serial revocation lookup.

const std = @import("std");
const Allocator = std.mem.Allocator;
const parseMod = @import("../../../common/parse.zig");
const certMod = @import("certificate.zig");
const keyMod = @import("key.zig");
const rsaMod = @import("rsa.zig");

const OID_ECDSA_SHA256 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
const OID_ECDSA_SHA384 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
const OID_ED25519 = [_]u8{ 0x2B, 0x65, 0x70 };
const OID_RSA_SHA256 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
const OID_RSA_SHA384 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
const OID_RSA_SHA512 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };

pub const defaultMaxCrlBytes: usize = 16 * 1024 * 1024;

pub const FailurePolicy = enum {
    /// Reject certificates if the CRL cannot be parsed, verified, or is stale.
    failClosed,
    /// Allow certificates on CRL parse/freshness/verification errors (still rejects revoked serials).
    failOpen,
};

pub const CheckOptions = struct {
    maxBytes: usize = defaultMaxCrlBytes,
    failurePolicy: FailurePolicy = .failClosed,
};

pub const CrlError = error{
    CrlTooLarge,
    InvalidDer,
    IssuerMismatch,
    InvalidSignature,
    StaleCrl,
    CertificateRevoked,
    OutOfMemory,
};

pub const ParsedCrl = struct {
    allocator: Allocator,
    tbsBytes: []const u8,
    sigAlgOid: []const u8,
    sigBytes: []const u8,
    issuerDer: []const u8,
    thisUpdate: i64,
    nextUpdate: ?i64,
    revokedSerials: [][]const u8,

    pub fn deinit(self: *ParsedCrl) void {
        self.allocator.free(self.revokedSerials);
        self.* = undefined;
    }

    pub fn isFresh(self: *const ParsedCrl, nowSec: i64) bool {
        if (self.thisUpdate > nowSec +| 300) return false;
        if (self.nextUpdate) |nu| {
            if (nowSec > nu +| 300) return false;
        }
        return true;
    }

    pub fn isRevoked(self: *const ParsedCrl, serialDerValue: []const u8) bool {
        const target = stripLeadingZero(serialDerValue);
        if (target.len == 0) return false;
        for (self.revokedSerials) |sn| {
            if (std.mem.eql(u8, stripLeadingZero(sn), target)) return true;
        }
        return false;
    }

    pub fn verifySignature(self: *const ParsedCrl, issuerCert: certMod.X509Certificate) CrlError!void {
        if (std.mem.eql(u8, self.sigAlgOid, &OID_ECDSA_SHA256)) {
            const curve = switch (issuerCert.parsed.pub_key_algo) {
                .X9_62_id_ecPublicKey => |c| c,
                else => return CrlError.InvalidSignature,
            };
            if (curve != .X9_62_prime256v1) return CrlError.InvalidSignature;
            const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
            const pk = EcdsaP256.PublicKey.fromSec1(issuerCert.parsed.pubKey()) catch return CrlError.InvalidSignature;
            const sig = EcdsaP256.Signature.fromDer(self.sigBytes) catch return CrlError.InvalidSignature;
            sig.verify(self.tbsBytes, pk) catch return CrlError.InvalidSignature;
            return;
        }
        if (std.mem.eql(u8, self.sigAlgOid, &OID_ECDSA_SHA384)) {
            const curve = switch (issuerCert.parsed.pub_key_algo) {
                .X9_62_id_ecPublicKey => |c| c,
                else => return CrlError.InvalidSignature,
            };
            if (curve != .secp384r1) return CrlError.InvalidSignature;
            const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
            const pk = EcdsaP384.PublicKey.fromSec1(issuerCert.parsed.pubKey()) catch return CrlError.InvalidSignature;
            const sig = EcdsaP384.Signature.fromDer(self.sigBytes) catch return CrlError.InvalidSignature;
            sig.verify(self.tbsBytes, pk) catch return CrlError.InvalidSignature;
            return;
        }
        if (std.mem.eql(u8, self.sigAlgOid, &OID_ED25519)) {
            if (issuerCert.parsed.pub_key_algo != .curveEd25519) return CrlError.InvalidSignature;
            const Ed25519 = std.crypto.sign.Ed25519;
            if (self.sigBytes.len != Ed25519.Signature.encoded_length) return CrlError.InvalidSignature;
            const pkBytes = issuerCert.parsed.pubKey();
            if (pkBytes.len != Ed25519.PublicKey.encoded_length) return CrlError.InvalidSignature;
            const pk = Ed25519.PublicKey.fromBytes(pkBytes[0..Ed25519.PublicKey.encoded_length].*) catch return CrlError.InvalidSignature;
            const sig = Ed25519.Signature.fromBytes(self.sigBytes[0..Ed25519.Signature.encoded_length].*);
            sig.verify(self.tbsBytes, pk) catch return CrlError.InvalidSignature;
            return;
        }
        if (std.mem.eql(u8, self.sigAlgOid, &OID_RSA_SHA256)) {
            rsaMod.verifyPkcs1(issuerCert.rawDer(), self.tbsBytes, self.sigBytes, .sha256) catch return CrlError.InvalidSignature;
            return;
        }
        if (std.mem.eql(u8, self.sigAlgOid, &OID_RSA_SHA384)) {
            rsaMod.verifyPkcs1(issuerCert.rawDer(), self.tbsBytes, self.sigBytes, .sha384) catch return CrlError.InvalidSignature;
            return;
        }
        if (std.mem.eql(u8, self.sigAlgOid, &OID_RSA_SHA512)) {
            rsaMod.verifyPkcs1(issuerCert.rawDer(), self.tbsBytes, self.sigBytes, .sha512) catch return CrlError.InvalidSignature;
            return;
        }
        return CrlError.InvalidSignature;
    }
};

fn stripLeadingZero(bytes: []const u8) []const u8 {
    if (bytes.len > 1 and bytes[0] == 0) return bytes[1..];
    return bytes;
}

fn readTlv(der: []const u8, pos: *usize, end: usize) CrlError!struct { tag: u8, start: usize, end: usize } {
    if (pos.* >= end or end > der.len or end - pos.* < 2) return CrlError.InvalidDer;
    const tag = der[pos.*];
    const b = der[pos.* + 1];
    var len: usize = 0;
    var hdr: usize = 2;
    if (b & 0x80 == 0) {
        len = b;
    } else {
        const n: usize = b & 0x7F;
        if (n == 0 or n > 4 or end - pos.* - 2 < n) return CrlError.InvalidDer;
        if (der[pos.* + 2] == 0) return CrlError.InvalidDer;
        for (der[pos.* + 2 ..][0..n]) |byte| len = (len << 8) | byte;
        if (len < 128) return CrlError.InvalidDer;
        hdr = 2 + n;
    }
    if (len > end - pos.* - hdr) return CrlError.InvalidDer;
    const start = pos.* + hdr;
    const contentEnd = start + len;
    pos.* = contentEnd;
    return .{ .tag = tag, .start = start, .end = contentEnd };
}

fn parseAsn1Time(tag: u8, s: []const u8) ?i64 {
    if (tag == 0x18 and s.len == 15 and s[14] == 'Z') {
        for (s[0..14]) |c| if (!std.ascii.isDigit(c)) return null;
        const year = std.fmt.parseInt(i32, s[0..4], 10) catch return null;
        const month = std.fmt.parseInt(u32, s[4..6], 10) catch return null;
        const day = std.fmt.parseInt(u32, s[6..8], 10) catch return null;
        const hour = std.fmt.parseInt(u32, s[8..10], 10) catch return null;
        const min = std.fmt.parseInt(u32, s[10..12], 10) catch return null;
        const sec = std.fmt.parseInt(u32, s[12..14], 10) catch return null;
        if (hour > 23 or min > 59 or sec > 59) return null;
        const days = parseMod.civilDateToDays(year, month, day) orelse return null;
        return days * 86400 + @as(i64, hour) * 3600 + @as(i64, min) * 60 + sec;
    }
    if (tag == 0x17 and s.len == 13 and s[12] == 'Z') {
        for (s[0..12]) |c| if (!std.ascii.isDigit(c)) return null;
        const yy = std.fmt.parseInt(i32, s[0..2], 10) catch return null;
        const year: i32 = if (yy >= 50) 1900 + yy else 2000 + yy;
        const month = std.fmt.parseInt(u32, s[2..4], 10) catch return null;
        const day = std.fmt.parseInt(u32, s[4..6], 10) catch return null;
        const hour = std.fmt.parseInt(u32, s[6..8], 10) catch return null;
        const min = std.fmt.parseInt(u32, s[8..10], 10) catch return null;
        const sec = std.fmt.parseInt(u32, s[10..12], 10) catch return null;
        if (hour > 23 or min > 59 or sec > 59) return null;
        const days = parseMod.civilDateToDays(year, month, day) orelse return null;
        return days * 86400 + @as(i64, hour) * 3600 + @as(i64, min) * 60 + sec;
    }
    return null;
}

/// Parses a DER-encoded X.509 CRL while enforcing `maxBytes`.
/// All returned slices borrow from `der` except `revokedSerials`.
pub fn parseCrl(allocator: Allocator, der: []const u8, maxBytes: usize) CrlError!ParsedCrl {
    if (der.len > maxBytes) return CrlError.CrlTooLarge;
    var pos: usize = 0;
    const outer = try readTlv(der, &pos, der.len);
    if (outer.tag != 0x30 or outer.end != der.len) return CrlError.InvalidDer;

    var inner = outer.start;
    const tbsStart = inner;
    const tbs = try readTlv(der, &inner, outer.end);
    if (tbs.tag != 0x30) return CrlError.InvalidDer;
    const tbsBytes = der[tbsStart..tbs.end];

    var tp = tbs.start;
    // Optional version INTEGER
    if (tp < tbs.end and der[tp] == 0x02) {
        _ = try readTlv(der, &tp, tbs.end);
    }
    // signature AlgorithmIdentifier
    const tbsSigAlg = try readTlv(der, &tp, tbs.end);
    if (tbsSigAlg.tag != 0x30) return CrlError.InvalidDer;
    // issuer Name (raw content matches X509Certificate.subject())
    const issuer = try readTlv(der, &tp, tbs.end);
    if (issuer.tag != 0x30) return CrlError.InvalidDer;
    const issuerDer = der[issuer.start..issuer.end];
    // thisUpdate
    const tu = try readTlv(der, &tp, tbs.end);
    const thisUpdate = parseAsn1Time(tu.tag, der[tu.start..tu.end]) orelse return CrlError.InvalidDer;
    // optional nextUpdate
    var nextUpdate: ?i64 = null;
    if (tp < tbs.end and (der[tp] == 0x17 or der[tp] == 0x18)) {
        const nu = try readTlv(der, &tp, tbs.end);
        nextUpdate = parseAsn1Time(nu.tag, der[nu.start..nu.end]) orelse return CrlError.InvalidDer;
    }

    // optional revokedCertificates SEQUENCE OF SEQUENCE
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(allocator);
    if (tp < tbs.end and der[tp] == 0x30) {
        const rc = try readTlv(der, &tp, tbs.end);
        var rp = rc.start;
        while (rp < rc.end) {
            const entry = try readTlv(der, &rp, rc.end);
            if (entry.tag != 0x30) return CrlError.InvalidDer;
            var ep = entry.start;
            const sn = try readTlv(der, &ep, entry.end);
            if (sn.tag != 0x02 or sn.end <= sn.start) return CrlError.InvalidDer;
            list.append(allocator, der[sn.start..sn.end]) catch return CrlError.OutOfMemory;
        }
    }

    // signatureAlgorithm SEQUENCE
    const sigAlg = try readTlv(der, &inner, outer.end);
    if (sigAlg.tag != 0x30) return CrlError.InvalidDer;
    var ap = sigAlg.start;
    const oid = try readTlv(der, &ap, sigAlg.end);
    if (oid.tag != 0x06) return CrlError.InvalidDer;

    // signature BIT STRING
    const sig = try readTlv(der, &inner, outer.end);
    if (sig.tag != 0x03 or sig.end - sig.start < 2 or der[sig.start] != 0) return CrlError.InvalidDer;
    if (inner != outer.end) return CrlError.InvalidDer;

    return .{
        .allocator = allocator,
        .tbsBytes = tbsBytes,
        .sigAlgOid = der[oid.start..oid.end],
        .sigBytes = der[sig.start + 1 .. sig.end],
        .issuerDer = issuerDer,
        .thisUpdate = thisUpdate,
        .nextUpdate = nextUpdate,
        .revokedSerials = list.toOwnedSlice(allocator) catch return CrlError.OutOfMemory,
    };
}

/// Validates `cert` against `crlDer` signed by `issuerCert` at `nowSec`.
/// Revoked certificates are always rejected; parse/freshness/signature errors
/// obey `opts.failurePolicy`.
pub fn checkCertificate(
    allocator: Allocator,
    crlDer: []const u8,
    cert: certMod.X509Certificate,
    issuerCert: certMod.X509Certificate,
    nowSec: i64,
    opts: CheckOptions,
) CrlError!void {
    var parsed = parseCrl(allocator, crlDer, opts.maxBytes) catch |err| {
        if (err == CrlError.OutOfMemory or opts.failurePolicy == .failClosed) return err;
        return;
    };
    defer parsed.deinit();

    if (!std.mem.eql(u8, parsed.issuerDer, issuerCert.subject())) {
        if (opts.failurePolicy == .failClosed) return CrlError.IssuerMismatch;
        return;
    }
    parsed.verifySignature(issuerCert) catch |err| {
        if (opts.failurePolicy == .failClosed) return err;
        return;
    };
    if (!parsed.isFresh(nowSec)) {
        if (opts.failurePolicy == .failClosed) return CrlError.StaleCrl;
        return;
    }
    const serial = cert.serialNumber() orelse return CrlError.InvalidDer;
    if (parsed.isRevoked(serial)) return CrlError.CertificateRevoked;
}

// Tests

test "CRL parses, verifies ECDSA signature, rejects stale/revoked/oversized" {
    const a = std.testing.allocator;
    const certPem = @embedFile("../testdata/localhostCert.pem");
    const keyPem = @embedFile("../testdata/localhostKey.pem");
    const certDer = try certMod.decodePemBlock(a, certPem, "CERTIFICATE");
    defer a.free(certDer);
    const cert = try certMod.X509Certificate.parseDer(certDer);
    const leafSerial = cert.serialNumber().?;

    const Helper = struct {
        fn tlv(out: *std.ArrayList(u8), alloc: Allocator, tag: u8, payload: []const u8) !void {
            try out.append(alloc, tag);
            if (payload.len < 128) {
                try out.append(alloc, @intCast(payload.len));
            } else if (payload.len < 256) {
                try out.appendSlice(alloc, &.{ 0x81, @intCast(payload.len) });
            } else {
                try out.appendSlice(alloc, &.{ 0x82, @intCast(payload.len >> 8), @intCast(payload.len & 0xFF) });
            }
            try out.appendSlice(alloc, payload);
        }

        fn buildSignedCrl(alloc: Allocator, issuerRaw: []const u8, revokedSerial: ?[]const u8, thisUp: []const u8, nextUp: []const u8, kpPem: []const u8) ![]u8 {
            const pk = try keyMod.parsePrivateKeyPem(alloc, kpPem);
            defer {
                std.crypto.secureZero(u8, pk.der);
                alloc.free(pk.der);
            }
            const scalar = try keyMod.parseEcPrivateScalar(alloc, pk.der);
            const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
            const P256 = std.crypto.ecc.P256;
            const kp = EcdsaP256.KeyPair{
                .secret_key = try EcdsaP256.SecretKey.fromBytes(scalar),
                .public_key = .{ .p = try P256.basePoint.mul(scalar, .big) },
            };

            var sigAlgInner: std.ArrayList(u8) = .empty;
            defer sigAlgInner.deinit(alloc);
            try tlv(&sigAlgInner, alloc, 0x06, &OID_ECDSA_SHA256);
            var sigAlg: std.ArrayList(u8) = .empty;
            defer sigAlg.deinit(alloc);
            try tlv(&sigAlg, alloc, 0x30, sigAlgInner.items);

            var tbsInner: std.ArrayList(u8) = .empty;
            defer tbsInner.deinit(alloc);
            try tlv(&tbsInner, alloc, 0x02, &.{0x01});
            try tbsInner.appendSlice(alloc, sigAlg.items);
            try tlv(&tbsInner, alloc, 0x30, issuerRaw);
            try tlv(&tbsInner, alloc, 0x18, thisUp);
            try tlv(&tbsInner, alloc, 0x18, nextUp);
            if (revokedSerial) |sn| {
                var entryInner: std.ArrayList(u8) = .empty;
                defer entryInner.deinit(alloc);
                try tlv(&entryInner, alloc, 0x02, sn);
                try tlv(&entryInner, alloc, 0x18, thisUp);
                var entry: std.ArrayList(u8) = .empty;
                defer entry.deinit(alloc);
                try tlv(&entry, alloc, 0x30, entryInner.items);
                try tlv(&tbsInner, alloc, 0x30, entry.items);
            }
            var tbs: std.ArrayList(u8) = .empty;
            defer tbs.deinit(alloc);
            try tlv(&tbs, alloc, 0x30, tbsInner.items);

            const sig = try kp.sign(tbs.items, null);
            var sigDerBuf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
            const sigDer = sig.toDer(&sigDerBuf);
            var bits: std.ArrayList(u8) = .empty;
            defer bits.deinit(alloc);
            try bits.append(alloc, 0x00);
            try bits.appendSlice(alloc, sigDer);

            var outerInner: std.ArrayList(u8) = .empty;
            defer outerInner.deinit(alloc);
            try outerInner.appendSlice(alloc, tbs.items);
            try outerInner.appendSlice(alloc, sigAlg.items);
            try tlv(&outerInner, alloc, 0x03, bits.items);
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(alloc);
            try tlv(&out, alloc, 0x30, outerInner.items);
            return out.toOwnedSlice(alloc);
        }
    };

    const goodCrl = try Helper.buildSignedCrl(a, cert.subject(), null, "20260101000000Z", "20300101000000Z", keyPem);
    defer a.free(goodCrl);
    const revokedCrl = try Helper.buildSignedCrl(a, cert.subject(), leafSerial, "20260101000000Z", "20300101000000Z", keyPem);
    defer a.free(revokedCrl);

    const nowSec: i64 = 1_800_000_000; // 2027-01-15
    try checkCertificate(a, goodCrl, cert, cert, nowSec, .{});
    try std.testing.expectError(CrlError.CertificateRevoked, checkCertificate(a, revokedCrl, cert, cert, nowSec, .{}));
    try std.testing.expectError(CrlError.CrlTooLarge, checkCertificate(a, goodCrl, cert, cert, nowSec, .{ .maxBytes = 8 }));
    try std.testing.expectError(CrlError.StaleCrl, checkCertificate(a, goodCrl, cert, cert, 2_000_000_000, .{ .failurePolicy = .failClosed }));
    try checkCertificate(a, goodCrl, cert, cert, 2_000_000_000, .{ .failurePolicy = .failOpen });
}
