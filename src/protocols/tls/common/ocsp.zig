//! RFC 6960: Online Certificate Status Protocol (OCSP).
//!
//! Provides ASN.1 DER parsing and validation for OCSP responses and stapled
//! TLS certificate status extensions, verifying response status, certificate
//! status (good, revoked, unknown), freshness (thisUpdate/nextUpdate), and
//! responder identity.
//!
//! References:
//!   - RFC 6960: X.509 Internet PKI Online Certificate Status Protocol - OCSP
//!   - RFC 6066 Section 8: Certificate Status Request (OCSP Stapling)

const std = @import("std");
const z = @import("zigantic");
const parseMod = @import("../../../common/parse.zig");
const certMod = @import("certificate.zig");
const rsaMod = @import("rsa.zig");
const Allocator = std.mem.Allocator;

/// OID id-pkix-ocsp-basic (1.3.6.1.5.5.7.48.1.1).
pub const OID_ID_PKIX_OCSP_BASIC = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
const OID_ECDSA_SHA256 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
const OID_ECDSA_SHA384 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
const OID_ED25519 = [_]u8{ 0x2B, 0x65, 0x70 };
const OID_RSA_SHA256 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
const OID_RSA_SHA384 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
const OID_RSA_SHA512 = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
const OID_EXT_KEY_USAGE = [_]u8{ 0x55, 0x1D, 0x25 };
const OID_KP_OCSP_SIGNING = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x09 };

/// OCSP response status codes.
pub const OcspResponseStatus = enum(u8) {
    /// Successful response.
    successful = 0,
    /// Malformed request.
    malformedRequest = 1,
    /// Internal error.
    internalError = 2,
    /// Try later.
    tryLater = 3,
    /// Signature required.
    sigRequired = 5,
    /// Unauthorized.
    unauthorized = 6,
    /// Unrecognized OCSP status.
    _,
};

/// OCSP certificate status kind.
pub const CertStatusKind = enum {
    /// Certificate is valid.
    good,
    /// Certificate is revoked.
    revoked,
    /// Certificate status is unknown.
    unknown,
};

const SingleResponseSchema = z.objectOf(.{
    .status = z.enumType(CertStatusKind, .{}),
    .thisUpdate = z.integer(i64, .{}),
    .nextUpdate = z.optional(z.integer(i64, .{})),
    .revocationTime = z.optional(z.integer(i64, .{})),
    .serialNumber = z.string(.{}),
}, .{});
/// Single OCSP certificate status response.
pub const SingleResponse = SingleResponseSchema.Value;

/// Parsed OCSP response.
pub const ParsedOcspResponse = struct {
    status: OcspResponseStatus,
    producedAt: i64 = 0,
    responses: []SingleResponse,
    allocator: Allocator,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ParsedOcspResponse) void {
        self.allocator.free(self.responses);
    }

    /// Verifies that the OCSP response is temporally valid at `nowSec`.
    pub fn isFresh(self: *const ParsedOcspResponse, nowSec: i64) bool {
        if (self.responses.len == 0) return false;
        const maxAllowedThis = nowSec +| 300;
        for (self.responses) |resp| {
            // Must have thisUpdate <= nowSec + grace period (e.g. 300s clock skew)
            if (resp.thisUpdate > maxAllowedThis) return false;
            // If nextUpdate is specified, nowSec must not exceed it
            if (resp.nextUpdate) |nu| {
                if (nowSec > (nu +| 300)) return false;
            }
        }
        return true;
    }

    /// Returns true if any SingleResponse matches the given DER certificate serial integer bytes.
    pub fn matchesCertSerial(self: *const ParsedOcspResponse, serialDerValue: []const u8) bool {
        const target = stripLeadingZero(serialDerValue);
        if (target.len == 0) return false;
        for (self.responses) |r| {
            if (std.mem.eql(u8, stripLeadingZero(r.serialNumber), target)) return true;
        }
        return false;
    }

    /// Checks if all contained certificate responses are 'good'.
    pub fn isAllGood(self: *const ParsedOcspResponse) bool {
        if (self.status != .successful or self.responses.len == 0) return false;
        for (self.responses) |r| {
            if (r.status != .good) return false;
        }
        return true;
    }
};

/// OCSP errors.
pub const OcspError = error{
    InvalidDer,
    UnexpectedTag,
    MalformedLength,
    InvalidResponseStatus,
    MissingResponseBytes,
    InvalidSignature,
    CertSerialMismatch,
    StaleResponse,
    BadCertStatus,
    OutOfMemory,
};

fn stripLeadingZero(bytes: []const u8) []const u8 {
    if (bytes.len > 1 and bytes[0] == 0) return bytes[1..];
    return bytes;
}

/// Reads an ASN.1 tag and length from `der[pos.*..end]`, checking bounds without overflow.
fn readTagLenIn(der: []const u8, pos: *usize, end: usize) OcspError!struct { tag: u8, len: usize, headerLen: usize } {
    if (pos.* >= end or end > der.len) return OcspError.InvalidDer;
    const tag = der[pos.*];
    pos.* += 1;
    if (pos.* >= end) return OcspError.InvalidDer;

    const b = der[pos.*];
    pos.* += 1;

    var len: usize = 0;
    var headerLen: usize = 2;

    if (b & 0x80 == 0) {
        len = b;
    } else {
        const numBytes = b & 0x7F;
        if (numBytes == 0 or numBytes > 4) return OcspError.MalformedLength;
        if (end - pos.* < numBytes) return OcspError.InvalidDer;
        if (der[pos.*] == 0) return OcspError.MalformedLength;
        for (0..numBytes) |_| {
            len = (len << 8) | der[pos.*];
            pos.* += 1;
        }
        if (len < 128) return OcspError.MalformedLength;
        headerLen += numBytes;
    }

    if (len > end - pos.*) return OcspError.InvalidDer;
    return .{ .tag = tag, .len = len, .headerLen = headerLen };
}

/// Parses an ASN.1 GeneralizedTime (YYYYMMDDHHMMSSZ) into unix epoch seconds.
pub fn parseGeneralizedTime(s: []const u8) ?i64 {
    if (s.len != 15 or s[14] != 'Z') return null;
    for (s[0..14]) |c| {
        if (!std.ascii.isDigit(c)) return null;
    }
    const year = std.fmt.parseInt(i32, s[0..4], 10) catch return null;
    const month = std.fmt.parseInt(u32, s[4..6], 10) catch return null;
    const day = std.fmt.parseInt(u32, s[6..8], 10) catch return null;
    const hour = std.fmt.parseInt(u32, s[8..10], 10) catch return null;
    const min = std.fmt.parseInt(u32, s[10..12], 10) catch return null;
    const sec = std.fmt.parseInt(u32, s[12..14], 10) catch return null;
    if (hour > 23 or min > 59 or sec > 59) return null;
    const days = parseMod.civilDateToDays(year, month, day) orelse return null;
    return days * 86400 + @as(i64, @intCast(hour)) * 3600 + @as(i64, @intCast(min)) * 60 + @as(i64, @intCast(sec));
}

/// Parses an OCSPResponse ASN.1 DER buffer into a high-level representation.
/// Validates framing, parent TLV bounds, and `id-pkix-ocsp-basic` responseType.
/// Callers must separately verify responder signature and certificate serial binding.
pub fn parseOcspResponse(allocator: Allocator, der: []const u8) OcspError!ParsedOcspResponse {
    var pos: usize = 0;
    const seq = try readTagLenIn(der, &pos, der.len);
    if (seq.tag != 0x30) return OcspError.UnexpectedTag; // SEQUENCE
    const seqEnd = pos + seq.len;
    if (seqEnd != der.len) return OcspError.InvalidDer;

    // OCSPResponseStatus ENUMERATED (tag 0x0A)
    const statusTl = try readTagLenIn(der, &pos, seqEnd);
    if (statusTl.tag != 0x0A or statusTl.len != 1) return OcspError.InvalidResponseStatus;
    const rawStatus = der[pos];
    pos += 1;
    const status: OcspResponseStatus = @fromBackingInt(@intCast(rawStatus));

    if (status != .successful) {
        if (pos != seqEnd) return OcspError.InvalidDer;
        return .{
            .status = status,
            .producedAt = 0,
            .responses = &[_]SingleResponse{},
            .allocator = allocator,
        };
    }

    // [0] EXPLICIT ResponseBytes (tag 0xA0)
    if (pos >= seqEnd) return OcspError.MissingResponseBytes;
    const rbTl = try readTagLenIn(der, &pos, seqEnd);
    if (rbTl.tag != 0xA0) return OcspError.UnexpectedTag;
    const rbEnd = pos + rbTl.len;
    if (rbEnd != seqEnd) return OcspError.InvalidDer;

    // ResponseBytes SEQUENCE
    const innerSeq = try readTagLenIn(der, &pos, rbEnd);
    if (innerSeq.tag != 0x30) return OcspError.UnexpectedTag;
    const innerEnd = pos + innerSeq.len;
    if (innerEnd != rbEnd) return OcspError.InvalidDer;

    // responseType OBJECT IDENTIFIER (id-pkix-ocsp-basic: 1.3.6.1.5.5.7.48.1.1)
    const oidTl = try readTagLenIn(der, &pos, innerEnd);
    if (oidTl.tag != 0x06) return OcspError.UnexpectedTag;
    const responseOid = der[pos .. pos + oidTl.len];
    pos += oidTl.len;
    if (!std.mem.eql(u8, responseOid, &OID_ID_PKIX_OCSP_BASIC)) return OcspError.UnexpectedTag;

    // response OCTET STRING containing BasicOCSPResponse
    const octetTl = try readTagLenIn(der, &pos, innerEnd);
    if (octetTl.tag != 0x04) return OcspError.UnexpectedTag;
    const basicDer = der[pos .. pos + octetTl.len];
    pos += octetTl.len;
    if (pos != innerEnd) return OcspError.InvalidDer;

    // Parse BasicOCSPResponse SEQUENCE
    var bPos: usize = 0;
    const basicSeq = try readTagLenIn(basicDer, &bPos, basicDer.len);
    if (basicSeq.tag != 0x30) return OcspError.UnexpectedTag;
    const basicEnd = bPos + basicSeq.len;
    if (basicEnd != basicDer.len) return OcspError.InvalidDer;

    // tbsResponseData SEQUENCE
    const tbsSeq = try readTagLenIn(basicDer, &bPos, basicEnd);
    if (tbsSeq.tag != 0x30) return OcspError.UnexpectedTag;
    const tbsEnd = bPos + tbsSeq.len;

    // Skip version if present ([0] EXPLICIT INTEGER)
    if (bPos < tbsEnd and basicDer[bPos] == 0xA0) {
        const vTl = try readTagLenIn(basicDer, &bPos, tbsEnd);
        bPos += vTl.len;
    }

    // ResponderID (CHOICE: [1] byName or [2] byKey)
    if (bPos >= tbsEnd) return OcspError.InvalidDer;
    const respIdTl = try readTagLenIn(basicDer, &bPos, tbsEnd);
    if (respIdTl.tag != 0xA1 and respIdTl.tag != 0xA2 and respIdTl.tag != 0x82) {
        return OcspError.UnexpectedTag;
    }
    bPos += respIdTl.len;

    // producedAt GeneralizedTime (tag 0x18)
    var producedAtSec: i64 = 0;
    if (bPos >= tbsEnd or basicDer[bPos] != 0x18) return OcspError.InvalidDer;
    const ptTl = try readTagLenIn(basicDer, &bPos, tbsEnd);
    const timeStr = basicDer[bPos .. bPos + ptTl.len];
    bPos += ptTl.len;
    producedAtSec = parseGeneralizedTime(timeStr) orelse return OcspError.InvalidDer;

    // responses SEQUENCE OF SingleResponse (tag 0x30)
    var respList = std.ArrayList(SingleResponse).empty;
    errdefer respList.deinit(allocator);

    if (bPos >= tbsEnd or basicDer[bPos] != 0x30) return OcspError.InvalidDer;
    const respsTl = try readTagLenIn(basicDer, &bPos, tbsEnd);
    const respsEnd = bPos + respsTl.len;

    const maxResponses: usize = 64;
    while (bPos < respsEnd) {
        if (respList.items.len >= maxResponses) return OcspError.MalformedLength;
        const singleSeq = try readTagLenIn(basicDer, &bPos, respsEnd);
        if (singleSeq.tag != 0x30) return OcspError.UnexpectedTag;
        const singleEnd = bPos + singleSeq.len;

        // CertID SEQUENCE
        const certIdSeq = try readTagLenIn(basicDer, &bPos, singleEnd);
        if (certIdSeq.tag != 0x30) return OcspError.UnexpectedTag;
        const certIdEnd = bPos + certIdSeq.len;

        // hashAlgorithm
        const hashAlg = try readTagLenIn(basicDer, &bPos, certIdEnd);
        bPos += hashAlg.len;
        // issuerNameHash
        const inh = try readTagLenIn(basicDer, &bPos, certIdEnd);
        if (inh.tag != 0x04) return OcspError.UnexpectedTag;
        bPos += inh.len;
        // issuerKeyHash
        const ikh = try readTagLenIn(basicDer, &bPos, certIdEnd);
        if (ikh.tag != 0x04) return OcspError.UnexpectedTag;
        bPos += ikh.len;
        // serialNumber INTEGER (tag 0x02)
        const snTl = try readTagLenIn(basicDer, &bPos, certIdEnd);
        if (snTl.tag != 0x02 or snTl.len == 0) return OcspError.UnexpectedTag;
        const serialNumber = basicDer[bPos .. bPos + snTl.len];
        bPos = certIdEnd;

        // certStatus CertStatus (CHOICE: [0] IMPLICIT good, [1] IMPLICIT revoked, [2] IMPLICIT unknown)
        const csTl = try readTagLenIn(basicDer, &bPos, singleEnd);
        const csEnd = bPos + csTl.len;

        var statusKind: CertStatusKind = .unknown;
        var revocationTime: ?i64 = null;

        if (csTl.tag == 0x80) { // [0] good
            statusKind = .good;
        } else if (csTl.tag == 0xA1 or csTl.tag == 0x81) { // [1] revoked
            statusKind = .revoked;
            if (csTl.len > 0) {
                var rPos = bPos;
                if (basicDer[rPos] == 0x18) {
                    const rtTl = try readTagLenIn(basicDer, &rPos, csEnd);
                    revocationTime = parseGeneralizedTime(basicDer[rPos .. rPos + rtTl.len]);
                }
            }
        } else if (csTl.tag == 0x82) { // [2] unknown
            statusKind = .unknown;
        } else {
            return OcspError.UnexpectedTag;
        }
        bPos = csEnd;

        // thisUpdate GeneralizedTime (tag 0x18)
        if (bPos >= singleEnd or basicDer[bPos] != 0x18) return OcspError.InvalidDer;
        const tuTl = try readTagLenIn(basicDer, &bPos, singleEnd);
        const thisUpdateSec = parseGeneralizedTime(basicDer[bPos .. bPos + tuTl.len]) orelse return OcspError.InvalidDer;
        bPos += tuTl.len;

        // nextUpdate [0] EXPLICIT GeneralizedTime (tag 0xA0) optional
        var nextUpdateSec: ?i64 = null;
        if (bPos < singleEnd and basicDer[bPos] == 0xA0) {
            const nuTl = try readTagLenIn(basicDer, &bPos, singleEnd);
            const nuEnd = bPos + nuTl.len;
            const nuInner = try readTagLenIn(basicDer, &bPos, nuEnd);
            if (nuInner.tag != 0x18) return OcspError.UnexpectedTag;
            nextUpdateSec = parseGeneralizedTime(basicDer[bPos .. bPos + nuInner.len]) orelse return OcspError.InvalidDer;
            bPos = nuEnd;
        }

        bPos = singleEnd;

        try respList.append(allocator, .{
            .status = statusKind,
            .thisUpdate = thisUpdateSec,
            .nextUpdate = nextUpdateSec,
            .revocationTime = revocationTime,
            .serialNumber = serialNumber,
        });
    }

    // Validate trailing BasicOCSPResponse fields (signatureAlgorithm SEQUENCE, signature BIT STRING)
    // when bytes remain after tbsResponseData.
    bPos = tbsEnd;
    if (bPos < basicEnd) {
        const sigAlgTl = try readTagLenIn(basicDer, &bPos, basicEnd);
        if (sigAlgTl.tag != 0x30) return OcspError.UnexpectedTag;
        bPos += sigAlgTl.len;
        const sigTl = try readTagLenIn(basicDer, &bPos, basicEnd);
        if (sigTl.tag != 0x03 or sigTl.len == 0) return OcspError.UnexpectedTag;
        bPos += sigTl.len;
    }

    return .{
        .status = status,
        .producedAt = producedAtSec,
        .responses = try respList.toOwnedSlice(allocator),
        .allocator = allocator,
    };
}

fn hasOcspSigningEku(cert: certMod.X509Certificate) bool {
    const extVal = cert.findExtension(&OID_EXT_KEY_USAGE) orelse return false;
    var pos: usize = 0;
    const seq = readTagLenIn(extVal, &pos, extVal.len) catch return false;
    if (seq.tag != 0x30) return false;
    const end = pos + seq.len;
    if (end != extVal.len) return false;
    while (pos < end) {
        const oid = readTagLenIn(extVal, &pos, end) catch return false;
        if (oid.tag != 0x06) return false;
        if (std.mem.eql(u8, extVal[pos .. pos + oid.len], &OID_KP_OCSP_SIGNING)) return true;
        pos += oid.len;
    }
    return false;
}

fn verifyOcspSignatureWithCert(
    signerDer: []const u8,
    sigAlgOid: []const u8,
    tbsBytes: []const u8,
    sigBytes: []const u8,
) OcspError!void {
    const signer = certMod.X509Certificate.parseDer(signerDer) catch return OcspError.InvalidSignature;
    if (std.mem.eql(u8, sigAlgOid, &OID_ECDSA_SHA256)) {
        const curve = switch (signer.parsed.pub_key_algo) {
            .X9_62_id_ecPublicKey => |c| c,
            else => return OcspError.InvalidSignature,
        };
        if (curve != .X9_62_prime256v1) return OcspError.InvalidSignature;
        const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
        const pubKey = EcdsaP256.PublicKey.fromSec1(signer.parsed.pubKey()) catch return OcspError.InvalidSignature;
        const sig = EcdsaP256.Signature.fromDer(sigBytes) catch return OcspError.InvalidSignature;
        sig.verify(tbsBytes, pubKey) catch return OcspError.InvalidSignature;
        return;
    }
    if (std.mem.eql(u8, sigAlgOid, &OID_ECDSA_SHA384)) {
        const curve = switch (signer.parsed.pub_key_algo) {
            .X9_62_id_ecPublicKey => |c| c,
            else => return OcspError.InvalidSignature,
        };
        if (curve != .secp384r1) return OcspError.InvalidSignature;
        const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
        const pubKey = EcdsaP384.PublicKey.fromSec1(signer.parsed.pubKey()) catch return OcspError.InvalidSignature;
        const sig = EcdsaP384.Signature.fromDer(sigBytes) catch return OcspError.InvalidSignature;
        sig.verify(tbsBytes, pubKey) catch return OcspError.InvalidSignature;
        return;
    }
    if (std.mem.eql(u8, sigAlgOid, &OID_ED25519)) {
        if (signer.parsed.pub_key_algo != .curveEd25519) return OcspError.InvalidSignature;
        const Ed25519 = std.crypto.sign.Ed25519;
        if (sigBytes.len != Ed25519.Signature.encoded_length) return OcspError.InvalidSignature;
        const pk = signer.parsed.pubKey();
        if (pk.len != Ed25519.PublicKey.encoded_length) return OcspError.InvalidSignature;
        const pubKey = Ed25519.PublicKey.fromBytes(pk[0..Ed25519.PublicKey.encoded_length].*) catch return OcspError.InvalidSignature;
        const sig = Ed25519.Signature.fromBytes(sigBytes[0..Ed25519.Signature.encoded_length].*);
        sig.verify(tbsBytes, pubKey) catch return OcspError.InvalidSignature;
        return;
    }
    if (std.mem.eql(u8, sigAlgOid, &OID_RSA_SHA256)) {
        rsaMod.verifyPkcs1(signerDer, tbsBytes, sigBytes, .sha256) catch return OcspError.InvalidSignature;
        return;
    }
    if (std.mem.eql(u8, sigAlgOid, &OID_RSA_SHA384)) {
        rsaMod.verifyPkcs1(signerDer, tbsBytes, sigBytes, .sha384) catch return OcspError.InvalidSignature;
        return;
    }
    if (std.mem.eql(u8, sigAlgOid, &OID_RSA_SHA512)) {
        rsaMod.verifyPkcs1(signerDer, tbsBytes, sigBytes, .sha512) catch return OcspError.InvalidSignature;
        return;
    }
    return OcspError.InvalidSignature;
}

/// Verifies a stapled BasicOCSPResponse against the already-validated TLS
/// certificate chain: checks status == good, freshness at `nowSec`, leaf
/// serial number match, and responder signature (issuer cert, self-signed
/// leaf, or delegated responder certificate with `id-kp-OCSPSigning` EKU).
pub fn verifyStapledOcsp(
    allocator: Allocator,
    ocspDer: []const u8,
    certDers: []const []const u8,
    nowSec: i64,
) OcspError!void {
    if (certDers.len == 0) return OcspError.InvalidDer;
    var parsed = try parseOcspResponse(allocator, ocspDer);
    defer parsed.deinit();
    if (!parsed.isAllGood()) return OcspError.BadCertStatus;
    if (!parsed.isFresh(nowSec)) return OcspError.StaleResponse;

    const leaf = certMod.X509Certificate.parseDer(certDers[0]) catch return OcspError.InvalidDer;
    const leafSerial = leaf.serialNumber() orelse return OcspError.InvalidDer;
    if (!parsed.matchesCertSerial(leafSerial)) return OcspError.CertSerialMismatch;

    var pos: usize = 0;
    const seq = try readTagLenIn(ocspDer, &pos, ocspDer.len);
    const seqEnd = pos + seq.len;
    const statusTl = try readTagLenIn(ocspDer, &pos, seqEnd);
    pos += statusTl.len;
    const rbTl = try readTagLenIn(ocspDer, &pos, seqEnd);
    const rbEnd = pos + rbTl.len;
    const innerSeq = try readTagLenIn(ocspDer, &pos, rbEnd);
    const innerEnd = pos + innerSeq.len;
    const oidTl = try readTagLenIn(ocspDer, &pos, innerEnd);
    pos += oidTl.len;
    const octetTl = try readTagLenIn(ocspDer, &pos, innerEnd);
    const basicDer = ocspDer[pos .. pos + octetTl.len];

    var bPos: usize = 0;
    const basicSeq = try readTagLenIn(basicDer, &bPos, basicDer.len);
    const basicEnd = bPos + basicSeq.len;
    const tbsStart = bPos;
    const tbsTl = try readTagLenIn(basicDer, &bPos, basicEnd);
    const tbsEnd = bPos + tbsTl.len;
    const tbsBytes = basicDer[tbsStart..tbsEnd];
    bPos = tbsEnd;

    if (bPos >= basicEnd) return OcspError.InvalidSignature;
    const sigAlgTl = try readTagLenIn(basicDer, &bPos, basicEnd);
    if (sigAlgTl.tag != 0x30) return OcspError.UnexpectedTag;
    const sigAlgEnd = bPos + sigAlgTl.len;
    const sigAlgOidTl = try readTagLenIn(basicDer, &bPos, sigAlgEnd);
    if (sigAlgOidTl.tag != 0x06) return OcspError.UnexpectedTag;
    const sigAlgOid = basicDer[bPos .. bPos + sigAlgOidTl.len];
    bPos = sigAlgEnd;

    const sigTl = try readTagLenIn(basicDer, &bPos, basicEnd);
    if (sigTl.tag != 0x03 or sigTl.len < 2 or basicDer[bPos] != 0) return OcspError.InvalidSignature;
    const sigBytes = basicDer[bPos + 1 .. bPos + sigTl.len];
    bPos += sigTl.len;

    const issuerDer: ?[]const u8 = if (certDers.len >= 2)
        certDers[1]
    else if (leaf.isSelfSigned())
        certDers[0]
    else
        null;
    const issuerCert = if (issuerDer) |id| certMod.X509Certificate.parseDer(id) catch null else null;

    if (issuerDer) |id| {
        if (verifyOcspSignatureWithCert(id, sigAlgOid, tbsBytes, sigBytes)) |_| {
            return;
        } else |_| {}
    }

    if (bPos < basicEnd and basicDer[bPos] == 0xA0 and issuerCert != null) {
        const certsWrap = try readTagLenIn(basicDer, &bPos, basicEnd);
        const certsWrapEnd = bPos + certsWrap.len;
        const certsSeq = try readTagLenIn(basicDer, &bPos, certsWrapEnd);
        if (certsSeq.tag != 0x30) return OcspError.UnexpectedTag;
        const certsEnd = bPos + certsSeq.len;
        var checked: usize = 0;
        while (bPos < certsEnd and checked < 8) : (checked += 1) {
            const cStart = bPos;
            const cTl = try readTagLenIn(basicDer, &bPos, certsEnd);
            if (cTl.tag != 0x30) return OcspError.UnexpectedTag;
            bPos += cTl.len;
            const respDer = basicDer[cStart..bPos];
            const respCert = certMod.X509Certificate.parseDer(respDer) catch continue;
            if (!respCert.isValidAt(nowSec)) continue;
            if (!hasOcspSigningEku(respCert)) continue;
            respCert.verifySignature(issuerCert.?, nowSec) catch continue;
            verifyOcspSignatureWithCert(respDer, sigAlgOid, tbsBytes, sigBytes) catch continue;
            return;
        }
    }

    return OcspError.InvalidSignature;
}

// Tests

test "generalized time parser" {
    const ts = parseGeneralizedTime("20261024120000Z");
    try std.testing.expect(ts != null);
    try std.testing.expect(ts.? > 1700000000);
    // Strict shape and calendar validation.
    try std.testing.expect(parseGeneralizedTime("20261324120000Z") == null);
    try std.testing.expect(parseGeneralizedTime("20260230120000Z") == null);
    try std.testing.expect(parseGeneralizedTime("20261024120000Zjunk") == null);
    try std.testing.expect(parseGeneralizedTime("2026102412000aZ") == null);
}

test "parse minimal successful ocsp response with good certificate" {
    const a = std.testing.allocator;

    // Minimal synthetic DER payload for OCSPResponse with good status and id-pkix-ocsp-basic OID
    const der = [_]u8{
        0x30, 0x52, // SEQUENCE of 82 bytes
        0x0A, 0x01, 0x00, // ENUMERATED 0 (successful)
        0xA0, 0x4D, // [0] ResponseBytes
        0x30, 0x4B, // SEQUENCE
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01, // OID id-pkix-ocsp-basic
        0x04, 0x3E, // OCTET STRING of BasicOCSPResponse
        0x30, 0x3C, // SEQUENCE
        0x30, 0x3A, // tbsResponseData SEQUENCE
        0x82, 0x04, 0x01, 0x02, 0x03, 0x04, // ResponderID byKey [2]
        0x18, 0x0F, '2', '0', '2', '6', '1', '0', '2', '4', '0', '0', '0', '0', '0', '0', 'Z', // producedAt
        0x30, 0x21, // responses SEQUENCE OF SingleResponse
        0x30, 0x1F, // SingleResponse
        0x30, 0x0A, // CertID
        0x06, 0x01, 0x00, // hashAlg
        0x04, 0x00, // nameHash
        0x04, 0x00, // keyHash
        0x02, 0x01, 0x42, // serial 0x42
        0x80, 0x00, // [0] IMPLICIT NULL -> good status!
        0x18, 0x0F, '2', '0', '2', '6', '1', '0', '2', '4', '0', '0', '0', '0', '0', '0', 'Z', // thisUpdate
    };

    var parsed = try parseOcspResponse(a, &der);
    defer parsed.deinit();

    try std.testing.expectEqual(OcspResponseStatus.successful, parsed.status);
    try std.testing.expectEqual(@as(usize, 1), parsed.responses.len);
    try std.testing.expectEqual(CertStatusKind.good, parsed.responses[0].status);
    try std.testing.expectEqual(@as(u8, 0x42), parsed.responses[0].serialNumber[0]);
    try std.testing.expect(parsed.matchesCertSerial(&.{ 0x00, 0x42 }));
    try std.testing.expect(!parsed.matchesCertSerial(&.{0x43}));
    try std.testing.expect(parsed.isAllGood());
}

test "parse revoked ocsp response" {
    const a = std.testing.allocator;

    const der = [_]u8{
        0x30, 0x52, // SEQUENCE
        0x0A, 0x01, 0x00, // ENUMERATED 0 (successful)
        0xA0, 0x4D, // [0] ResponseBytes
        0x30, 0x4B, // SEQUENCE
        0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01, // OID id-pkix-ocsp-basic
        0x04, 0x3E, // OCTET STRING
        0x30, 0x3C, // SEQUENCE
        0x30, 0x3A, // tbsResponseData SEQUENCE
        0x82, 0x04, 0x01, 0x02, 0x03, 0x04, // ResponderID
        0x18, 0x0F, '2', '0', '2', '6', '1', '0', '2', '4', '0', '0', '0', '0', '0', '0', 'Z', // producedAt
        0x30, 0x21, // responses SEQUENCE OF
        0x30, 0x1F, // SingleResponse
        0x30, 0x0A, // CertID
        0x06, 0x01,
        0x00, 0x04,
        0x00, 0x04,
        0x00, 0x02,
        0x01, 0x42,
        0x81, 0x00, // [1] IMPLICIT -> revoked status!
        0x18, 0x0F,
        '2',  '0',
        '2',  '6',
        '1',  '0',
        '2',  '4',
        '0',  '0',
        '0',  '0',
        '0',  '0',
        'Z',
    };

    var parsed = try parseOcspResponse(a, &der);
    defer parsed.deinit();

    try std.testing.expectEqual(CertStatusKind.revoked, parsed.responses[0].status);
    try std.testing.expect(!parsed.isAllGood());
}

test "parseOcspResponse rejects wrong OID and truncated certStatus" {
    const a = std.testing.allocator;
    const truncated = [_]u8{
        0x30, 0x41,
        0x0A, 0x01,
        0x00, 0xA0,
        0x3C, 0x30,
        0x3A, 0x06,
        0x09, 0x2B,
        0x06, 0x01,
        0x05, 0x05,
        0x07, 0x30,
        0x01, 0x01,
        0x04, 0x2D,
        0x30, 0x2B,
        0x30, 0x29,
        0x82, 0x04,
        0x01, 0x02,
        0x03, 0x04,
        0x18, 0x0F,
        '2',  '0',
        '2',  '6',
        '1',  '0',
        '2',  '4',
        '0',  '0',
        '0',  '0',
        '0',  '0',
        'Z',  0x30,
        0x10, 0x30,
        0x0E, 0x30,
        0x0A, 0x06,
        0x01, 0x00,
        0x04, 0x00,
        0x04, 0x00,
        0x02, 0x01,
        0x42, 0x80,
    };
    try std.testing.expectError(OcspError.InvalidDer, parseOcspResponse(a, &truncated));

    const wrongOid = [_]u8{
        0x30, 0x51,
        0x0A, 0x01,
        0x00, 0xA0,
        0x4C, 0x30,
        0x4A, 0x06,
        0x08, 0x2B,
        0x06, 0x01,
        0x05, 0x05,
        0x07, 0x30,
        0x01, 0x04,
        0x3E, 0x30,
        0x3C, 0x30,
        0x3A, 0x82,
        0x04, 0x01,
        0x02, 0x03,
        0x04, 0x18,
        0x0F, '2',
        '0',  '2',
        '6',  '1',
        '0',  '2',
        '4',  '0',
        '0',  '0',
        '0',  '0',
        '0',  'Z',
        0x30, 0x21,
        0x30, 0x1F,
        0x30, 0x0A,
        0x06, 0x01,
        0x00, 0x04,
        0x00, 0x04,
        0x00, 0x02,
        0x01, 0x42,
        0x80, 0x00,
        0x18, 0x0F,
        '2',  '0',
        '2',  '6',
        '1',  '0',
        '2',  '4',
        '0',  '0',
        '0',  '0',
        '0',  '0',
        'Z',
    };
    try std.testing.expectError(OcspError.UnexpectedTag, parseOcspResponse(a, &wrongOid));
}
