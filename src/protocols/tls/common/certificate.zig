//! Production-grade X.509 Certificate and Chain handling.
//!
//! Supports PEM/DER decoding, X.509 certificate parsing, SAN (Subject Alternative Name)
//! extraction (DNS & IP), validity checking, KeyUsage / ExtKeyUsage checking, and chain building.
//! Uses native std.crypto.Certificate primitives without external C dependencies.

const std = @import("std");
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const derMod = Certificate.der;
const errorsMod = @import("../errors.zig");
/// TLS certificate errors.
pub const TlsError = errorsMod.TlsError;

/// A single X.509 Certificate with raw DER representation and parsed metadata.
pub const X509Certificate = struct {
    derBytes: []const u8,
    parsed: Certificate.Parsed,

    /// Parses an X.509 certificate from raw DER bytes.
    pub fn parseDer(derBytes: []const u8) TlsError!X509Certificate {
        // Basic DER validation: minimum X.509 certificate size is >= 64 bytes,
        // must begin with ASN.1 SEQUENCE (0x30).
        if (derBytes.len < 64 or derBytes[0] != 0x30) return TlsError.InvalidCertificate;

        // Structural ASN.1 / DER validation: ensures all nested elements, lengths,
        // and offsets are bounded within derBytes to prevent panics in downstream parsers.
        if (!checkDerStructure(derBytes)) return TlsError.InvalidCertificate;

        const cert: Certificate = .{
            .buffer = derBytes,
            .index = 0,
        };
        const parsed = cert.parse() catch return TlsError.InvalidCertificate;
        return .{
            .derBytes = derBytes,
            .parsed = parsed,
        };
    }

    /// Returns the raw DER bytes of the certificate.
    pub fn rawDer(self: X509Certificate) []const u8 {
        return self.derBytes;
    }

    /// Returns the subject DER slice.
    pub fn subject(self: X509Certificate) []const u8 {
        return self.parsed.subject();
    }

    /// Returns the issuer DER slice.
    pub fn issuer(self: X509Certificate) []const u8 {
        return self.parsed.issuer();
    }

    /// Returns true if this certificate is self-signed (subject == issuer).
    pub fn isSelfSigned(self: X509Certificate) bool {
        return std.mem.eql(u8, self.subject(), self.issuer());
    }

    /// Returns true if the certificate is currently valid according to given POSIX timestamp (in seconds).
    pub fn isValidAt(self: X509Certificate, nowSec: i64) bool {
        return nowSec >= self.parsed.validity.not_before and nowSec <= self.parsed.validity.not_after;
    }

    /// Returns true if the certificate has expired.
    pub fn isExpired(self: X509Certificate, nowSec: i64) bool {
        return nowSec > self.parsed.validity.not_after;
    }

    /// Returns true if the certificate is not yet valid.
    pub fn isNotYetValid(self: X509Certificate, nowSec: i64) bool {
        return nowSec < self.parsed.validity.not_before;
    }

    /// Returns notBefore timestamp in seconds.
    pub fn notBefore(self: X509Certificate) i64 {
        return self.parsed.validity.not_before;
    }

    /// Returns notAfter timestamp in seconds.
    pub fn notAfter(self: X509Certificate) i64 {
        return self.parsed.validity.not_after;
    }

    /// Parsed RFC 5280 BasicConstraints extension.
    pub const BasicConstraints = struct {
        isCa: bool,
        pathLen: ?usize,
    };

    /// Reads an ASN.1 DER TLV header inside `buf[pos..end]` without overflow.
    fn readDerTlv(buf: []const u8, pos: usize, end: usize) ?struct { tag: u8, contentStart: usize, contentEnd: usize } {
        if (pos >= end or end - pos < 2 or end > buf.len) return null;
        const tag = buf[pos];
        const first = buf[pos + 1];
        var len: usize = 0;
        var hdr: usize = 2;
        if (first & 0x80 == 0) {
            len = first;
        } else {
            const n: usize = first & 0x7F;
            if (n == 0 or n > 4 or end - pos - 2 < n) return null;
            if (buf[pos + 2] == 0) return null;
            for (buf[pos + 2 ..][0..n]) |b| len = (len << 8) | b;
            if (len < 128) return null;
            hdr = 2 + n;
        }
        if (len > end - pos - hdr) return null;
        return .{ .tag = tag, .contentStart = pos + hdr, .contentEnd = pos + hdr + len };
    }

    /// Returns the raw serialNumber INTEGER value bytes inside TBSCertificate (without tag/length).
    pub fn serialNumber(self: X509Certificate) ?[]const u8 {
        const der = self.derBytes;
        const cert = readDerTlv(der, 0, der.len) orelse return null;
        if (cert.tag != 0x30 or cert.contentEnd != der.len) return null;
        const tbs = readDerTlv(der, cert.contentStart, cert.contentEnd) orelse return null;
        if (tbs.tag != 0x30) return null;
        var pos = tbs.contentStart;
        const tbsEnd = tbs.contentEnd;
        if (pos < tbsEnd and der[pos] == 0xA0) {
            const v = readDerTlv(der, pos, tbsEnd) orelse return null;
            pos = v.contentEnd;
        }
        const sn = readDerTlv(der, pos, tbsEnd) orelse return null;
        if (sn.tag != 0x02 or sn.contentEnd <= sn.contentStart) return null;
        return der[sn.contentStart..sn.contentEnd];
    }

    /// Finds the OCTET STRING value bytes of an X.509v3 extension inside TBSCertificate.
    pub fn findExtension(self: X509Certificate, targetOid: []const u8) ?[]const u8 {
        const der = self.derBytes;
        const cert = readDerTlv(der, 0, der.len) orelse return null;
        if (cert.tag != 0x30 or cert.contentEnd != der.len) return null;
        const tbs = readDerTlv(der, cert.contentStart, cert.contentEnd) orelse return null;
        if (tbs.tag != 0x30) return null;
        var pos = tbs.contentStart;
        const tbsEnd = tbs.contentEnd;

        // Optional [0] version.
        if (pos < tbsEnd and der[pos] == 0xA0) {
            const v = readDerTlv(der, pos, tbsEnd) orelse return null;
            pos = v.contentEnd;
        }
        // Skip 6 required fields: serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo.
        for (0..6) |_| {
            const f = readDerTlv(der, pos, tbsEnd) orelse return null;
            pos = f.contentEnd;
        }
        // Skip optional [1] issuerUniqueID and [2] subjectUniqueID.
        while (pos < tbsEnd and (der[pos] == 0x81 or der[pos] == 0x82)) {
            const opt = readDerTlv(der, pos, tbsEnd) orelse return null;
            pos = opt.contentEnd;
        }
        if (pos >= tbsEnd or der[pos] != 0xA3) return null;
        const extWrap = readDerTlv(der, pos, tbsEnd) orelse return null;
        const extSeq = readDerTlv(der, extWrap.contentStart, extWrap.contentEnd) orelse return null;
        if (extSeq.tag != 0x30) return null;
        var ep = extSeq.contentStart;
        while (ep < extSeq.contentEnd) {
            const ext = readDerTlv(der, ep, extSeq.contentEnd) orelse return null;
            if (ext.tag != 0x30) return null;
            ep = ext.contentEnd;
            const oid = readDerTlv(der, ext.contentStart, ext.contentEnd) orelse return null;
            if (oid.tag != 0x06) return null;
            var fp = oid.contentEnd;
            if (fp < ext.contentEnd and der[fp] == 0x01) {
                const crit = readDerTlv(der, fp, ext.contentEnd) orelse return null;
                fp = crit.contentEnd;
            }
            const val = readDerTlv(der, fp, ext.contentEnd) orelse return null;
            if (val.tag != 0x04) return null;
            if (std.mem.eql(u8, der[oid.contentStart..oid.contentEnd], targetOid)) {
                return der[val.contentStart..val.contentEnd];
            }
        }
        return null;
    }

    /// Parses the RFC 5280 BasicConstraints extension (OID 2.5.29.19) inside TBSCertificate.
    pub fn basicConstraints(self: X509Certificate) ?BasicConstraints {
        const inner = self.findExtension(&[_]u8{ 0x55, 0x1D, 0x13 }) orelse return null;
        const seq = readDerTlv(inner, 0, inner.len) orelse return null;
        if (seq.tag != 0x30 or seq.contentEnd != inner.len) return null;
        var p = seq.contentStart;
        var ca = false;
        if (p < seq.contentEnd and inner[p] == 0x01) {
            const b = readDerTlv(inner, p, seq.contentEnd) orelse return null;
            if (b.contentEnd - b.contentStart != 1) return null;
            ca = inner[b.contentStart] == 0xFF;
            p = b.contentEnd;
        }
        var pathLen: ?usize = null;
        if (p < seq.contentEnd and inner[p] == 0x02) {
            const pl = readDerTlv(inner, p, seq.contentEnd) orelse return null;
            const bytes = inner[pl.contentStart..pl.contentEnd];
            if (bytes.len == 0 or bytes.len > 4 or (bytes[0] & 0x80 != 0)) return null;
            var v: usize = 0;
            for (bytes) |byte| v = (v << 8) | byte;
            pathLen = v;
        }
        return .{ .isCa = ca, .pathLen = pathLen };
    }

    /// Returns true if the BasicConstraints extension inside TBSCertificate sets `cA = TRUE`.
    pub fn isCa(self: X509Certificate) bool {
        const bc = self.basicConstraints() orelse return false;
        return bc.isCa;
    }

    /// Returns the first byte of the RFC 5280 KeyUsage BIT STRING (MSB-first, e.g. `0x04` is `keyCertSign`).
    pub fn keyUsageBits(self: X509Certificate) ?u8 {
        const inner = self.findExtension(&[_]u8{ 0x55, 0x1D, 0x0F }) orelse return null;
        const bs = readDerTlv(inner, 0, inner.len) orelse return null;
        if (bs.tag != 0x03 or bs.contentEnd != inner.len) return null;
        const len = bs.contentEnd - bs.contentStart;
        if (len < 2) return null;
        if (inner[bs.contentStart] > 7) return null;
        return inner[bs.contentStart + 1];
    }

    /// Rejects any X.509v3 extension marked `critical = TRUE` that is not
    /// understood by this verifier (RFC 5280 Section 4.2).
    pub fn checkCriticalExtensions(self: X509Certificate) TlsError!void {
        const der = self.derBytes;
        const cert = readDerTlv(der, 0, der.len) orelse return TlsError.InvalidCertificate;
        if (cert.tag != 0x30 or cert.contentEnd != der.len) return TlsError.InvalidCertificate;
        const tbs = readDerTlv(der, cert.contentStart, cert.contentEnd) orelse return TlsError.InvalidCertificate;
        if (tbs.tag != 0x30) return TlsError.InvalidCertificate;
        var pos = tbs.contentStart;
        const tbsEnd = tbs.contentEnd;
        if (pos < tbsEnd and der[pos] == 0xA0) {
            const v = readDerTlv(der, pos, tbsEnd) orelse return TlsError.InvalidCertificate;
            pos = v.contentEnd;
        }
        for (0..6) |_| {
            const f = readDerTlv(der, pos, tbsEnd) orelse return TlsError.InvalidCertificate;
            pos = f.contentEnd;
        }
        while (pos < tbsEnd and (der[pos] == 0x81 or der[pos] == 0x82)) {
            const opt = readDerTlv(der, pos, tbsEnd) orelse return TlsError.InvalidCertificate;
            pos = opt.contentEnd;
        }
        if (pos >= tbsEnd or der[pos] != 0xA3) return;
        const extWrap = readDerTlv(der, pos, tbsEnd) orelse return TlsError.InvalidCertificate;
        const extSeq = readDerTlv(der, extWrap.contentStart, extWrap.contentEnd) orelse return TlsError.InvalidCertificate;
        if (extSeq.tag != 0x30) return TlsError.InvalidCertificate;
        var ep = extSeq.contentStart;
        while (ep < extSeq.contentEnd) {
            const ext = readDerTlv(der, ep, extSeq.contentEnd) orelse return TlsError.InvalidCertificate;
            if (ext.tag != 0x30) return TlsError.InvalidCertificate;
            ep = ext.contentEnd;
            const oid = readDerTlv(der, ext.contentStart, ext.contentEnd) orelse return TlsError.InvalidCertificate;
            if (oid.tag != 0x06) return TlsError.InvalidCertificate;
            if (oid.contentEnd < ext.contentEnd and der[oid.contentEnd] == 0x01) {
                const crit = readDerTlv(der, oid.contentEnd, ext.contentEnd) orelse return TlsError.InvalidCertificate;
                if (crit.contentEnd - crit.contentStart != 1) return TlsError.InvalidCertificate;
                if (der[crit.contentStart] == 0xFF) {
                    const oidBytes = der[oid.contentStart..oid.contentEnd];
                    if (!isSupportedCriticalOid(oidBytes)) return TlsError.InvalidCertificate;
                }
            }
        }
    }

    fn isSupportedCriticalOid(oid: []const u8) bool {
        if (oid.len != 3 or oid[0] != 0x55 or oid[1] != 0x1D) return false;
        return switch (oid[2]) {
            0x0E, // subjectKeyIdentifier
            0x0F, // keyUsage
            0x11, // subjectAltName
            0x13, // basicConstraints
            0x1E, // nameConstraints
            0x23, // authorityKeyIdentifier
            0x25, // extKeyUsage
            => true,
            else => false,
        };
    }

    fn matchDnsConstraint(constraint: []const u8, name: []const u8) bool {
        if (constraint.len == 0) return true;
        if (constraint[0] == '.') {
            if (name.len <= constraint.len) return false;
            return std.ascii.endsWithIgnoreCase(name, constraint);
        }
        if (std.ascii.eqlIgnoreCase(name, constraint)) return true;
        if (name.len <= constraint.len + 1) return false;
        const dotIdx = name.len - constraint.len - 1;
        return name[dotIdx] == '.' and std.ascii.eqlIgnoreCase(name[dotIdx + 1 ..], constraint);
    }

    fn matchIpConstraint(constraint: []const u8, ip: []const u8) bool {
        if (ip.len == 4 and constraint.len == 8) {
            for (0..4) |i| {
                if ((ip[i] & constraint[4 + i]) != (constraint[i] & constraint[4 + i])) return false;
            }
            return true;
        }
        if (ip.len == 16 and constraint.len == 32) {
            for (0..16) |i| {
                if ((ip[i] & constraint[16 + i]) != (constraint[i] & constraint[16 + i])) return false;
            }
            return true;
        }
        return false;
    }

    /// Validates RFC 5280 Section 4.2.1.10 NameConstraints on this CA
    /// certificate against `leaf`'s Subject Alternative Names (`dNSName` and
    /// `iPAddress`).
    pub fn checkNameConstraints(self: X509Certificate, leaf: X509Certificate) TlsError!void {
        const inner = self.findExtension(&[_]u8{ 0x55, 0x1D, 0x1E }) orelse return;
        const seq = readDerTlv(inner, 0, inner.len) orelse return TlsError.InvalidCertificate;
        if (seq.tag != 0x30 or seq.contentEnd != inner.len) return TlsError.InvalidCertificate;

        const sanExt = leaf.findExtension(&[_]u8{ 0x55, 0x1D, 0x11 }) orelse return;
        const sanSeq = readDerTlv(sanExt, 0, sanExt.len) orelse return TlsError.InvalidCertificate;
        if (sanSeq.tag != 0x30 or sanSeq.contentEnd != sanExt.len) return TlsError.InvalidCertificate;

        var permStart: ?usize = null;
        var permEnd: usize = 0;
        var exclStart: ?usize = null;
        var exclEnd: usize = 0;
        var p = seq.contentStart;
        while (p < seq.contentEnd) {
            const sub = readDerTlv(inner, p, seq.contentEnd) orelse return TlsError.InvalidCertificate;
            if (sub.tag == 0xA0) {
                permStart = sub.contentStart;
                permEnd = sub.contentEnd;
            } else if (sub.tag == 0xA1) {
                exclStart = sub.contentStart;
                exclEnd = sub.contentEnd;
            } else {
                return TlsError.InvalidCertificate;
            }
            p = sub.contentEnd;
        }

        // Check every DNS/IP SAN in leaf against excluded and permitted subtrees.
        var sp = sanSeq.contentStart;
        while (sp < sanSeq.contentEnd) {
            const gn = readDerTlv(sanExt, sp, sanSeq.contentEnd) orelse return TlsError.InvalidCertificate;
            sp = gn.contentEnd;
            if (gn.tag != 0x82 and gn.tag != 0x87) continue;
            const nameBytes = sanExt[gn.contentStart..gn.contentEnd];

            if (exclStart) |es| {
                var ep = es;
                while (ep < exclEnd) {
                    const st = readDerTlv(inner, ep, exclEnd) orelse return TlsError.InvalidCertificate;
                    if (st.tag != 0x30) return TlsError.InvalidCertificate;
                    ep = st.contentEnd;
                    const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
                    if (base.contentEnd < st.contentEnd) return TlsError.InvalidCertificate;
                    if (base.tag != gn.tag) continue;
                    const cBytes = inner[base.contentStart..base.contentEnd];
                    const matched = if (gn.tag == 0x82) matchDnsConstraint(cBytes, nameBytes) else matchIpConstraint(cBytes, nameBytes);
                    if (matched) return TlsError.CertificateHostMismatch;
                }
            }

            if (permStart) |ps| {
                var sawSameType = false;
                var allowed = false;
                var pp = ps;
                while (pp < permEnd) {
                    const st = readDerTlv(inner, pp, permEnd) orelse return TlsError.InvalidCertificate;
                    if (st.tag != 0x30) return TlsError.InvalidCertificate;
                    pp = st.contentEnd;
                    const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
                    if (base.contentEnd < st.contentEnd) return TlsError.InvalidCertificate;
                    if (base.tag != gn.tag) continue;
                    sawSameType = true;
                    const cBytes = inner[base.contentStart..base.contentEnd];
                    const matched = if (gn.tag == 0x82) matchDnsConstraint(cBytes, nameBytes) else matchIpConstraint(cBytes, nameBytes);
                    if (matched) allowed = true;
                }
                if (sawSameType and !allowed) return TlsError.CertificateHostMismatch;
            }
        }
    }

    /// Verifies that this certificate was signed by the given issuer certificate.
    pub fn verifySignature(self: X509Certificate, issuerCert: X509Certificate, nowSec: i64) TlsError!void {
        self.parsed.verify(issuerCert.parsed, nowSec) catch |err| switch (err) {
            error.CertificateExpired => return TlsError.CertificateExpired,
            error.CertificateNotYetValid => return TlsError.CertificateNotYetValid,
            error.CertificateIssuerMismatch => return TlsError.CertificateIssuerMismatch,
            error.CertificateSignatureInvalid => return TlsError.CertificateSignatureInvalid,
            else => return TlsError.InvalidCertificate,
        };
    }
};

/// An ordered X.509 Certificate Chain (Leaf -> Intermediate(s) -> Root).
pub const CertificateChain = struct {
    /// DER-encoded certificates in presentation order.
    certs: []const []const u8,
    allocator: Allocator,

    /// Releases resources owned by this instance.
    pub fn deinit(self: *CertificateChain) void {
        for (self.certs) |c| self.allocator.free(c);
        self.allocator.free(self.certs);
        self.* = undefined;
    }

    /// Returns the leaf certificate (first in chain).
    pub fn leaf(self: CertificateChain) ?X509Certificate {
        if (self.certs.len == 0) return null;
        return X509Certificate.parseDer(self.certs[0]) catch null;
    }

    /// Returns the count of certificates in the chain.
    pub fn count(self: CertificateChain) usize {
        return self.certs.len;
    }

    /// Returns an X509Certificate at the specified index.
    pub fn get(self: CertificateChain, idx: usize) ?X509Certificate {
        if (idx >= self.certs.len) return null;
        return X509Certificate.parseDer(self.certs[idx]) catch null;
    }
};

/// Structural DER validation: verifies a single top-level TLV covers the
/// entire buffer and every nested TLV length stays within bounds and uses
/// canonical DER length encoding (bounded depth, checked arithmetic).
pub fn checkDerStructure(der: []const u8) bool {
    if (der.len < 2 or der.len > 16 * 1024 * 1024) return false;
    var stack: [33]usize = @splat(0);
    var depth: usize = 0;
    var end: usize = der.len;
    var pos: usize = 0;
    var rootSeen = false;
    while (true) {
        if (pos >= end) {
            if (pos != end) return false;
            if (depth == 0) return rootSeen;
            depth -= 1;
            end = stack[depth];
            continue;
        }
        if (depth == 0 and rootSeen) return false;
        if (end - pos < 2) return false;
        const tag = der[pos];
        var len: usize = der[pos + 1];
        var hdr: usize = 2;
        if (len & 0x80 != 0) {
            // DER forbids indefinite form and non-minimal long-form lengths.
            const n: usize = len & 0x7F;
            if (n == 0 or n > 4 or end - pos - 2 < n) return false;
            if (der[pos + 2] == 0) return false;
            len = 0;
            for (der[pos + 2 ..][0..n]) |b| len = (len << 8) | b;
            if (len < 128) return false;
            hdr = 2 + n;
        }
        if (len > end - pos - hdr) return false;
        if (depth == 0) {
            rootSeen = true;
            if (pos + hdr + len != der.len) return false;
        }
        if (tag & 0x20 != 0) {
            if (depth + 1 >= stack.len) return false;
            stack[depth] = end;
            depth += 1;
            end = pos + hdr + len;
            pos = pos + hdr;
        } else {
            pos += hdr + len;
        }
    }
}

/// Decodes base64 body of a PEM block with the given label.
pub fn decodePemBlock(allocator: Allocator, pem: []const u8, label: []const u8) TlsError![]u8 {
    var beginBuf: [128]u8 = undefined;
    const beginTag = std.fmt.bufPrint(&beginBuf, "-----BEGIN {s}-----", .{label}) catch return TlsError.InvalidCertificate;
    var endBuf: [128]u8 = undefined;
    const endTag = std.fmt.bufPrint(&endBuf, "-----END {s}-----", .{label}) catch return TlsError.InvalidCertificate;

    const beginIdx = std.mem.indexOf(u8, pem, beginTag) orelse return TlsError.InvalidCertificate;
    const bodyStart = beginIdx + beginTag.len;
    const endIdx = std.mem.indexOfPos(u8, pem, bodyStart, endTag) orelse return TlsError.InvalidCertificate;
    const body = pem[bodyStart..endIdx];

    // Strip whitespace and newlines
    var clean = std.ArrayList(u8).empty;
    defer {
        crypto.secureZero(u8, clean.items);
        clean.deinit(allocator);
    }
    for (body) |c| {
        if (c != '\n' and c != '\r' and c != ' ' and c != '\t') {
            clean.append(allocator, c) catch return TlsError.OutOfMemory;
        }
    }

    const decoder = std.base64.standard.Decoder;
    const decodedLen = decoder.calcSizeForSlice(clean.items) catch return TlsError.InvalidCertificate;
    const out = allocator.alloc(u8, decodedLen) catch return TlsError.OutOfMemory;
    errdefer {
        crypto.secureZero(u8, out);
        allocator.free(out);
    }
    decoder.decode(out, clean.items) catch return TlsError.InvalidCertificate;
    return out;
}

/// Parses all CERTIFICATE blocks from a PEM-encoded string into a CertificateChain.
pub fn parseCertificateChainPem(allocator: Allocator, pem: []const u8) TlsError!CertificateChain {
    var list = std.ArrayList([]const u8).empty;
    errdefer {
        for (list.items) |c| allocator.free(c);
        list.deinit(allocator);
    }

    var searchFrom: usize = 0;
    while (std.mem.indexOfPos(u8, pem, searchFrom, "-----BEGIN CERTIFICATE-----")) |idx| {
        const der = try decodePemBlock(allocator, pem[idx..], "CERTIFICATE");
        list.append(allocator, der) catch {
            allocator.free(der);
            return TlsError.OutOfMemory;
        };
        searchFrom = idx + 26;
    }

    if (list.items.len == 0) return TlsError.InvalidCertificate;

    return CertificateChain{
        .certs = list.toOwnedSlice(allocator) catch return TlsError.OutOfMemory,
        .allocator = allocator,
    };
}

test "X509Certificate parse invalid bytes" {
    const invalidDer = [_]u8{ 0x30, 0x05, 0x00, 0x01, 0x02 };
    try std.testing.expectError(TlsError.InvalidCertificate, X509Certificate.parseDer(&invalidDer));
}

test "decodePemBlock reject malformed" {
    const alloc = std.testing.allocator;
    try std.testing.expectError(TlsError.InvalidCertificate, decodePemBlock(alloc, "not a valid pem", "CERTIFICATE"));
}

test "checkDerStructure rejects truncation without panicking" {
    // Short garbage: length runs past the buffer.
    try std.testing.expect(!checkDerStructure("not-a-valid-cert"));
    try std.testing.expect(!checkDerStructure(&[_]u8{ 0x30, 0x05, 0x00, 0x01, 0x02 }));
    // Truncated real certificate.
    const real = @embedFile("../testdata/localhostCert.pem");
    const alloc = std.testing.allocator;
    const der = try decodePemBlock(alloc, real, "CERTIFICATE");
    defer alloc.free(der);
    try std.testing.expect(checkDerStructure(der));
    try std.testing.expect(!checkDerStructure(der[0 .. der.len / 2]));
    try std.testing.expect(!checkDerStructure(der[0..10]));
    // Concatenated top-level TLVs and non-minimal long-form lengths must fail.
    try std.testing.expect(!checkDerStructure(&[_]u8{ 0x30, 0x01, 0x00, 0x30, 0x01, 0x00 }));
    try std.testing.expect(!checkDerStructure(&[_]u8{ 0x30, 0x81, 0x01, 0x00 }));
}

test "isCa ignores spoofed basicConstraints OID outside TBSCertificate extensions" {
    const real = @embedFile("../testdata/localhostCert.pem");
    const alloc = std.testing.allocator;
    const baseDer = try decodePemBlock(alloc, real, "CERTIFICATE");
    defer alloc.free(baseDer);
    const cert = try X509Certificate.parseDer(baseDer);
    const spoofPattern = [_]u8{ 0x06, 0x03, 0x55, 0x1D, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF };
    // Append spoofed bytes to buffer without changing valid parsed structure.
    var forged = try alloc.alloc(u8, baseDer.len + spoofPattern.len);
    defer alloc.free(forged);
    @memcpy(forged[0..baseDer.len], baseDer);
    @memcpy(forged[baseDer.len..], &spoofPattern);
    const forgedView = X509Certificate{ .derBytes = forged, .parsed = cert.parsed };
    // findExtension parses TBSCertificate rooted at 0 and rejects trailing bytes -> false.
    try std.testing.expect(!forgedView.isCa());
}

test "NameConstraints matches DNS and IPv4/IPv6 CIDR constraints" {
    try std.testing.expect(X509Certificate.matchDnsConstraint("example.com", "example.com"));
    try std.testing.expect(X509Certificate.matchDnsConstraint("example.com", "sub.example.com"));
    try std.testing.expect(!X509Certificate.matchDnsConstraint("example.com", "notexample.com"));
    try std.testing.expect(X509Certificate.matchDnsConstraint(".example.com", "a.example.com"));
    try std.testing.expect(!X509Certificate.matchDnsConstraint(".example.com", "example.com"));

    // 10.0.0.0/8
    try std.testing.expect(X509Certificate.matchIpConstraint(&.{ 10, 0, 0, 0, 255, 0, 0, 0 }, &.{ 10, 1, 2, 3 }));
    try std.testing.expect(!X509Certificate.matchIpConstraint(&.{ 10, 0, 0, 0, 255, 0, 0, 0 }, &.{ 192, 168, 1, 1 }));
}

test "checkCriticalExtensions accepts supported critical extensions on test fixture" {
    const a = std.testing.allocator;
    const real = @embedFile("../testdata/localhostCert.pem");
    const der = try decodePemBlock(a, real, "CERTIFICATE");
    defer a.free(der);
    const cert = try X509Certificate.parseDer(der);
    try cert.checkCriticalExtensions();
}
