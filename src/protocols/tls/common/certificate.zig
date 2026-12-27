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

    fn matchRfc822Constraint(constraint: []const u8, name: []const u8) bool {
        if (constraint.len == 0) return true;
        const nameAt = std.mem.lastIndexOfScalar(u8, name, '@') orelse return false;
        const nameLocal = name[0..nameAt];
        const nameHost = name[nameAt + 1 ..];
        if (std.mem.lastIndexOfScalar(u8, constraint, '@')) |cAt| {
            return std.mem.eql(u8, constraint[0..cAt], nameLocal) and
                std.ascii.eqlIgnoreCase(constraint[cAt + 1 ..], nameHost);
        }
        if (constraint[0] == '.') {
            return nameHost.len > constraint.len and std.ascii.endsWithIgnoreCase(nameHost, constraint);
        }
        return std.ascii.eqlIgnoreCase(nameHost, constraint);
    }

    fn extractUriHost(raw: []const u8) ?[]const u8 {
        const schemeEnd = std.mem.indexOf(u8, raw, "://") orelse return null;
        var rest = raw[schemeEnd + 3 ..];
        if (std.mem.indexOfAny(u8, rest, "/?#")) |end| rest = rest[0..end];
        if (std.mem.lastIndexOfScalar(u8, rest, '@')) |at| rest = rest[at + 1 ..];
        if (rest.len == 0) return null;
        if (rest[0] == '[') {
            const close = std.mem.indexOfScalar(u8, rest, ']') orelse return null;
            return rest[1..close];
        }
        if (std.mem.indexOfScalar(u8, rest, ':')) |colon| return rest[0..colon];
        return rest;
    }

    fn matchUriConstraint(constraint: []const u8, rawUri: []const u8) bool {
        if (constraint.len == 0) return true;
        const host = extractUriHost(rawUri) orelse return false;
        if (constraint[0] == '.') {
            return host.len > constraint.len and std.ascii.endsWithIgnoreCase(host, constraint);
        }
        return std.ascii.eqlIgnoreCase(host, constraint);
    }

    fn isDnStringTag(tag: u8) bool {
        return switch (tag) {
            0x0C, // UTF8String
            0x13, // PrintableString
            0x14, // TeletexString
            0x16, // IA5String
            0x1C, // UniversalString
            0x1E, // BMPString
            => true,
            else => false,
        };
    }

    fn isAsciiWs(c: u8) bool {
        return c == ' ' or c == '\t' or c == '\r' or c == '\n';
    }

    /// RFC 5280 §7.1 DN string comparison: trims leading/trailing whitespace,
    /// collapses internal whitespace runs to a single space, and ignores ASCII case.
    fn dnStringsEqual(a: []const u8, b: []const u8) bool {
        var i: usize = 0;
        var j: usize = 0;
        while (i < a.len and isAsciiWs(a[i])) i += 1;
        while (j < b.len and isAsciiWs(b[j])) j += 1;
        var aEnd = a.len;
        var bEnd = b.len;
        while (aEnd > i and isAsciiWs(a[aEnd - 1])) aEnd -= 1;
        while (bEnd > j and isAsciiWs(b[bEnd - 1])) bEnd -= 1;

        while (i < aEnd and j < bEnd) {
            const ca = a[i];
            const cb = b[j];
            if (isAsciiWs(ca) and isAsciiWs(cb)) {
                while (i < aEnd and isAsciiWs(a[i])) i += 1;
                while (j < bEnd and isAsciiWs(b[j])) j += 1;
                continue;
            }
            if (isAsciiWs(ca) != isAsciiWs(cb)) return false;
            if (std.ascii.toLower(ca) != std.ascii.toLower(cb)) return false;
            i += 1;
            j += 1;
        }
        return i == aEnd and j == bEnd;
    }

    fn dnAttrValuesEqual(cTag: u8, cVal: []const u8, tTag: u8, tVal: []const u8) bool {
        if (isDnStringTag(cTag) and isDnStringTag(tTag)) {
            return dnStringsEqual(cVal, tVal);
        }
        return cTag == tTag and std.mem.eql(u8, cVal, tVal);
    }

    /// True when every AttributeTypeAndValue in `cRdn` matches an entry in `tRdn`.
    fn rdnMatches(cRdn: []const u8, tRdn: []const u8) TlsError!bool {
        var cp: usize = 0;
        while (cp < cRdn.len) {
            const cAtv = readDerTlv(cRdn, cp, cRdn.len) orelse return TlsError.InvalidCertificate;
            if (cAtv.tag != 0x30) return TlsError.InvalidCertificate;
            cp = cAtv.contentEnd;
            const cOid = readDerTlv(cRdn, cAtv.contentStart, cAtv.contentEnd) orelse return TlsError.InvalidCertificate;
            if (cOid.tag != 0x06) return TlsError.InvalidCertificate;
            const cVal = readDerTlv(cRdn, cOid.contentEnd, cAtv.contentEnd) orelse return TlsError.InvalidCertificate;
            if (cVal.contentEnd != cAtv.contentEnd) return TlsError.InvalidCertificate;
            const cOidBytes = cRdn[cOid.contentStart..cOid.contentEnd];
            const cValBytes = cRdn[cVal.contentStart..cVal.contentEnd];

            var matched = false;
            var tp: usize = 0;
            while (tp < tRdn.len) {
                const tAtv = readDerTlv(tRdn, tp, tRdn.len) orelse return TlsError.InvalidCertificate;
                if (tAtv.tag != 0x30) return TlsError.InvalidCertificate;
                tp = tAtv.contentEnd;
                const tOid = readDerTlv(tRdn, tAtv.contentStart, tAtv.contentEnd) orelse return TlsError.InvalidCertificate;
                if (tOid.tag != 0x06) return TlsError.InvalidCertificate;
                const tVal = readDerTlv(tRdn, tOid.contentEnd, tAtv.contentEnd) orelse return TlsError.InvalidCertificate;
                if (tVal.contentEnd != tAtv.contentEnd) return TlsError.InvalidCertificate;
                if (std.mem.eql(u8, cOidBytes, tRdn[tOid.contentStart..tOid.contentEnd]) and
                    dnAttrValuesEqual(cVal.tag, cValBytes, tVal.tag, tRdn[tVal.contentStart..tVal.contentEnd]))
                {
                    matched = true;
                    break;
                }
            }
            if (!matched) return false;
        }
        return true;
    }

    /// RFC 5280 §4.2.1.10 directoryName prefix match: `constraintDer` and
    /// `targetDer` are raw DER `Name` SEQUENCEs (including outer 0x30 TLV).
    fn matchDirectoryNameConstraint(constraintDer: []const u8, targetDer: []const u8) TlsError!bool {
        const cSeq = readDerTlv(constraintDer, 0, constraintDer.len) orelse return TlsError.InvalidCertificate;
        if (cSeq.tag != 0x30 or cSeq.contentEnd != constraintDer.len) return TlsError.InvalidCertificate;
        const tSeq = readDerTlv(targetDer, 0, targetDer.len) orelse return TlsError.InvalidCertificate;
        if (tSeq.tag != 0x30 or tSeq.contentEnd != targetDer.len) return TlsError.InvalidCertificate;

        var cp = cSeq.contentStart;
        var tp = tSeq.contentStart;
        while (cp < cSeq.contentEnd) {
            if (tp >= tSeq.contentEnd) return false;
            const cRdn = readDerTlv(constraintDer, cp, cSeq.contentEnd) orelse return TlsError.InvalidCertificate;
            if (cRdn.tag != 0x31) return TlsError.InvalidCertificate;
            const tRdn = readDerTlv(targetDer, tp, tSeq.contentEnd) orelse return TlsError.InvalidCertificate;
            if (tRdn.tag != 0x31) return TlsError.InvalidCertificate;
            if (!(try rdnMatches(constraintDer[cRdn.contentStart..cRdn.contentEnd], targetDer[tRdn.contentStart..tRdn.contentEnd]))) {
                return false;
            }
            cp = cRdn.contentEnd;
            tp = tRdn.contentEnd;
        }
        return true;
    }

    fn validateSubtrees(inner: []const u8, start: usize, end: usize, hasDirName: *bool) TlsError!void {
        var pos = start;
        while (pos < end) {
            const st = readDerTlv(inner, pos, end) orelse return TlsError.InvalidCertificate;
            if (st.tag != 0x30) return TlsError.InvalidCertificate;
            pos = st.contentEnd;
            const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
            // RFC 5280 §4.2.1.10 forbids minimum/maximum usage in TLS certificates; fail closed.
            if (base.contentEnd < st.contentEnd) return TlsError.InvalidCertificate;
            if (base.tag == 0xA4) {
                hasDirName.* = true;
                // Validate the inner Name SEQUENCE up front so malformed constraints fail closed.
                const nameSeq = readDerTlv(inner, base.contentStart, base.contentEnd) orelse return TlsError.InvalidCertificate;
                if (nameSeq.tag != 0x30 or nameSeq.contentEnd != base.contentEnd) return TlsError.InvalidCertificate;
            }
        }
    }

    /// Validates RFC 5280 Section 4.2.1.10 NameConstraints on this CA
    /// certificate against `leaf`'s Subject DN and Subject Alternative Names.
    ///
    /// Enforces `dNSName` (0x82), `iPAddress` (0x87), `rfc822Name` (0x81),
    /// `uniformResourceIdentifier` (0x86), and `directoryName` (0xA4).
    /// Fails closed on any other constrained GeneralName type present in `leaf`.
    pub fn checkNameConstraints(self: X509Certificate, leaf: X509Certificate) TlsError!void {
        const inner = self.findExtension(&[_]u8{ 0x55, 0x1D, 0x1E }) orelse return;
        const seq = readDerTlv(inner, 0, inner.len) orelse return TlsError.InvalidCertificate;
        if (seq.tag != 0x30 or seq.contentEnd != inner.len) return TlsError.InvalidCertificate;

        var permStart: ?usize = null;
        var permEnd: usize = 0;
        var exclStart: ?usize = null;
        var exclEnd: usize = 0;
        var p = seq.contentStart;
        while (p < seq.contentEnd) {
            const sub = readDerTlv(inner, p, seq.contentEnd) orelse return TlsError.InvalidCertificate;
            if (sub.tag == 0xA0) {
                if (permStart != null) return TlsError.InvalidCertificate;
                permStart = sub.contentStart;
                permEnd = sub.contentEnd;
            } else if (sub.tag == 0xA1) {
                if (exclStart != null) return TlsError.InvalidCertificate;
                exclStart = sub.contentStart;
                exclEnd = sub.contentEnd;
            } else {
                return TlsError.InvalidCertificate;
            }
            p = sub.contentEnd;
        }

        var hasDirName = false;
        if (permStart) |ps| try validateSubtrees(inner, ps, permEnd, &hasDirName);
        if (exclStart) |es| try validateSubtrees(inner, es, exclEnd, &hasDirName);

        // RFC 5280 §4.2.1.10: directoryName constraints apply to Subject DN
        // (when non-empty) even if Subject Alternative Name is absent.
        if (hasDirName) {
            const subj = leaf.subject();
            if (subj.len > 0) {
                const subjSeq = readDerTlv(subj, 0, subj.len) orelse return TlsError.InvalidCertificate;
                if (subjSeq.tag == 0x30 and subjSeq.contentStart < subjSeq.contentEnd) {
                    if (exclStart) |es| {
                        var ep = es;
                        while (ep < exclEnd) {
                            const st = readDerTlv(inner, ep, exclEnd) orelse return TlsError.InvalidCertificate;
                            ep = st.contentEnd;
                            const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
                            if (base.tag != 0xA4) continue;
                            if (try matchDirectoryNameConstraint(inner[base.contentStart..base.contentEnd], subj)) {
                                return TlsError.CertificateHostMismatch;
                            }
                        }
                    }
                    if (permStart) |ps| {
                        var sawDir = false;
                        var allowed = false;
                        var pp = ps;
                        while (pp < permEnd) {
                            const st = readDerTlv(inner, pp, permEnd) orelse return TlsError.InvalidCertificate;
                            pp = st.contentEnd;
                            const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
                            if (base.tag != 0xA4) continue;
                            sawDir = true;
                            if (try matchDirectoryNameConstraint(inner[base.contentStart..base.contentEnd], subj)) {
                                allowed = true;
                            }
                        }
                        if (sawDir and !allowed) return TlsError.CertificateHostMismatch;
                    }
                }
            }
        }

        const sanExt = leaf.findExtension(&[_]u8{ 0x55, 0x1D, 0x11 }) orelse return;
        const sanSeq = readDerTlv(sanExt, 0, sanExt.len) orelse return TlsError.InvalidCertificate;
        if (sanSeq.tag != 0x30 or sanSeq.contentEnd != sanExt.len) return TlsError.InvalidCertificate;

        // Check every SAN in leaf against excluded and permitted subtrees.
        var sp = sanSeq.contentStart;
        while (sp < sanSeq.contentEnd) {
            const gn = readDerTlv(sanExt, sp, sanSeq.contentEnd) orelse return TlsError.InvalidCertificate;
            sp = gn.contentEnd;
            const nameBytes = sanExt[gn.contentStart..gn.contentEnd];
            const supported = gn.tag == 0x81 or gn.tag == 0x82 or gn.tag == 0x86 or gn.tag == 0x87 or gn.tag == 0xA4;

            if (exclStart) |es| {
                var ep = es;
                while (ep < exclEnd) {
                    const st = readDerTlv(inner, ep, exclEnd) orelse return TlsError.InvalidCertificate;
                    ep = st.contentEnd;
                    const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
                    if (base.tag != gn.tag) continue;
                    if (!supported) return TlsError.CertificateHostMismatch;
                    const cBytes = inner[base.contentStart..base.contentEnd];
                    const matched = switch (gn.tag) {
                        0x81 => matchRfc822Constraint(cBytes, nameBytes),
                        0x82 => matchDnsConstraint(cBytes, nameBytes),
                        0x86 => matchUriConstraint(cBytes, nameBytes),
                        0x87 => matchIpConstraint(cBytes, nameBytes),
                        0xA4 => try matchDirectoryNameConstraint(cBytes, nameBytes),
                        else => unreachable,
                    };
                    if (matched) return TlsError.CertificateHostMismatch;
                }
            }

            if (permStart) |ps| {
                var sawSameType = false;
                var allowed = false;
                var pp = ps;
                while (pp < permEnd) {
                    const st = readDerTlv(inner, pp, permEnd) orelse return TlsError.InvalidCertificate;
                    pp = st.contentEnd;
                    const base = readDerTlv(inner, st.contentStart, st.contentEnd) orelse return TlsError.InvalidCertificate;
                    if (base.tag != gn.tag) continue;
                    if (!supported) return TlsError.CertificateHostMismatch;
                    sawSameType = true;
                    const cBytes = inner[base.contentStart..base.contentEnd];
                    const matched = switch (gn.tag) {
                        0x81 => matchRfc822Constraint(cBytes, nameBytes),
                        0x82 => matchDnsConstraint(cBytes, nameBytes),
                        0x86 => matchUriConstraint(cBytes, nameBytes),
                        0x87 => matchIpConstraint(cBytes, nameBytes),
                        0xA4 => try matchDirectoryNameConstraint(cBytes, nameBytes),
                        else => unreachable,
                    };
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

test "NameConstraints matches DNS, IPv4/IPv6 CIDR, rfc822Name, and URI constraints" {
    try std.testing.expect(X509Certificate.matchDnsConstraint("example.com", "example.com"));
    try std.testing.expect(X509Certificate.matchDnsConstraint("example.com", "sub.example.com"));
    try std.testing.expect(!X509Certificate.matchDnsConstraint("example.com", "notexample.com"));
    try std.testing.expect(X509Certificate.matchDnsConstraint(".example.com", "a.example.com"));
    try std.testing.expect(!X509Certificate.matchDnsConstraint(".example.com", "example.com"));

    // 10.0.0.0/8
    try std.testing.expect(X509Certificate.matchIpConstraint(&.{ 10, 0, 0, 0, 255, 0, 0, 0 }, &.{ 10, 1, 2, 3 }));
    try std.testing.expect(!X509Certificate.matchIpConstraint(&.{ 10, 0, 0, 0, 255, 0, 0, 0 }, &.{ 192, 168, 1, 1 }));

    // rfc822Name
    try std.testing.expect(X509Certificate.matchRfc822Constraint("example.com", "alice@EXAMPLE.COM"));
    try std.testing.expect(X509Certificate.matchRfc822Constraint(".example.com", "alice@mail.example.com"));
    try std.testing.expect(!X509Certificate.matchRfc822Constraint(".example.com", "alice@example.com"));
    try std.testing.expect(X509Certificate.matchRfc822Constraint("Alice@example.com", "Alice@EXAMPLE.COM"));
    try std.testing.expect(!X509Certificate.matchRfc822Constraint("Alice@example.com", "alice@example.com"));

    // URI
    try std.testing.expect(X509Certificate.matchUriConstraint("example.com", "https://user@example.com:8443/path"));
    try std.testing.expect(X509Certificate.matchUriConstraint(".example.com", "https://api.example.com/v1"));
    try std.testing.expect(!X509Certificate.matchUriConstraint(".example.com", "https://example.com/v1"));
    try std.testing.expect(!X509Certificate.matchUriConstraint("example.com", "not-a-uri"));
}

test "NameConstraints fails closed on directoryName and duplicate subtrees" {
    const a = std.testing.allocator;
    const real = @embedFile("../testdata/localhostCert.pem");
    const baseDer = try decodePemBlock(a, real, "CERTIFICATE");
    defer a.free(baseDer);
    const leaf = try X509Certificate.parseDer(baseDer);

    // Helper builds a minimal DER cert whose TBS extensions contain `extVal`.
    const mkCa = struct {
        fn build(alloc: Allocator, extVal: []const u8) ![]u8 {
            // ext = SEQUENCE { OID 2.5.29.30, OCTET STRING extVal }
            var ext = std.ArrayList(u8).empty;
            defer ext.deinit(alloc);
            try ext.appendSlice(alloc, &.{ 0x06, 0x03, 0x55, 0x1D, 0x1E, 0x04, @intCast(extVal.len) });
            try ext.appendSlice(alloc, extVal);
            var exts = std.ArrayList(u8).empty;
            defer exts.deinit(alloc);
            try exts.appendSlice(alloc, &.{ 0x30, @intCast(ext.items.len) });
            try exts.appendSlice(alloc, ext.items);
            var extsSeq = std.ArrayList(u8).empty;
            defer extsSeq.deinit(alloc);
            try extsSeq.appendSlice(alloc, &.{ 0x30, @intCast(exts.items.len) });
            try extsSeq.appendSlice(alloc, exts.items);
            var extWrap = std.ArrayList(u8).empty;
            defer extWrap.deinit(alloc);
            try extWrap.appendSlice(alloc, &.{ 0xA3, @intCast(extsSeq.items.len) });
            try extWrap.appendSlice(alloc, extsSeq.items);
            // 6 minimal TBS fields + [3] extensions
            const fields = [_]u8{ 0x02, 1, 1, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0 };
            var tbs = std.ArrayList(u8).empty;
            defer tbs.deinit(alloc);
            try tbs.appendSlice(alloc, &.{ 0x30, @intCast(fields.len + extWrap.items.len) });
            try tbs.appendSlice(alloc, &fields);
            try tbs.appendSlice(alloc, extWrap.items);
            var cert = std.ArrayList(u8).empty;
            defer cert.deinit(alloc);
            try cert.appendSlice(alloc, &.{ 0x30, @intCast(tbs.items.len) });
            try cert.appendSlice(alloc, tbs.items);
            return cert.toOwnedSlice(alloc);
        }
    }.build;

    // permittedSubtrees containing malformed empty directoryName [4] (0xA4 0x00) -> fail closed.
    const dirNameNc = [_]u8{ 0x30, 0x06, 0xA0, 0x04, 0x30, 0x02, 0xA4, 0x00 };
    const caDirDer = try mkCa(a, &dirNameNc);
    defer a.free(caDirDer);
    const caDir = X509Certificate{ .derBytes = caDirDer, .parsed = leaf.parsed };
    try std.testing.expectError(TlsError.InvalidCertificate, caDir.checkNameConstraints(leaf));

    // Duplicate permittedSubtrees [0] -> InvalidCertificate.
    const dupPermNc = [_]u8{ 0x30, 0x04, 0xA0, 0x00, 0xA0, 0x00 };
    const caDupDer = try mkCa(a, &dupPermNc);
    defer a.free(caDupDer);
    const caDup = X509Certificate{ .derBytes = caDupDer, .parsed = leaf.parsed };
    try std.testing.expectError(TlsError.InvalidCertificate, caDup.checkNameConstraints(leaf));

    // Valid directoryName constraint: match + mismatch + case/whitespace canonicalization.
    // C=US, O=Example Org
    const cPrefix = [_]u8{
        0x30, 0x20,
        0x31, 0x0B,
        0x30, 0x09,
        0x06, 0x03,
        0x55, 0x04,
        0x06, 0x13,
        0x02, 'U',
        'S',  0x31,
        0x11, 0x30,
        0x0F, 0x06,
        0x03, 0x55,
        0x04, 0x0A,
        0x0C, 0x08,
        ' ',  'e',
        'x',  ' ',
        ' ',  'o',
        'r',  'g',
    };
    const tMatch = [_]u8{
        0x30, 0x1E,
        0x31, 0x0B,
        0x30, 0x09,
        0x06, 0x03,
        0x55, 0x04,
        0x06, 0x13,
        0x02, 'u',
        's',  0x31,
        0x0F, 0x30,
        0x0D, 0x06,
        0x03, 0x55,
        0x04, 0x0A,
        0x13, 0x06,
        'E',  'X',
        ' ',  'O',
        'R',  'G',
    };
    const tMismatch = [_]u8{
        0x30, 0x0D,
        0x31, 0x0B,
        0x30, 0x09,
        0x06, 0x03,
        0x55, 0x04,
        0x06, 0x13,
        0x02, 'D',
        'E',
    };
    try std.testing.expect(try X509Certificate.matchDirectoryNameConstraint(&cPrefix, &tMatch));
    try std.testing.expect(!(try X509Certificate.matchDirectoryNameConstraint(&cPrefix, &tMismatch)));
}

test "checkCriticalExtensions accepts supported critical extensions on test fixture" {
    const a = std.testing.allocator;
    const real = @embedFile("../testdata/localhostCert.pem");
    const der = try decodePemBlock(a, real, "CERTIFICATE");
    defer a.free(der);
    const cert = try X509Certificate.parseDer(der);
    try cert.checkCriticalExtensions();
}
