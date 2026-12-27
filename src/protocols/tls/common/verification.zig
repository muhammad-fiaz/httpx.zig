//! Strict X.509 Certificate and Hostname Verification per RFC 6125 and RFC 5280.
//!
//! Enforces:
//!   - Strict wildcard matching (leftmost label only, no matching across dots e.g. *.example.com).
//!   - IP address SAN matching without wildcard support.
//!   - Validity period checks (notBefore <= now <= notAfter).
//!   - BasicConstraints CA verification for intermediate certificates.
//!   - Complete chain verification against a TrustStore.

const std = @import("std");
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const certMod = @import("certificate.zig");
const trustStoreMod = @import("trust.zig");
const transportMod = @import("transport.zig");
const clockMod = @import("../../../common/root.zig").clock;
const addressMod = @import("../../../net/address.zig");
const errorsMod = @import("../errors.zig");
/// TLS certificate verification errors.
pub const TlsError = errorsMod.TlsError;

/// Verifies a presented server chain (DER list) against the configured
/// trust with hostname checks. Shared by the TCP and QUIC native TLS
/// clients so both enforce identical policy:
/// `.none` skips verification (explicit opt-out); `.selfSigned`
/// accepts a single self-signed leaf; `.caBundle` anchors in the custom
/// CA PEM or, without one, the system trust store. The hostname (DNS
/// name or IP literal) is always checked unless skipped.
pub fn verifyServerChain(
    allocator: Allocator,
    io: std.Io,
    mode: transportMod.VerifyMode,
    caPem: ?[]const u8,
    host: []const u8,
    ders: []const []const u8,
) !void {
    if (mode == .none) return;
    if (ders.len == 0) return error.MissingCertificate;
    var store = trustStoreMod.TrustStore.init(allocator, io);
    defer store.deinit();
    switch (mode) {
        .none => unreachable,
        .selfSigned => {
            store.mode = .selfSigned;
        },
        .caBundle => {
            if (caPem) |pem| {
                var searchFrom: usize = 0;
                var blocks: usize = 0;
                while (std.mem.indexOfPos(u8, pem, searchFrom, "-----BEGIN CERTIFICATE-----")) |idx| {
                    const der = certMod.decodePemBlock(allocator, pem[idx..], "CERTIFICATE") catch return error.CertificateUntrusted;
                    defer allocator.free(der);
                    if (!certMod.checkDerStructure(der)) return error.CertificateUntrusted;
                    blocks += 1;
                    searchFrom = idx + 26;
                }
                if (blocks == 0) return error.CertificateUntrusted;
                store.addCertPem(pem) catch return error.CertificateUntrusted;
            } else {
                store.loadSystemTrust() catch return error.CertificateUntrusted;
            }
        },
    }
    const chain = certMod.CertificateChain{ .certs = ders, .allocator = allocator };
    const nowSec: i64 = @divFloor(clockMod.millisNow(io), 1000);
    verifyCertificateChain(chain, &store, host, nowSec) catch |e| switch (e) {
        error.CertificateExpired => return error.CertificateExpired,
        error.CertificateHostMismatch, error.HostnameMismatch => return error.CertificateHostMismatch,
        error.CertificateUntrusted => return error.CertificateUntrusted,
        else => return error.TlsHandshakeFailed,
    };
}

/// Walks the ASN.1 DER X.509 Certificate structure and returns the raw
/// `SubjectPublicKeyInfo` SEQUENCE TLV bytes for RFC 7469 SPKI pinning.
pub fn extractSpkiDer(certDer: []const u8) TlsError![]const u8 {
    // Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
    var pos: usize = 0;
    if (pos >= certDer.len or certDer[pos] != 0x30) return TlsError.InvalidCertificate;
    pos += 1;
    const certLen = derLen(certDer, &pos) orelse return TlsError.InvalidCertificate;
    if (certLen > certDer.len - pos) return TlsError.InvalidCertificate;

    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
    if (pos >= certDer.len or certDer[pos] != 0x30) return TlsError.InvalidCertificate;
    pos += 1;
    const tbsLen = derLen(certDer, &pos) orelse return TlsError.InvalidCertificate;
    if (tbsLen > certDer.len - pos) return TlsError.InvalidCertificate;
    const tbsEnd = pos + tbsLen;

    // Optional [0] EXPLICIT version (tag 0xA0)
    if (pos < tbsEnd and certDer[pos] == 0xA0) {
        pos += 1;
        const vLen = derLen(certDer, &pos) orelse return TlsError.InvalidCertificate;
        if (vLen > tbsEnd - pos) return TlsError.InvalidCertificate;
        pos += vLen;
    }

    // Skip 5 required fields: serialNumber, signature, issuer, validity, subject
    for (0..5) |_| {
        if (pos >= tbsEnd) return TlsError.InvalidCertificate;
        pos += 1; // tag
        const flen = derLen(certDer, &pos) orelse return TlsError.InvalidCertificate;
        if (flen > tbsEnd - pos) return TlsError.InvalidCertificate;
        pos += flen;
    }

    // Field 6: subjectPublicKeyInfo SEQUENCE
    const spkiStart = pos;
    if (pos >= tbsEnd or certDer[pos] != 0x30) return TlsError.InvalidCertificate;
    pos += 1;
    const spkiLen = derLen(certDer, &pos) orelse return TlsError.InvalidCertificate;
    if (spkiLen > tbsEnd - pos) return TlsError.InvalidCertificate;
    const spkiEnd = pos + spkiLen;
    return certDer[spkiStart..spkiEnd];
}

/// Computes the SHA-256 hash of a DER X.509 certificate's `SubjectPublicKeyInfo`.
pub fn spkiSha256(certDer: []const u8) TlsError![32]u8 {
    const spki = try extractSpkiDer(certDer);
    var digest: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash(spki, &digest, .{});
    return digest;
}

/// Enforces SPKI SHA-256 pinning against a presented certificate chain.
/// Passes when `pins` is empty or any certificate in `ders` matches any pin.
pub fn verifySpkiPin(ders: []const []const u8, pins: []const [32]u8) TlsError!void {
    if (pins.len == 0) return;
    for (ders) |der| {
        const hash = spkiSha256(der) catch continue;
        for (pins) |pin| {
            if (crypto.timing_safe.eql([32]u8, hash, pin)) return;
        }
    }
    return TlsError.CertificateUntrusted;
}

/// Validates whether a DNS pattern matches a target hostname per RFC 6125.
pub fn matchDnsPattern(pattern: []const u8, hostname: []const u8) bool {
    if (pattern.len == 0 or hostname.len == 0) return false;

    // Exact case-insensitive match
    if (std.ascii.eqlIgnoreCase(pattern, hostname)) return true;

    // Wildcard matching: only valid if pattern starts with "*."
    if (pattern.len >= 3 and pattern[0] == '*' and pattern[1] == '.') {
        const patternSuffix = pattern[1..]; // e.g. ".example.com"

        // Hostname must be longer than the suffix
        if (hostname.len <= patternSuffix.len) return false;

        // Hostname must end with patternSuffix case-insensitively
        const hostSuffix = hostname[hostname.len - patternSuffix.len ..];
        if (!std.ascii.eqlIgnoreCase(hostSuffix, patternSuffix)) return false;

        // The prefix matched by "*" must be a single label (no dots)
        const hostPrefix = hostname[0 .. hostname.len - patternSuffix.len];
        if (hostPrefix.len == 0) return false;
        if (std.mem.indexOfScalar(u8, hostPrefix, '.') != null) {
            // Cannot match across dots (e.g. *.example.com does not match a.b.example.com)
            return false;
        }

        return true;
    }

    return false;
}

/// Verifies whether the given target hostname matches the parsed certificate SANs or Common Name.
/// IP literals are matched against iPAddress SAN entries (which
/// `std.crypto.Certificate.Parsed.verifyHostName` does not cover);
/// DNS names go through std's RFC 6125 verification.
pub fn verifyHostname(parsed: Certificate.Parsed, targetHost: []const u8) TlsError!void {
    if (targetHost.len == 0) return TlsError.HostnameMismatch;

    // Split and validate host/port: [v6]:port, host:port (single colon),
    // or bare host. Do not silently discard malformed suffixes such as
    // `[::1]attacker` or `example.com:not-a-port` before identity checking.
    var hostOnly = targetHost;
    if (targetHost[0] == '[') {
        const close = std.mem.indexOfScalar(u8, targetHost, ']') orelse return TlsError.HostnameMismatch;
        hostOnly = targetHost[1..close];
        if (parseIpLiteral(hostOnly) == null) return TlsError.HostnameMismatch;
        const suffix = targetHost[close + 1 ..];
        if (suffix.len > 0 and !validPortSuffix(suffix)) return TlsError.HostnameMismatch;
    } else if (std.mem.count(u8, targetHost, ":") == 1) {
        const colon = std.mem.indexOfScalar(u8, targetHost, ':').?;
        hostOnly = targetHost[0..colon];
        if (!validPortSuffix(targetHost[colon..])) return TlsError.HostnameMismatch;
    }
    if (hostOnly.len == 0) return TlsError.HostnameMismatch;

    // IP literal targets must match an iPAddress SAN (RFC 6125 Section 6.4.4);
    // DNS matching never applies to them.
    if (parseIpLiteral(hostOnly)) |ip| {
        if (sanHasIp(parsed, ip)) return;
        return TlsError.CertificateHostMismatch;
    }

    // Use std.crypto.Certificate.Parsed hostname verification.
    parsed.verifyHostName(hostOnly) catch |err| switch (err) {
        error.CertificateHostMismatch => return TlsError.CertificateHostMismatch,
        error.CertificateFieldHasInvalidLength => return TlsError.HostnameMismatch,
    };
}

fn validPortSuffix(suffix: []const u8) bool {
    if (suffix.len < 2 or suffix[0] != ':') return false;
    const port = std.fmt.parseInt(u16, suffix[1..], 10) catch return false;
    _ = port;
    return true;
}

/// Parsed IP literal: 4 bytes for IPv4, 16 for IPv6, or null.
pub const ParsedIp = union(enum) {
    /// Parsed ipv4 address bytes.
    v4: [4]u8,
    /// Parsed ipv6 address bytes.
    v6: [16]u8,
};

/// Parses IP Literal.
pub fn parseIpLiteral(text: []const u8) ?ParsedIp {
    if (addressMod.parseIp4Bytes(text)) |b| return .{ .v4 = b };
    // Scoped literals are not valid certificate identities.
    if (std.mem.indexOfScalar(u8, text, '%') != null) return null;
    const v6 = std.Io.net.Ip6Address.parse(text, 0) catch return null;
    return .{ .v6 = v6.bytes };
}

/// True when the certificate's SAN extension carries an iPAddress entry
/// equal to `ip` (4-byte IPv4 or 16-byte IPv6).
fn sanHasIp(parsed: Certificate.Parsed, ip: ParsedIp) bool {
    const san = parsed.subjectAltName();
    if (san.len == 0) return false;
    // GeneralNames is a SEQUENCE of [n] context-specific tags (or, rarely,
    // the bare content riding without its header — accept both layouts).
    var pos: usize = 0;
    var end = san.len;
    if (san.len >= 2 and san[0] == 0x30) {
        pos += 1;
        const seqLen = derLen(san, &pos) orelse return false;
        if (seqLen > san.len - pos) return false;
        end = pos + seqLen;
    }
    while (pos + 2 <= end) {
        const tag = san[pos];
        const isIp = (tag & 0x1F) == 7 and (tag & 0xC0) == 0x80;
        pos += 1;
        const fieldLen = derLen(san, &pos) orelse return false;
        if (fieldLen > end - pos) return false;
        if (isIp) {
            const val = san[pos..][0..fieldLen];
            switch (ip) {
                .v4 => |b| if (fieldLen == 4 and std.mem.eql(u8, val, &b)) return true,
                .v6 => |b| if (fieldLen == 16 and std.mem.eql(u8, val, &b)) return true,
            }
        }
        pos += fieldLen;
    }
    return false;
}

/// Reads a DER length at `pos` (short or long form), advancing past it.
fn derLen(data: []const u8, pos: *usize) ?usize {
    if (pos.* >= data.len) return null;
    const first = data[pos.*];
    pos.* += 1;
    if (first & 0x80 == 0) return first;
    const n: usize = first & 0x7F;
    if (n == 0 or n > 4 or data.len - pos.* < n) return null;
    if (data[pos.*] == 0) return null;
    var len: usize = 0;
    for (data[pos.*..][0..n]) |b| len = (len << 8) | b;
    if (len < 128) return null;
    pos.* += n;
    return len;
}

const maxChainDepth: usize = 16;

/// Verifies a presented server chain against a caller-owned `Certificate.Bundle`.
/// Acquires `bundleLock` in shared mode when provided.
pub fn verifyServerChainWithBundle(
    allocator: Allocator,
    io: std.Io,
    bundle: *std.crypto.Certificate.Bundle,
    bundleLock: ?*std.Io.RwLock,
    host: []const u8,
    ders: []const []const u8,
) !void {
    if (ders.len == 0) return error.MissingCertificate;
    const chain = certMod.CertificateChain{ .certs = ders, .allocator = allocator };
    const nowSec: i64 = @divFloor(clockMod.millisNow(io), 1000);
    if (bundleLock) |lock| {
        lock.lockShared(io) catch return error.TlsHandshakeFailed;
        defer lock.unlockShared(io);
        verifyCertificateChainWithBundle(chain, bundle, host, nowSec) catch |e| switch (e) {
            error.CertificateExpired => return error.CertificateExpired,
            error.CertificateHostMismatch, error.HostnameMismatch => return error.CertificateHostMismatch,
            error.CertificateUntrusted => return error.CertificateUntrusted,
            else => return error.TlsHandshakeFailed,
        };
        return;
    }
    verifyCertificateChainWithBundle(chain, bundle, host, nowSec) catch |e| switch (e) {
        error.CertificateExpired => return error.CertificateExpired,
        error.CertificateHostMismatch, error.HostnameMismatch => return error.CertificateHostMismatch,
        error.CertificateUntrusted => return error.CertificateUntrusted,
        else => return error.TlsHandshakeFailed,
    };
}

/// Verifies a complete certificate chain against a trust store and hostname.
pub fn verifyCertificateChain(
    chain: certMod.CertificateChain,
    trustStore: *trustStoreMod.TrustStore,
    targetHost: ?[]const u8,
    nowSec: i64,
) TlsError!void {
    const current = try verifyChainLinks(chain, targetHost, nowSec, trustStore.mode == .none, trustStore.mode == .selfSigned) orelse return;
    try trustStore.verify(current.parsed, nowSec);
}

/// Verifies a complete certificate chain against a `std.crypto.Certificate.Bundle` and hostname.
pub fn verifyCertificateChainWithBundle(
    chain: certMod.CertificateChain,
    bundle: *const crypto.Certificate.Bundle,
    targetHost: ?[]const u8,
    nowSec: i64,
) TlsError!void {
    const current = try verifyChainLinks(chain, targetHost, nowSec, false, false) orelse return;
    bundle.verify(current.parsed, nowSec) catch |err| switch (err) {
        error.CertificateExpired => return TlsError.CertificateExpired,
        error.CertificateNotYetValid => return TlsError.CertificateNotYetValid,
        error.CertificateIssuerNotFound => return TlsError.CertificateUntrusted,
        error.CertificateSignatureInvalid => return TlsError.CertificateSignatureInvalid,
        else => return TlsError.InvalidCertificateChain,
    };
}

fn verifyChainLinks(
    chain: certMod.CertificateChain,
    targetHost: ?[]const u8,
    nowSec: i64,
    skipTrust: bool,
    allowSelfSigned: bool,
) TlsError!?certMod.X509Certificate {
    if (chain.count() == 0 or chain.count() > maxChainDepth) return TlsError.InvalidCertificateChain;

    // 1. Verify leaf certificate
    const leaf = chain.leaf() orelse return TlsError.InvalidCertificate;
    try leaf.checkCriticalExtensions();

    // Check validity period
    if (leaf.isNotYetValid(nowSec)) return TlsError.CertificateNotYetValid;
    if (leaf.isExpired(nowSec)) return TlsError.CertificateExpired;

    // Check hostname
    if (targetHost) |host| {
        try verifyHostname(leaf.parsed, host);
    }

    // If trust store mode is none, skip root anchor verification
    if (skipTrust) return null;

    // If self-signed mode and single certificate, verify its self-signature.
    if (allowSelfSigned and chain.count() == 1 and leaf.isSelfSigned()) {
        try leaf.verifySignature(leaf, nowSec);
        return null;
    }

    // Verify chain signatures up to trust anchor
    var current = leaf;
    var nonSelfIssuedIntermediates: usize = 0;
    var i: usize = 1;
    while (i < chain.count()) : (i += 1) {
        const issuerCert = chain.get(i) orelse return TlsError.InvalidCertificateChain;
        try issuerCert.checkCriticalExtensions();

        // Intermediate certificate must be a CA with pathLenConstraint respected.
        const bc = issuerCert.basicConstraints() orelse return TlsError.InvalidCertificateChain;
        if (!bc.isCa) return TlsError.InvalidCertificateChain;
        if (bc.pathLen) |limit| {
            if (nonSelfIssuedIntermediates > limit) return TlsError.InvalidCertificateChain;
        }
        // RFC 5280 §4.2.1.3: if KeyUsage is present on a CA cert, keyCertSign (bit 5, 0x04) must be set.
        if (issuerCert.keyUsageBits()) |ku| {
            if ((ku & 0x04) == 0) return TlsError.InvalidCertificateChain;
        }
        // RFC 5280 §4.2.1.10: enforce NameConstraints against both the leaf
        // and any subordinate intermediate certificate.
        try issuerCert.checkNameConstraints(leaf);
        if (i > 1) try issuerCert.checkNameConstraints(current);

        // Verify validity of intermediate
        if (issuerCert.isNotYetValid(nowSec)) return TlsError.CertificateNotYetValid;
        if (issuerCert.isExpired(nowSec)) return TlsError.CertificateExpired;

        // Verify signature
        try current.verifySignature(issuerCert, nowSec);
        if (!issuerCert.isSelfSigned()) nonSelfIssuedIntermediates += 1;
        current = issuerCert;
    }

    return current;
}

test "matchDnsPattern exact and wildcard" {
    // Exact matches
    try std.testing.expect(matchDnsPattern("example.com", "example.com"));
    try std.testing.expect(matchDnsPattern("example.com", "EXAMPLE.COM"));
    try std.testing.expect(!matchDnsPattern("example.com", "other.com"));

    // Valid wildcard
    try std.testing.expect(matchDnsPattern("*.example.com", "api.example.com"));
    try std.testing.expect(matchDnsPattern("*.example.com", "test.example.com"));

    // Invalid wildcard matches (RFC 6125 rules)
    // 1. Cannot match across dots
    try std.testing.expect(!matchDnsPattern("*.example.com", "sub.api.example.com"));
    // 2. Cannot match apex domain
    try std.testing.expect(!matchDnsPattern("*.example.com", "example.com"));
    // 3. Cannot match partial name without dot
    try std.testing.expect(!matchDnsPattern("*.example.com", "notexample.com"));
}

test "IP literal parsing covers v4, v6, and garbage" {
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 1 }, parseIpLiteral("127.0.0.1").?.v4);
    try std.testing.expect(parseIpLiteral("999.1.1.1") == null);
    try std.testing.expect(parseIpLiteral("1.2.3") == null);
    try std.testing.expect(parseIpLiteral("example.com") == null);
    try std.testing.expect(parseIpLiteral("") == null);
    const v6 = parseIpLiteral("::1").?.v6;
    var want: [16]u8 = (@as([16]u8, @splat(0)));
    want[15] = 1;
    try std.testing.expectEqual(want, v6);
    const full = parseIpLiteral("2001:db8:0:0:0:0:2:1").?.v6;
    try std.testing.expectEqual(@as(u8, 0x20), full[0]);
    try std.testing.expect(parseIpLiteral(":::") == null);
    try std.testing.expect(parseIpLiteral("1::2::3") == null);
    try std.testing.expect(parseIpLiteral("fe80::1%eth0") == null);
    const mapped = parseIpLiteral("::ffff:192.0.2.1").?.v6;
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1 }, &mapped);
}

const localhostCertPem = @embedFile("../testdata/localhostCert.pem");

// Test fixture validity: 2026-09-09 .. 2036-09-06. nowSec values below are
// chosen well inside (1800000000 = 2027-01-15), before (1700000000), and
// after (2200000000 = 2039) that window.
test "self-signed fixture verifies hostname and validity window" {
    const a = std.testing.allocator;
    var chain = try certMod.parseCertificateChainPem(a, localhostCertPem);
    defer chain.deinit();
    try std.testing.expectEqual(@as(usize, 1), chain.count());
    const leaf = chain.leaf().?;
    try std.testing.expect(leaf.isSelfSigned());

    // SAN covers 127.0.0.1 and localhost.
    try verifyHostname(leaf.parsed, "127.0.0.1");
    try verifyHostname(leaf.parsed, "localhost");
    try verifyHostname(leaf.parsed, "localhost:443");
    try std.testing.expectError(TlsError.CertificateHostMismatch, verifyHostname(leaf.parsed, "example.com"));
    try std.testing.expectError(TlsError.HostnameMismatch, verifyHostname(leaf.parsed, "localhost:not-a-port"));
    try std.testing.expectError(TlsError.HostnameMismatch, verifyHostname(leaf.parsed, "[::1]attacker"));
    try std.testing.expectError(TlsError.HostnameMismatch, verifyHostname(leaf.parsed, "[localhost]"));

    try std.testing.expect(!leaf.isExpired(1800000000));
    try std.testing.expect(leaf.isExpired(2200000000));
    try std.testing.expect(leaf.isNotYetValid(1700000000));
}

test "self-signed trust mode accepts the fixture, default mode rejects it" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var chain = try certMod.parseCertificateChainPem(a, localhostCertPem);
    defer chain.deinit();

    var permissive = trustStoreMod.TrustStore.init(a, io);
    defer permissive.deinit();
    permissive.mode = .selfSigned;
    try verifyCertificateChain(chain, &permissive, "127.0.0.1", 1800000000);

    var strict = trustStoreMod.TrustStore.init(a, io);
    defer strict.deinit();
    // Empty default store trusts nothing: must fail, never silently pass.
    try std.testing.expectError(TlsError.CertificateUntrusted, verifyCertificateChain(chain, &strict, "127.0.0.1", 1800000000));

    // Expired fixture fails even in permissive mode.
    try std.testing.expectError(TlsError.CertificateExpired, verifyCertificateChain(chain, &permissive, "127.0.0.1", 2200000000));
}

test "custom CA bundle trusts the fixture leaf" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var chain = try certMod.parseCertificateChainPem(a, localhostCertPem);
    defer chain.deinit();

    var ts = trustStoreMod.TrustStore.init(a, io);
    defer ts.deinit();
    try ts.addCertPem(localhostCertPem);
    try std.testing.expectEqual(@as(usize, 1), ts.count());
    try verifyCertificateChain(chain, &ts, "localhost", 1800000000);
}

test "system trust store loads without crashing the verifier" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var ts = trustStoreMod.TrustStore.init(a, io);
    defer ts.deinit();
    // Environments without roots (minimal containers) report unavailability;
    // either outcome proves the load path is wired, not dead code.
    ts.loadSystemTrust() catch |err| {
        try std.testing.expectEqual(TlsError.TlsCaUnavailable, err);
        return;
    };
    try ts.loadSystemTrust(); // second call is a cached no-op
}

test "SPKI SHA-256 pinning matches valid pin and rejects mismatch" {
    const a = std.testing.allocator;
    var chain = try certMod.parseCertificateChainPem(a, localhostCertPem);
    defer chain.deinit();

    const pin = try spkiSha256(chain.certs[0]);
    try verifySpkiPin(chain.certs, &.{pin});

    var wrongPin = pin;
    wrongPin[0] ^= 0xff;
    try std.testing.expectError(TlsError.CertificateUntrusted, verifySpkiPin(chain.certs, &.{wrongPin}));
}

test "selfSigned mode rejects forged signature and extractSpkiDer rejects truncated version" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const baseDer = try certMod.decodePemBlock(a, localhostCertPem, "CERTIFICATE");
    defer a.free(baseDer);

    var tampered = try a.dupe(u8, baseDer);
    defer a.free(tampered);
    // Flip last byte of signature.
    tampered[tampered.len - 1] ^= 0x01;
    const chain = certMod.CertificateChain{ .certs = &.{tampered}, .allocator = a };
    var permissive = trustStoreMod.TrustStore.init(a, io);
    defer permissive.deinit();
    permissive.mode = .selfSigned;
    try std.testing.expectError(TlsError.CertificateSignatureInvalid, verifyCertificateChain(chain, &permissive, "127.0.0.1", 1800000000));

    // Malformed version length exceeding tbsEnd.
    const badVer = [_]u8{ 0x30, 0x06, 0x30, 0x04, 0xA0, 0x0A, 0x00, 0x00 };
    try std.testing.expectError(TlsError.InvalidCertificate, extractSpkiDer(&badVer));
}
