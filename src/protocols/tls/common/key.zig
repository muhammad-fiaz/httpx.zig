//! Secure Private Key management with memory zeroing and sensitive data protection.
//!
//! Supports PKCS#8, PKCS#1 (RSA), and SEC1 (EC) private keys in PEM or DER format.
//! Automatically clears sensitive memory upon deinitialization with std.crypto.secureZero.

const std = @import("std");
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const certMod = @import("certificate.zig");
const errorsMod = @import("../errors.zig");
/// TLS key errors.
pub const TlsError = errorsMod.TlsError;

/// TLS key exchange type identifier.
pub const KeyType = enum {
    /// RSA key.
    rsa,
    /// ECDSA P-256 key.
    ecdsaP256,
    /// ECDSA P-384 key.
    ecdsaP384,
    /// Ed25519 key.
    ed25519,
    /// Unknown key type.
    unknown,
};

/// Parsed private key material.
pub const PrivateKey = struct {
    der: []u8,
    allocator: Allocator,
    keyType: KeyType = .unknown,

    /// Releases the private key memory, performing a secure zero beforehand.
    pub fn deinit(self: *PrivateKey) void {
        if (self.der.len > 0) {
            crypto.secureZero(u8, self.der);
            self.allocator.free(self.der);
        }
        self.* = undefined;
    }

    /// Returns the raw DER bytes of the private key.
    pub fn rawDer(self: PrivateKey) []const u8 {
        return self.der;
    }

    /// Custom formatter to prevent accidental leaking of private keys into debug logs.
    pub fn format(self: PrivateKey, writer: anytype) !void {
        _ = self;
        try writer.writeAll("[REDACTED_PRIVATE_KEY]");
    }
};

/// Parses a private key from PEM bytes (PKCS#8, RSA PRIVATE KEY, or EC PRIVATE KEY).
pub fn parsePrivateKeyPem(allocator: Allocator, pemBytes: []const u8) TlsError!PrivateKey {
    const labels = [_][]const u8{
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
    };

    for (labels) |label| {
        if (std.mem.indexOf(u8, pemBytes, label) != null) {
            const der = certMod.decodePemBlock(allocator, pemBytes, label) catch continue;
            var keyType: KeyType = .unknown;
            if (std.mem.eql(u8, label, "RSA PRIVATE KEY")) {
                keyType = .rsa;
            } else if (std.mem.eql(u8, label, "EC PRIVATE KEY")) {
                keyType = .ecdsaP256;
            }
            return PrivateKey{
                .der = der,
                .allocator = allocator,
                .keyType = keyType,
            };
        }
    }

    return TlsError.PrivateKeyInvalid;
}

/// Extracts a raw 32-byte P-256 EC private scalar from a PEM or DER
/// PKCS#8 (`PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) encoding.
/// Shared by both native TLS 1.2 and TLS 1.3 implementations.
pub fn parseEcPrivateScalar(allocator: Allocator, input: []const u8) TlsError![32]u8 {
    if (std.mem.indexOf(u8, input, "-----BEGIN") != null) {
        if (std.mem.indexOf(u8, input, "EC PRIVATE KEY") != null) {
            const der = certMod.decodePemBlock(allocator, input, "EC PRIVATE KEY") catch
                return TlsError.PrivateKeyInvalid;
            defer {
                crypto.secureZero(u8, der);
                allocator.free(der);
            }
            return ecScalarFromSec1(der);
        }
        if (std.mem.indexOf(u8, input, "PRIVATE KEY") != null) {
            const pkcs8 = certMod.decodePemBlock(allocator, input, "PRIVATE KEY") catch
                return TlsError.PrivateKeyInvalid;
            defer {
                crypto.secureZero(u8, pkcs8);
                allocator.free(pkcs8);
            }
            return ecScalarFromPkcs8(pkcs8);
        }
        return TlsError.PrivateKeyInvalid;
    }
    if (isPkcs8(input)) return ecScalarFromPkcs8(input);
    return ecScalarFromSec1(input);
}

/// Extracts a raw 48-byte P-384 EC private scalar from a PEM or DER
/// PKCS#8 (`PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) encoding.
pub fn parseEcPrivateScalar384(allocator: Allocator, input: []const u8) TlsError![48]u8 {
    if (std.mem.indexOf(u8, input, "-----BEGIN") != null) {
        if (std.mem.indexOf(u8, input, "EC PRIVATE KEY") != null) {
            const der = certMod.decodePemBlock(allocator, input, "EC PRIVATE KEY") catch
                return TlsError.PrivateKeyInvalid;
            defer {
                crypto.secureZero(u8, der);
                allocator.free(der);
            }
            return ecScalar384FromSec1(der);
        }
        if (std.mem.indexOf(u8, input, "PRIVATE KEY") != null) {
            const pkcs8 = certMod.decodePemBlock(allocator, input, "PRIVATE KEY") catch
                return TlsError.PrivateKeyInvalid;
            defer {
                crypto.secureZero(u8, pkcs8);
                allocator.free(pkcs8);
            }
            return ecScalar384FromPkcs8(pkcs8);
        }
        return TlsError.PrivateKeyInvalid;
    }
    if (isPkcs8(input)) return ecScalar384FromPkcs8(input);
    return ecScalar384FromSec1(input);
}

/// Extracts a raw 32-byte Ed25519 private seed from a PEM or DER PKCS#8
/// (`PRIVATE KEY`, OID `1.3.101.112`) encoding.
pub fn parseEd25519PrivateSeed(allocator: Allocator, input: []const u8) TlsError![32]u8 {
    if (std.mem.indexOf(u8, input, "-----BEGIN") != null) {
        if (std.mem.indexOf(u8, input, "PRIVATE KEY") != null and
            std.mem.indexOf(u8, input, "RSA PRIVATE KEY") == null and
            std.mem.indexOf(u8, input, "EC PRIVATE KEY") == null)
        {
            const pkcs8 = certMod.decodePemBlock(allocator, input, "PRIVATE KEY") catch
                return TlsError.PrivateKeyInvalid;
            defer {
                crypto.secureZero(u8, pkcs8);
                allocator.free(pkcs8);
            }
            return ed25519SeedFromPkcs8(pkcs8);
        }
        return TlsError.PrivateKeyInvalid;
    }
    return ed25519SeedFromPkcs8(input);
}

const DerTlv = struct { tag: u8, hdr: usize, len: usize };

fn derTlv(buf: []const u8, pos: usize) TlsError!DerTlv {
    if (pos + 2 > buf.len) return TlsError.PrivateKeyInvalid;
    const tag = buf[pos];
    const lb = buf[pos + 1];
    if (lb < 0x80) {
        const len: usize = lb;
        if (pos + 2 + len > buf.len) return TlsError.PrivateKeyInvalid;
        return .{ .tag = tag, .hdr = 2, .len = len };
    }
    const nBytes: usize = lb & 0x7f;
    if (nBytes == 0 or nBytes > 4 or pos + 2 + nBytes > buf.len) return TlsError.PrivateKeyInvalid;
    var len: usize = 0;
    for (buf[pos + 2 .. pos + 2 + nBytes]) |b| {
        len = (len << 8) | b;
    }
    if (pos + 2 + nBytes + len > buf.len) return TlsError.PrivateKeyInvalid;
    return .{ .tag = tag, .hdr = 2 + nBytes, .len = len };
}

fn isPkcs8(der: []const u8) bool {
    const outer = derTlv(der, 0) catch return false;
    if (outer.tag != 0x30) return false;
    const ver = derTlv(der, outer.hdr) catch return false;
    if (ver.tag != 0x02) return false;
    const next = derTlv(der, outer.hdr + ver.hdr + ver.len) catch return false;
    return next.tag == 0x30;
}

fn ecScalarFromPkcs8(pkcs8: []const u8) TlsError![32]u8 {
    const outer = try derTlv(pkcs8, 0);
    if (outer.tag != 0x30) return TlsError.PrivateKeyInvalid;
    var pos = outer.hdr;
    const ver = try derTlv(pkcs8, pos);
    if (ver.tag != 0x02) return TlsError.PrivateKeyInvalid;
    pos += ver.hdr + ver.len;
    const alg = try derTlv(pkcs8, pos);
    if (alg.tag != 0x30) return TlsError.PrivateKeyInvalid;
    const ecOid = [_]u8{ 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    if (std.mem.indexOf(u8, pkcs8[pos + alg.hdr ..][0..alg.len], &ecOid) == null) {
        return TlsError.PrivateKeyInvalid;
    }
    pos += alg.hdr + alg.len;
    const key = try derTlv(pkcs8, pos);
    if (key.tag != 0x04) return TlsError.PrivateKeyInvalid;
    return ecScalarFromSec1(pkcs8[pos + key.hdr ..][0..key.len]);
}

fn ecScalarFromSec1(sec1: []const u8) TlsError![32]u8 {
    const outer = try derTlv(sec1, 0);
    if (outer.tag != 0x30) return TlsError.PrivateKeyInvalid;
    var pos = outer.hdr;
    const ver = try derTlv(sec1, pos);
    if (ver.tag != 0x02 or ver.len != 1 or sec1[pos + ver.hdr] != 1) {
        return TlsError.PrivateKeyInvalid;
    }
    pos += ver.hdr + ver.len;
    const key = try derTlv(sec1, pos);
    if (key.tag != 0x04 or key.len != 32) return TlsError.PrivateKeyInvalid;
    return sec1[pos + key.hdr ..][0..32].*;
}

fn ecScalar384FromPkcs8(pkcs8: []const u8) TlsError![48]u8 {
    const outer = try derTlv(pkcs8, 0);
    if (outer.tag != 0x30) return TlsError.PrivateKeyInvalid;
    var pos = outer.hdr;
    const ver = try derTlv(pkcs8, pos);
    if (ver.tag != 0x02) return TlsError.PrivateKeyInvalid;
    pos += ver.hdr + ver.len;
    const alg = try derTlv(pkcs8, pos);
    if (alg.tag != 0x30) return TlsError.PrivateKeyInvalid;
    const ecOid = [_]u8{ 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
    if (std.mem.indexOf(u8, pkcs8[pos + alg.hdr ..][0..alg.len], &ecOid) == null) {
        return TlsError.PrivateKeyInvalid;
    }
    pos += alg.hdr + alg.len;
    const key = try derTlv(pkcs8, pos);
    if (key.tag != 0x04) return TlsError.PrivateKeyInvalid;
    return ecScalar384FromSec1(pkcs8[pos + key.hdr ..][0..key.len]);
}

fn ecScalar384FromSec1(sec1: []const u8) TlsError![48]u8 {
    const outer = try derTlv(sec1, 0);
    if (outer.tag != 0x30) return TlsError.PrivateKeyInvalid;
    var pos = outer.hdr;
    const ver = try derTlv(sec1, pos);
    if (ver.tag != 0x02 or ver.len != 1 or sec1[pos + ver.hdr] != 1) {
        return TlsError.PrivateKeyInvalid;
    }
    pos += ver.hdr + ver.len;
    const key = try derTlv(sec1, pos);
    if (key.tag != 0x04 or key.len != 48) return TlsError.PrivateKeyInvalid;
    return sec1[pos + key.hdr ..][0..48].*;
}

fn ed25519SeedFromPkcs8(pkcs8: []const u8) TlsError![32]u8 {
    const outer = try derTlv(pkcs8, 0);
    if (outer.tag != 0x30) return TlsError.PrivateKeyInvalid;
    var pos = outer.hdr;
    const ver = try derTlv(pkcs8, pos);
    if (ver.tag != 0x02) return TlsError.PrivateKeyInvalid;
    pos += ver.hdr + ver.len;
    const alg = try derTlv(pkcs8, pos);
    if (alg.tag != 0x30) return TlsError.PrivateKeyInvalid;
    // OID 1.3.101.112 (id-Ed25519)
    const edOid = [_]u8{ 0x06, 0x03, 0x2b, 0x65, 0x70 };
    if (std.mem.indexOf(u8, pkcs8[pos + alg.hdr ..][0..alg.len], &edOid) == null) {
        return TlsError.PrivateKeyInvalid;
    }
    pos += alg.hdr + alg.len;
    const key = try derTlv(pkcs8, pos);
    if (key.tag != 0x04) return TlsError.PrivateKeyInvalid;
    const inner = pkcs8[pos + key.hdr ..][0..key.len];
    const seedTlv = try derTlv(inner, 0);
    if (seedTlv.tag != 0x04 or seedTlv.len != 32) return TlsError.PrivateKeyInvalid;
    return inner[seedTlv.hdr..][0..32].*;
}

test "PrivateKey format redaction" {
    var key = PrivateKey{
        .der = try std.testing.allocator.alloc(u8, 16),
        .allocator = std.testing.allocator,
        .keyType = .rsa,
    };
    defer key.deinit();

    var buf: [64]u8 = undefined;
    const str = try std.fmt.bufPrint(&buf, "{f}", .{key});
    try std.testing.expectEqualStrings("[REDACTED_PRIVATE_KEY]", str);
}

test "parseEcPrivateScalar384 and parseEd25519PrivateSeed parse DER keys" {
    const a = std.testing.allocator;
    // Minimal SEC1 P-384 private key: SEQUENCE { version=1, OCTET STRING (48 bytes) }
    var sec1: [5 + 50]u8 = undefined;
    sec1[0] = 0x30;
    sec1[1] = 53;
    sec1[2] = 0x02;
    sec1[3] = 0x01;
    sec1[4] = 0x01;
    sec1[5] = 0x04;
    sec1[6] = 48;
    @memset(sec1[7..55], 0x3a);
    const s384 = try parseEcPrivateScalar384(a, &sec1);
    try std.testing.expectEqual(@as(u8, 0x3a), s384[0]);
    try std.testing.expectEqual(@as(u8, 0x3a), s384[47]);

    // Minimal PKCS#8 Ed25519 private key: SEQUENCE { version=0, AlgId(1.3.101.112), OCTET STRING { OCTET STRING (32 bytes) } }
    var ed: [48]u8 = undefined;
    ed[0] = 0x30;
    ed[1] = 46;
    ed[2] = 0x02;
    ed[3] = 0x01;
    ed[4] = 0x00;
    ed[5] = 0x30;
    ed[6] = 0x05;
    ed[7] = 0x06;
    ed[8] = 0x03;
    ed[9] = 0x2b;
    ed[10] = 0x65;
    ed[11] = 0x70;
    ed[12] = 0x04;
    ed[13] = 34;
    ed[14] = 0x04;
    ed[15] = 32;
    @memset(ed[16..48], 0x5c);
    const seed = try parseEd25519PrivateSeed(a, &ed);
    try std.testing.expectEqual(@as(u8, 0x5c), seed[0]);
    try std.testing.expectEqual(@as(u8, 0x5c), seed[31]);
}
