//! Cross-platform system and custom CA Trust Store management.
//!
//! Provides automatic root CA discovery for:
//!   - Windows (CryptoAPI ROOT store)
//!   - Linux (/etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt)
//!   - macOS (Keychain Services root certificates)
//!
//! Supports custom CA certificates, file paths, directories, and thread-safe verification.

const std = @import("std");
const Allocator = std.mem.Allocator;
const crypto = std.crypto;
const Certificate = crypto.Certificate;
const Bundle = Certificate.Bundle;
const errorsMod = @import("../errors.zig");
/// TLS trust store errors.
pub const TlsError = errorsMod.TlsError;
const clock = @import("../../../common/root.zig").clock;

/// Certificate trust verification mode.
pub const TrustMode = enum {
    /// Trusts system and custom CA certificates.
    systemAndCustom,
    /// Trusts only system CA certificates.
    systemOnly,
    /// Trusts only custom CA certificates.
    customOnly,
    /// Accepts a self-signed certificate.
    selfSigned,
    /// Disables certificate verification.
    none,
};

/// Collection of trusted CA certificates.
pub const TrustStore = struct {
    allocator: Allocator,
    io: std.Io,
    bundle: Bundle,
    lock: std.Io.RwLock = .init,
    mode: TrustMode = .systemAndCustom,
    loadedSystem: bool = false,

    /// Creates a new `TrustStore`.
    pub fn init(allocator: Allocator, io: std.Io) TrustStore {
        return .{
            .allocator = allocator,
            .io = io,
            .bundle = .empty,
            .mode = .systemAndCustom,
            .loadedSystem = false,
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *TrustStore) void {
        self.bundle.deinit(self.allocator);
        self.* = undefined;
    }

    /// Automatically scans and populates root certificates from host operating system.
    pub fn loadSystemTrust(self: *TrustStore) TlsError!void {
        self.lock.lock(self.io) catch return TlsError.IoError;
        defer self.lock.unlock(self.io);
        if (self.mode == .customOnly or self.mode == .selfSigned or self.mode == .none) return;
        if (self.loadedSystem) return;
        const now = std.Io.Clock.real.now(self.io);
        self.bundle.rescan(self.allocator, self.io, now) catch return TlsError.TlsCaUnavailable;
        self.loadedSystem = true;
    }

    /// Adds a single DER-encoded CA certificate to the trust store.
    /// Follows `Bundle.parseCert` semantics: the bytes are appended to the
    /// bundle store and indexed by subject (expired anchors are skipped).
    pub fn addCertDer(self: *TrustStore, derBytes: []const u8) TlsError!void {
        if (self.mode == .systemOnly) return TlsError.InvalidCertificate;
        const certMod = @import("certificate.zig");
        if (!certMod.checkDerStructure(derBytes)) return TlsError.InvalidCertificate;
        self.lock.lock(self.io) catch return TlsError.IoError;
        defer self.lock.unlock(self.io);
        if (self.bundle.bytes.items.len > std.math.maxInt(u32)) return TlsError.OutOfMemory;
        const nowSec: i64 = @divFloor(clock.millisNow(self.io), 1000);
        const start: u32 = @intCast(self.bundle.bytes.items.len);
        self.bundle.bytes.appendSlice(self.allocator, derBytes) catch return TlsError.OutOfMemory;
        errdefer self.bundle.bytes.items.len = start;
        self.bundle.parseCert(self.allocator, start, nowSec) catch |err| switch (err) {
            error.OutOfMemory => return TlsError.OutOfMemory,
            else => return TlsError.InvalidCertificate,
        };
    }

    /// Parses and adds all PEM-encoded CA certificates to the trust store.
    pub fn addCertPem(self: *TrustStore, pemBytes: []const u8) TlsError!void {
        const certMod = @import("certificate.zig");
        const endTag = "-----END CERTIFICATE-----";
        var searchFrom: usize = 0;
        var added: usize = 0;
        while (std.mem.indexOfPos(u8, pemBytes, searchFrom, "-----BEGIN CERTIFICATE-----")) |idx| {
            const der = try certMod.decodePemBlock(self.allocator, pemBytes[idx..], "CERTIFICATE");
            defer self.allocator.free(der);
            try self.addCertDer(der);
            added += 1;
            const endIdx = std.mem.indexOfPos(u8, pemBytes, idx, endTag) orelse break;
            searchFrom = endIdx + endTag.len;
        }
        if (added == 0) return TlsError.InvalidCertificate;
    }

    /// Verifies a parsed peer certificate against the trusted bundle, respecting `self.mode`.
    pub fn verify(self: *TrustStore, subject: Certificate.Parsed, nowSec: i64) TlsError!void {
        if (self.mode == .none) return;
        if (self.mode == .selfSigned and std.mem.eql(u8, subject.subject(), subject.issuer())) {
            subject.verify(subject, nowSec) catch |err| switch (err) {
                error.CertificateExpired => return TlsError.CertificateExpired,
                error.CertificateNotYetValid => return TlsError.CertificateNotYetValid,
                error.CertificateSignatureInvalid => return TlsError.CertificateSignatureInvalid,
                else => return TlsError.InvalidCertificate,
            };
            return;
        }
        self.lock.lockShared(self.io) catch return TlsError.IoError;
        defer self.lock.unlockShared(self.io);
        self.bundle.verify(subject, nowSec) catch |err| switch (err) {
            error.CertificateExpired => return TlsError.CertificateExpired,
            error.CertificateNotYetValid => return TlsError.CertificateNotYetValid,
            error.CertificateIssuerNotFound => return TlsError.CertificateUntrusted,
            error.CertificateSignatureInvalid => return TlsError.CertificateSignatureInvalid,
            else => return TlsError.InvalidCertificateChain,
        };
    }

    /// Returns the number of trusted root CA certificates currently in the store.
    pub fn count(self: *TrustStore) usize {
        self.lock.lockShared(self.io) catch return 0;
        defer self.lock.unlockShared(self.io);
        return self.bundle.map.count();
    }
};

test "TrustStore initialization and empty verification" {
    const alloc = std.testing.allocator;
    var ts = TrustStore.init(alloc, std.Io.Threaded.global_single_threaded.io());
    defer ts.deinit();

    try std.testing.expectEqual(@as(usize, 0), ts.count());
}
