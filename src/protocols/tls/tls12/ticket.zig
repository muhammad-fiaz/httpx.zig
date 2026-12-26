//! Stateless TLS 1.2 session tickets (RFC 5077).
//!
//! Tickets are authenticated and encrypted with ChaCha20-Poly1305 using a
//! server-only key. The plaintext binds the TLS 1.2 master secret to the
//! negotiated cipher suite, Extended Master Secret policy, ALPN protocol,
//! and a creation time plus lifetime. The ticket is opaque to clients.

const std = @import("std");
const cipher = @import("cipher.zig");
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const maxTicketLen: usize = 256;

const nonceLen: usize = 12;
const tagLen: usize = ChaCha20Poly1305.tag_length;
const plainLen: usize = 84;
pub const ticketBlobLen: usize = nonceLen + plainLen + tagLen;
const magic = "HT12";
const alpnMax: usize = 16;

/// Server-side keys used to seal and open RFC 5077 tickets.
/// Encrypts with `current`; decrypts with `current`, `previous`, or any key in `additionalKeys`.
pub const TicketKeys = struct {
    current: [32]u8,
    previous: ?[32]u8 = null,
    additionalKeys: []const [32]u8 = &.{},

    /// Generates fresh ticket keys from OS entropy.
    pub fn generate(io: std.Io) !TicketKeys {
        var k: TicketKeys = .{ .current = undefined };
        try io.randomSecure(&k.current);
        return k;
    }

    /// Rotates the sealing key, retaining the previous key for decryption.
    pub fn rotate(self: *TicketKeys, next: [32]u8) void {
        if (self.previous) |*prev| std.crypto.secureZero(u8, prev);
        self.previous = self.current;
        self.current = next;
    }

    fn deriveKey(base: [32]u8) [32]u8 {
        var h = Sha256.init(.{});
        h.update("httpx tls 1.2 session ticket v1");
        h.update(&base);
        var out: [32]u8 = undefined;
        h.final(&out);
        return out;
    }

    /// Encrypts and authenticates a ticket for a full TLS 1.2 handshake.
    /// `alpn` is the negotiated protocol name, or empty when ALPN was not used.
    pub fn seal(
        self: *const TicketKeys,
        io: std.Io,
        masterSecret: [48]u8,
        suite: cipher.CipherSuite,
        extendedMasterSecret: bool,
        alpn: []const u8,
        createdMs: u64,
        lifetimeSecs: u32,
    ) ![ticketBlobLen]u8 {
        if (alpn.len > alpnMax) return error.InvalidTicket;
        var plain: [plainLen]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        @memcpy(plain[0..4], magic);
        std.mem.writeInt(u16, plain[4..6], @backingInt(suite), .big);
        std.mem.writeInt(u64, plain[6..14], createdMs, .big);
        std.mem.writeInt(u32, plain[14..18], lifetimeSecs, .big);
        plain[18] = @intFromBool(extendedMasterSecret);
        plain[19] = @intCast(alpn.len);
        @memset(plain[20..36], 0);
        if (alpn.len > 0) @memcpy(plain[20..][0..alpn.len], alpn);
        @memcpy(plain[36..84], &masterSecret);

        var out: [ticketBlobLen]u8 = undefined;
        try io.randomSecure(out[0..nonceLen]);
        var key = deriveKey(self.current);
        defer std.crypto.secureZero(u8, &key);
        var tag: [tagLen]u8 = undefined;
        ChaCha20Poly1305.encrypt(
            out[nonceLen..][0..plainLen],
            &tag,
            &plain,
            &.{},
            out[0..nonceLen].*,
            key,
        );
        @memcpy(out[nonceLen + plainLen ..], &tag);
        return out;
    }

    /// Decrypted ticket contents plus validation metadata.
    pub const Opened = struct {
        masterSecret: [48]u8,
        suite: cipher.CipherSuite,
        extendedMasterSecret: bool,
        alpn: [alpnMax]u8 = @splat(0),
        alpnLen: u8 = 0,
        createdMs: u64,
        lifetimeSecs: u32,

        pub fn alpnName(self: *const Opened) []const u8 {
            return self.alpn[0..self.alpnLen];
        }
    };

    /// Authenticates, decrypts, and validates a ticket against `nowMs`.
    pub fn open(self: *const TicketKeys, blob: []const u8, nowMs: u64) !Opened {
        if (blob.len != ticketBlobLen) return error.InvalidTicket;
        const nonce = blob[0..nonceLen].*;
        const ct = blob[nonceLen..][0..plainLen];
        const tag = blob[nonceLen + plainLen ..][0..tagLen].*;
        var plain: [plainLen]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);

        var verified = false;
        const bases: [2]?[32]u8 = .{ self.current, self.previous };
        for (bases) |maybe_base| {
            const base = maybe_base orelse continue;
            var key = deriveKey(base);
            defer std.crypto.secureZero(u8, &key);
            ChaCha20Poly1305.decrypt(&plain, ct, tag, &.{}, nonce, key) catch continue;
            verified = true;
            break;
        }
        if (!verified) {
            for (self.additionalKeys) |base| {
                var key = deriveKey(base);
                defer std.crypto.secureZero(u8, &key);
                ChaCha20Poly1305.decrypt(&plain, ct, tag, &.{}, nonce, key) catch continue;
                verified = true;
                break;
            }
        }
        if (!verified) return error.InvalidTicket;
        if (!std.mem.eql(u8, plain[0..4], magic)) return error.InvalidTicket;

        const suite = cipher.CipherSuite.fromWire(std.mem.readInt(u16, plain[4..6], .big)) orelse return error.InvalidTicket;
        const createdMs = std.mem.readInt(u64, plain[6..14], .big);
        const lifetimeSecs = std.mem.readInt(u32, plain[14..18], .big);
        if (plain[18] > 1) return error.InvalidTicket;
        const alpnLen = plain[19];
        if (alpnLen > alpnMax) return error.InvalidTicket;

        if (lifetimeSecs == 0) return error.InvalidTicket;
        const lifetimeMs: u64 = @as(u64, lifetimeSecs) * 1000;
        if (createdMs > std.math.maxInt(u64) - lifetimeMs or nowMs > createdMs + lifetimeMs) {
            return error.TicketExpired;
        }

        var opened: Opened = .{
            .masterSecret = plain[36..84].*,
            .suite = suite,
            .extendedMasterSecret = plain[18] == 1,
            .createdMs = createdMs,
            .lifetimeSecs = lifetimeSecs,
        };
        opened.alpnLen = alpnLen;
        if (alpnLen > 0) @memcpy(opened.alpn[0..alpnLen], plain[20..][0..alpnLen]);
        return opened;
    }
};

test "TLS 1.2 ticket seal/open, tamper detection, expiry, and key rotation" {
    const io = std.Io.Threaded.global_single_threaded.io();
    const master: [48]u8 = @splat(0x5A);
    var keys: TicketKeys = .{ .current = @splat(0x11) };

    const blob = try keys.seal(io, master, .ecdhe_ecdsa_aes_256_gcm_sha384, true, "http/1.1", 1_000_000, 3600);
    try std.testing.expectEqual(ticketBlobLen, blob.len);

    const opened = try keys.open(&blob, 1_000_000 + 500);
    try std.testing.expectEqualSlices(u8, &master, &opened.masterSecret);
    try std.testing.expectEqual(cipher.CipherSuite.ecdhe_ecdsa_aes_256_gcm_sha384, opened.suite);
    try std.testing.expect(opened.extendedMasterSecret);
    try std.testing.expectEqualStrings("http/1.1", opened.alpnName());
    try std.testing.expectEqual(@as(u64, 1_000_000), opened.createdMs);
    try std.testing.expectEqual(@as(u32, 3600), opened.lifetimeSecs);

    // Expired tickets fail closed.
    try std.testing.expectError(error.TicketExpired, keys.open(&blob, 1_000_000 + 3600 * 1000 + 1));
    // Tampered blobs fail closed.
    var bad = blob;
    bad[nonceLen + 10] ^= 0xFF;
    try std.testing.expectError(error.InvalidTicket, keys.open(&bad, 1_000_000 + 1000));

    // The previous key accepts outstanding tickets for one rotation.
    keys.rotate(@splat(0x22));
    const reopened = try keys.open(&blob, 1_000_000 + 1000);
    try std.testing.expectEqualSlices(u8, &master, &reopened.masterSecret);
    keys.rotate(@splat(0x33));
    try std.testing.expectError(error.InvalidTicket, keys.open(&blob, 1_000_000 + 1000));

    // Additional decryption keys allow multi-key rotation windows.
    const extra = [_][32]u8{@splat(0x11)};
    keys.additionalKeys = &extra;
    const reopenedExtra = try keys.open(&blob, 1_000_000 + 1000);
    try std.testing.expectEqualSlices(u8, &master, &reopenedExtra.masterSecret);
}
