//! TLS 1.3 session resumption and 0-RTT early data (RFC 8446 Sections 4.6.1, 4.2.10, 4.2.11).
//!
//! Two halves with opposite ownership:
//!
//! * `ClientSession`: an opaque ticket plus the derived PSK, owned by the
//!   TLS *client* (typically parked in the high-level client's
//!   origin-keyed cache). Duped/freed explicitly; expiry is wall-clock.
//!   Tracks `maxEarlyData` and ALPN binding for 0-RTT.
//! * `TicketKeys`: the *server's* ticket-encryption keys. Tickets are
//!   stateless (AEAD-sealed PSK + metadata), so the server keeps no
//!   per-client state. `previous` enables rotation without invalidating
//!   outstanding tickets.
//! * `ReplayCache`: bounded, thread-safe server-side anti-replay tracking
//!   to defend against 0-RTT replay attacks within the freshness window.
//!
//! References:
//!   - RFC 8446 Section 4.6.1 — New Session Ticket Message
//!   - RFC 8446 Section 4.2.10 — Early Data Indication
//!   - RFC 8446 Section 4.2.11 — Pre-Shared Key Extension
//!   - RFC 8446 Section 7.1 — Key Schedule (resumption master secret)
//!   - RFC 8446 Section 8.2 — Replay Detection in 0-RTT

const std = @import("std");
const Allocator = std.mem.Allocator;
const tls = @import("types.zig");
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
const clockMod = @import("../../../common/root.zig").clock;
const syncMod = @import("../../../common/root.zig").sync;
const handshakeMod = @import("handshake.zig");

/// Shared Io for tests. `Threaded.global_single_threaded` is documented as
/// debug-only, but in tests it is the simplest real implementation and it
/// still routes randomSecure to the OS CSPRNG.
pub const testIo = struct {
    /// Returns a single-threaded test IO backend.
    pub fn get() std.Io {
        return std.Io.Threaded.global_single_threaded.io();
    }
};

/// Origin-keyed client session cache for TLS 1.3 resumption. Bounded
/// (default 32 entries, oldest evicted); internally synchronized for
/// sharing across threads. Stored sessions are duped on the way in and
/// out, so callers keep single ownership of their copies.
pub const SessionCache = struct {
    allocator: Allocator,
    /// Lock protecting shared mutable state.
    mu: syncMod.Spinlock = .{},
    entries: std.ArrayList(CachedEntry) = .empty,
    /// Maximum entries. Defaults to `32`.
    maxEntries: u32 = 32,

    const CachedEntry = struct {
        host: [64]u8,
        hostLen: u8,
        port: u16,
        policyHash: [32]u8,
        session: ClientSession,
    };

    /// Creates a new `SessionCache`.
    pub fn init(allocator: Allocator) SessionCache {
        return .{ .allocator = allocator };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *SessionCache) void {
        for (self.entries.items) |*e| {
            self.allocator.free(e.session.ticket);
            self.allocator.free(e.session.host);
            std.crypto.secureZero(u8, &e.session.psk);
        }
        self.entries.deinit(self.allocator);
    }

    /// Returns an owned duplicate of the usable session for this origin,
    /// or null. Caller owns the result (`deinit` with an allocator).
    pub fn get(self: *SessionCache, host: []const u8, port: u16, nowMs: u64) ?ClientSession {
        return self.getWithAlpnPolicy(host, port, nowMs, null, @as([32]u8, @splat(0)));
    }

    /// Returns an owned duplicate of the usable session matching origin and ALPN (if requested).
    pub fn getWithAlpn(self: *SessionCache, host: []const u8, port: u16, nowMs: u64, targetAlpn: ?[]const u8) ?ClientSession {
        return self.getWithAlpnPolicy(host, port, nowMs, targetAlpn, @as([32]u8, @splat(0)));
    }

    /// Same as `getWithAlpn`, additionally requiring an exact trust and
    /// client identity policy fingerprint match.
    pub fn getWithAlpnPolicy(self: *SessionCache, host: []const u8, port: u16, nowMs: u64, targetAlpn: ?[]const u8, policyHash: [32]u8) ?ClientSession {
        if (host.len == 0 or host.len > 64) return null;
        self.mu.lock();
        defer self.mu.unlock();
        for (self.entries.items) |*e| {
            if (e.port == port and std.mem.eql(u8, &e.policyHash, &policyHash) and e.hostLen == host.len and
                std.mem.eql(u8, e.host[0..e.hostLen], host))
            {
                if (!e.session.isUsableWithAlpn(host, nowMs, targetAlpn)) return null;
                return e.session.dupe(self.allocator) catch null;
            }
        }
        return null;
    }

    /// Stores an owned copy. Evicts the oldest entry when full. The
    /// caller's `session` is NOT consumed.
    pub fn put(self: *SessionCache, host: []const u8, port: u16, session: *const ClientSession) void {
        self.putWithPolicy(host, port, session, @as([32]u8, @splat(0)));
    }

    /// Stores a ticket under its verification and client identity policy.
    pub fn putWithPolicy(self: *SessionCache, host: []const u8, port: u16, session: *const ClientSession, policyHash: [32]u8) void {
        if (host.len == 0 or host.len > 64) return;
        self.mu.lock();
        defer self.mu.unlock();
        // Replace any existing entry for this origin outright.
        for (self.entries.items) |*e| {
            if (e.port == port and std.mem.eql(u8, &e.policyHash, &policyHash) and e.hostLen == host.len and
                std.mem.eql(u8, e.host[0..e.hostLen], host))
            {
                const fresh = session.dupe(self.allocator) catch return;
                e.session.deinit(self.allocator);
                e.session = fresh;
                return;
            }
        }
        while (self.entries.items.len >= self.maxEntries) {
            var oldest: usize = 0;
            for (self.entries.items, 0..) |*e, i| {
                if (e.session.createdMs < self.entries.items[oldest].session.createdMs) oldest = i;
            }
            var evicted = self.entries.swapRemove(oldest);
            evicted.session.deinit(self.allocator);
        }
        var fresh = session.dupe(self.allocator) catch return;
        var entry = CachedEntry{
            .host = (@as([64]u8, @splat(0))),
            .hostLen = @intCast(host.len),
            .port = port,
            .policyHash = policyHash,
            .session = fresh,
        };
        @memcpy(entry.host[0..host.len], host);
        self.entries.append(self.allocator, entry) catch {
            fresh.deinit(self.allocator);
            return;
        };
    }
};

/// Bounded anti-replay defense mechanism for TLS 1.3 0-RTT early data (RFC 8446 Section 8.2).
/// Tracks unique hash of (ticket || binder) within the ticket validity and clock-skew window.
/// Enforces bounded capacity and fails closed (rejects early data) on saturation or replay.
pub const ReplayCache = struct {
    allocator: Allocator,
    /// Lock protecting shared mutable state.
    mu: syncMod.Spinlock = .{},
    entries: std.ArrayList(Entry) = .empty,
    /// Maximum entries. Defaults to `1024`.
    maxEntries: u32 = 1024,
    /// Window in milliseconds. Defaults to `10_000`.
    windowMs: u64 = 10_000,
    /// Retention deadline in milliseconds, set from a ticket's
    /// createdMs/lifetimeSecs so replay entries outlive the fixed
    /// default window (RFC 8446 Section 8.2: anti-replay covers the
    /// ticket validity).
    ticketExpiryMs: ?u64 = null,

    const Entry = struct {
        idHash: [32]u8,
        /// Seen at in milliseconds.
        seenAtMs: u64,
        /// Retention deadline in milliseconds.
        expiryMs: u64,
    };

    /// Creates a new `ReplayCache` from `maxEntries`.
    pub fn init(allocator: Allocator, maxEntries: u32) ReplayCache {
        return .{
            .allocator = allocator,
            .maxEntries = if (maxEntries == 0) 1024 else maxEntries,
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ReplayCache) void {
        self.entries.deinit(self.allocator);
    }

    /// Configures the retention deadline from a ticket's creation time
    /// and lifetime, so replay entries outlive the fixed default
    /// window (RFC 8446 Section 8.2: anti-replay covers the ticket
    /// validity, not just the clock-skew window).
    pub fn setTicketRetention(self: *ReplayCache, createdMs: u64, lifetimeSecs: u32) void {
        self.mu.lock();
        defer self.mu.unlock();
        const lifetimeMs: u64 = @as(u64, lifetimeSecs) * 1000 + @as(u64, @intCast(ticketSkewMs));
        self.ticketExpiryMs = createdMs +| lifetimeMs;
    }

    /// Atomically checks and records a 0-RTT token using the ticket's own
    /// retention window (`createdMs + lifetimeSecs + skew`), avoiding any
    /// cross-connection race on shared `ReplayCache` instances.
    pub fn checkAndRecordWithRetention(
        self: *ReplayCache,
        id: []const u8,
        nowMs: u64,
        createdMs: u64,
        lifetimeSecs: u32,
    ) bool {
        const lifetimeMs: u64 = @as(u64, lifetimeSecs) * 1000 + @as(u64, @intCast(ticketSkewMs));
        const expiryMs = createdMs +| lifetimeMs;
        return self.checkAndRecordInternal(id, nowMs, expiryMs);
    }

    /// Returns true if the token is fresh and recorded; returns false if replay is detected
    /// or if the cache is full (fail closed).
    pub fn checkAndRecord(self: *ReplayCache, id: []const u8, nowMs: u64) bool {
        return self.checkAndRecordInternal(id, nowMs, null);
    }

    fn checkAndRecordInternal(self: *ReplayCache, id: []const u8, nowMs: u64, explicitExpiryMs: ?u64) bool {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(id);
        const digest = h.finalResult();

        self.mu.lock();
        defer self.mu.unlock();

        // 1. Evict entries past their retention deadline. Without a
        // ticket-derived deadline the fixed window applies.
        var i: usize = 0;
        while (i < self.entries.items.len) {
            if (nowMs > self.entries.items[i].expiryMs) {
                _ = self.entries.swapRemove(i);
            } else {
                i += 1;
            }
        }

        // 2. Check duplicate (constant-time)
        for (self.entries.items) |e| {
            if (std.crypto.timing_safe.eql([32]u8, e.idHash, digest)) {
                return false; // Replay detected!
            }
        }

        // 3. Bound check: fail closed
        if (self.entries.items.len >= self.maxEntries) {
            return false;
        }

        // 4. Record entry
        const expiryMs = explicitExpiryMs orelse self.ticketExpiryMs orelse (nowMs +| self.windowMs);
        self.entries.append(self.allocator, .{
            .idHash = digest,
            .seenAtMs = nowMs,
            .expiryMs = expiryMs,
        }) catch return false;

        return true;
    }
};

/// True for cipher suites with resumption support implemented.
pub fn suiteSupportsResumption(suite: tls.CipherSuite) bool {
    return suite == .AES_128_GCM_SHA256 or suite == .AES_256_GCM_SHA384 or suite == .CHACHA20_POLY1305_SHA256;
}

/// HKDF-Expand-Label (RFC 8446 Section 7.1) using SHA-384 for 48-byte
/// PRKs and SHA-256 for 32-byte PRKs.
fn expandLabel(prk: []const u8, comptime label: []const u8, context: []const u8, out: []u8) void {
    const fullLabel = "tls13 " ++ label;
    var info: [2 + 1 + 64 + 1 + 255]u8 = undefined;
    var w: usize = 0;
    info[w] = @intCast(out.len >> 8);
    info[w + 1] = @intCast(out.len & 0xFF);
    w += 2;
    info[w] = @intCast(fullLabel.len);
    w += 1;
    @memcpy(info[w..][0..fullLabel.len], fullLabel);
    w += fullLabel.len;
    info[w] = @intCast(context.len);
    w += 1;
    if (context.len > 0) {
        @memcpy(info[w..][0..context.len], context);
        w += context.len;
    }
    if (prk.len == 48) {
        HkdfSha384.expand(out, info[0..w], prk[0..48].*);
    } else {
        HkdfSha256.expand(out, info[0..w], prk[0..32].*);
    }
}

/// Builds an owned `ClientSession` from a decoded NewSessionTicket and
/// the connection's resumption master secret (32 or 48 bytes, matching
/// the negotiated cipher suite's hash).
pub fn clientSessionFromTicket(
    allocator: Allocator,
    nst: handshakeMod.NewSessionTicket,
    resumptionMaster: []const u8,
    suite: tls.CipherSuite,
    host: []const u8,
    nowMs: u64,
) !ClientSession {
    return clientSessionFromTicketWithAlpn(allocator, nst, resumptionMaster, suite, host, null, nowMs);
}

/// Builds an owned `ClientSession` with explicit ALPN binding.
pub fn clientSessionFromTicketWithAlpn(
    allocator: Allocator,
    nst: handshakeMod.NewSessionTicket,
    resumptionMaster: []const u8,
    suite: tls.CipherSuite,
    host: []const u8,
    alpn: ?[]const u8,
    nowMs: u64,
) !ClientSession {
    if (!suiteSupportsResumption(suite)) return error.UnsupportedSuite;
    const hlen = handshakeMod.hashLenForSuite(suite);
    if (hlen != 32 and hlen != 48) return error.UnsupportedSuite;
    if (resumptionMaster.len < hlen) return error.InvalidResumptionMaster;
    var alpnBuf: [16]u8 = (@as([16]u8, @splat(0)));
    var alpnLen: u8 = 0;
    if (alpn) |a| {
        if (a.len > alpnBuf.len) return error.InvalidAlpn;
        alpnLen = @intCast(a.len);
        @memcpy(alpnBuf[0..alpnLen], a);
    }
    var result = ClientSession{
        .ticket = undefined,
        .psk = (@as([48]u8, @splat(0))),
        .ageAdd = nst.ageAdd,
        .createdMs = nowMs,
        .lifetimeSecs = nst.lifetimeSecs,
        .suite = suite,
        .host = undefined,
        .maxEarlyData = nst.maxEarlyData orelse 0,
        .alpn = alpnBuf,
        .alpnLen = alpnLen,
    };
    expandLabel(resumptionMaster[0..hlen], "resumption", nst.nonce, result.psk[0..hlen]);
    errdefer std.crypto.secureZero(u8, &result.psk);
    result.ticket = try allocator.dupe(u8, nst.ticket);
    errdefer allocator.free(result.ticket);
    result.host = try allocator.dupe(u8, host);
    return result;
}

/// Maximum ticket age the server will honor beyond nominal lifetime
/// (clock-skew tolerance, RFC 8446 Section 4.2.11.2 guidance).
pub const ticketSkewMs: i64 = 10_000;

/// Ticket plaintext layout:
/// V3: magic[4] || suite u16 || createdMs u64 || lifetimeSecs u32 || ageAdd u32 || maxEarlyData u32 || alpnLen u8 || alpn[16] || psk[48] = 91 bytes
/// V2: magic[4] || suite u16 || createdMs u64 || lifetimeSecs u32 || ageAdd u32 || maxEarlyData u32 || alpnLen u8 || alpn[16] || psk[32] = 75 bytes
/// V1: magic[4] || suite u16 || createdMs u64 || lifetimeSecs u32 || ageAdd u32 || psk[32] = 54 bytes
pub const ticketMagic: [4]u8 = .{ 'H', 'X', 'P', '3' };
pub const ticketMagicV2: [4]u8 = .{ 'H', 'X', 'P', '2' };
pub const ticketMagicV1: [4]u8 = .{ 'H', 'X', 'P', 'S' };
pub const ticketPlainLen: usize = 4 + 2 + 8 + 4 + 4 + 4 + 1 + 16 + 48;
pub const ticketPlainLenV2: usize = 4 + 2 + 8 + 4 + 4 + 4 + 1 + 16 + 32;
pub const ticketPlainLenV1: usize = 4 + 2 + 8 + 4 + 4 + 32;
pub const ticketNonceLen: usize = 12;
/// Serialized TLS session ticket size in bytes (current V3 format).
pub const ticketBlobLen: usize = ticketNonceLen + ticketPlainLen + ChaCha20Poly1305.tag_length;
/// Serialized TLS session ticket size in bytes for version 2.
pub const ticketBlobLenV2: usize = ticketNonceLen + ticketPlainLenV2 + ChaCha20Poly1305.tag_length;
/// Serialized TLS session ticket size in bytes for version 1.
pub const ticketBlobLenV1: usize = ticketNonceLen + ticketPlainLenV1 + ChaCha20Poly1305.tag_length;

/// A resumption PSK held by the client, bound to the origin host it was
/// issued for.
pub const ClientSession = struct {
    ticket: []u8,
    /// Resumption PSK, zero-padded to 48 bytes. Use `pskSlice()` for the
    /// active hash length (32 for SHA-256 suites, 48 for SHA-384 suites).
    psk: [48]u8,
    ageAdd: u32,
    createdMs: u64,
    lifetimeSecs: u32,
    suite: tls.CipherSuite,
    host: []u8,
    /// Maximum early data. Defaults to `0`.
    maxEarlyData: u32 = 0,
    /// Negotiated ALPN protocol.
    alpn: [16]u8 = (@as([16]u8, @splat(0))),
    /// ALPN length. Defaults to `0`.
    alpnLen: u8 = 0,
    /// QUIC peer transport limits remembered with a ticket, ordered as
    /// MAX_DATA, bidi-local, bidi-remote, uni, MAX_STREAMS bidi, uni.
    /// Required to enforce the previous connection's limits during 0-RTT.
    quicTransportLimits: ?[6]u64 = null,

    /// Active PSK bytes for this session's cipher suite hash.
    pub fn pskSlice(self: *const ClientSession) []const u8 {
        return self.psk[0..handshakeMod.hashLenForSuite(self.suite)];
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *ClientSession, allocator: Allocator) void {
        allocator.free(self.ticket);
        allocator.free(self.host);
        std.crypto.secureZero(u8, &self.psk);
        self.* = undefined;
    }

    /// Returns a deep copy of this client session allocated with `allocator`.
    pub fn dupe(self: *const ClientSession, allocator: Allocator) !ClientSession {
        var copy = ClientSession{
            .ticket = undefined,
            .psk = self.psk,
            .ageAdd = self.ageAdd,
            .createdMs = self.createdMs,
            .lifetimeSecs = self.lifetimeSecs,
            .suite = self.suite,
            .host = undefined,
            .maxEarlyData = self.maxEarlyData,
            .alpn = self.alpn,
            .alpnLen = self.alpnLen,
            .quicTransportLimits = self.quicTransportLimits,
        };
        errdefer std.crypto.secureZero(u8, &copy.psk);
        copy.ticket = try allocator.dupe(u8, self.ticket);
        errdefer allocator.free(copy.ticket);
        copy.host = try allocator.dupe(u8, self.host);
        return copy;
    }

    /// True when the ticket is still usable for `host` right now.
    pub fn isUsable(self: *const ClientSession, host: []const u8, nowMs: u64) bool {
        return self.isUsableWithAlpn(host, nowMs, null);
    }

    /// True when the ticket matches host, freshness, and optional ALPN protocol.
    pub fn isUsableWithAlpn(self: *const ClientSession, host: []const u8, nowMs: u64, targetAlpn: ?[]const u8) bool {
        if (!std.mem.eql(u8, self.host, host)) return false;
        if (self.ticket.len == 0 or self.lifetimeSecs == 0) return false;
        if (targetAlpn) |a| {
            if (a.len > 0 and (self.alpnLen == 0 or !std.mem.eql(u8, self.alpn[0..self.alpnLen], a))) return false;
        }
        if (nowMs < self.createdMs) return false;
        const ageMs = nowMs - self.createdMs;
        const maxAgeMs = (@as(u64, self.lifetimeSecs) *| 1000) +| @as(u64, @intCast(ticketSkewMs));
        return ageMs < maxAgeMs;
    }

    /// Obfuscated ticket age for the ClientHello offer (RFC 8446 4.2.11.2).
    pub fn obfuscatedAge(self: *const ClientSession, nowMs: u64) u32 {
        const ageMs: u64 = nowMs -| self.createdMs;
        const age: u32 = @truncate(ageMs);
        return age +% self.ageAdd;
    }
};

/// Server-side ticket protection keys. Stateless tickets: seal on issue,
/// open on offer. Keep `previous` across rotations so tickets sealed just
/// before a rotation still verify.
pub const TicketKeys = struct {
    current: [32]u8,
    previous: ?[32]u8 = null,
    additionalKeys: []const [32]u8 = &.{},

    /// Generates a fresh sealing key from OS entropy. Fails rather than
    /// falling back to a software PRNG: a predictable key would let
    /// anyone mint a valid session ticket.
    pub fn generate(io: std.Io) !TicketKeys {
        var k: TicketKeys = .{ .current = undefined };
        try io.randomSecure(&k.current);
        return k;
    }

    /// Rotates ticket keys, retaining the previous key for decryption.
    pub fn rotate(self: *TicketKeys, next: [32]u8) void {
        if (self.previous) |*prev| std.crypto.secureZero(u8, prev);
        self.previous = self.current;
        self.current = next;
    }

    /// Seals a ticket with optional maxEarlyData and ALPN binding.
    /// `psk` must be the hash length of `suite` (32 or 48 bytes).
    /// The ticket nonce comes from OS entropy, so this can fail.
    pub fn seal(
        self: *const TicketKeys,
        io: std.Io,
        psk: []const u8,
        suite: tls.CipherSuite,
        createdMs: u64,
        lifetimeSecs: u32,
        ageAdd: u32,
        maxEarlyData: u32,
        alpn: []const u8,
    ) ![ticketBlobLen]u8 {
        const hlen = handshakeMod.hashLenForSuite(suite);
        if ((hlen != 32 and hlen != 48) or psk.len != hlen) return error.InvalidTicket;
        var plain: [ticketPlainLen]u8 = undefined;
        @memcpy(plain[0..4], &ticketMagic);
        std.mem.writeInt(u16, plain[4..6], @backingInt(suite), .big);
        std.mem.writeInt(u64, plain[6..14], createdMs, .big);
        std.mem.writeInt(u32, plain[14..18], lifetimeSecs, .big);
        std.mem.writeInt(u32, plain[18..22], ageAdd, .big);
        std.mem.writeInt(u32, plain[22..26], maxEarlyData, .big);
        const aLen: u8 = @intCast(@min(alpn.len, 16));
        plain[26] = aLen;
        @memset(plain[27..43], 0);
        if (aLen > 0) @memcpy(plain[27..][0..aLen], alpn[0..aLen]);
        @memset(plain[43..91], 0);
        @memcpy(plain[43..][0..hlen], psk);

        var out: [ticketBlobLen]u8 = undefined;
        try io.randomSecure(out[0..ticketNonceLen]);
        var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
        ChaCha20Poly1305.encrypt(
            out[ticketNonceLen..][0..ticketPlainLen],
            &tag,
            &plain,
            &.{},
            out[0..ticketNonceLen].*,
            self.current,
        );
        @memcpy(out[ticketNonceLen + ticketPlainLen ..], &tag);
        std.crypto.secureZero(u8, &plain);
        return out;
    }

    /// Opens a ticket sealed by current or previous keys. Verifies magic,
    /// suite sanity, and lifetime against `nowMs`. Returns the PSK plus
    /// metadata; the caller decides acceptance (binder still required).
    pub fn open(self: *const TicketKeys, blob: []const u8, nowMs: u64) !struct {
        /// Resumption PSK, zero-padded to 48 bytes.
        psk: [48]u8,
        suite: tls.CipherSuite,
        createdMs: u64,
        lifetimeSecs: u32,
        ageAdd: u32,
        /// Maximum early data.
        maxEarlyData: u32,
        alpn: [16]u8,
        alpnLen: u8,
    } {
        const Format = enum { v1, v2, v3 };
        const format: Format = if (blob.len == ticketBlobLen)
            .v3
        else if (blob.len == ticketBlobLenV2)
            .v2
        else if (blob.len == ticketBlobLenV1)
            .v1
        else
            return error.InvalidTicket;
        const plainLen: usize = switch (format) {
            .v3 => ticketPlainLen,
            .v2 => ticketPlainLenV2,
            .v1 => ticketPlainLenV1,
        };
        const nonce = blob[0..ticketNonceLen].*;
        const ct = blob[ticketNonceLen..][0..plainLen];
        const tag = blob[ticketNonceLen + plainLen ..][0..ChaCha20Poly1305.tag_length].*;
        var plain: [ticketPlainLen]u8 = @splat(0);
        var ok = false;
        const keys: [2]?[32]u8 = .{ self.current, self.previous };
        for (keys) |kopt| {
            const k = kopt orelse continue;
            ChaCha20Poly1305.decrypt(plain[0..plainLen], ct, tag, &.{}, nonce, k) catch continue;
            ok = true;
            break;
        }
        if (!ok) {
            for (self.additionalKeys) |k| {
                ChaCha20Poly1305.decrypt(plain[0..plainLen], ct, tag, &.{}, nonce, k) catch continue;
                ok = true;
                break;
            }
        }
        if (!ok) return error.InvalidTicket;
        defer std.crypto.secureZero(u8, &plain);

        const magic = switch (format) {
            .v3 => &ticketMagic,
            .v2 => &ticketMagicV2,
            .v1 => &ticketMagicV1,
        };
        if (!std.mem.eql(u8, plain[0..4], magic)) return error.InvalidTicket;
        const suite: tls.CipherSuite = @fromBackingInt(@intCast(std.mem.readInt(u16, plain[4..6], .big)));
        const created = std.mem.readInt(u64, plain[6..14], .big);
        const lifetime = std.mem.readInt(u32, plain[14..18], .big);
        const ageAdd = std.mem.readInt(u32, plain[18..22], .big);
        if (lifetime == 0) return error.InvalidTicket;
        if (nowMs < created) return error.TicketExpired;
        const ageMs = nowMs - created;
        const maxAgeMs = (@as(u64, lifetime) *| 1000) +| @as(u64, @intCast(ticketSkewMs));
        if (ageMs > maxAgeMs) {
            return error.TicketExpired;
        }

        var maxEarlyData: u32 = 0;
        var alpn: [16]u8 = (@as([16]u8, @splat(0)));
        var alpnLen: u8 = 0;
        var psk: [48]u8 = @splat(0);
        switch (format) {
            .v3 => {
                maxEarlyData = std.mem.readInt(u32, plain[22..26], .big);
                alpnLen = plain[26];
                if (alpnLen > 16) return error.InvalidTicket;
                @memcpy(&alpn, plain[27..43]);
                const hlen = handshakeMod.hashLenForSuite(suite);
                if (hlen != 32 and hlen != 48) return error.InvalidTicket;
                @memcpy(psk[0..hlen], plain[43..][0..hlen]);
            },
            .v2 => {
                maxEarlyData = std.mem.readInt(u32, plain[22..26], .big);
                alpnLen = plain[26];
                if (alpnLen > 16) return error.InvalidTicket;
                @memcpy(&alpn, plain[27..43]);
                if (handshakeMod.hashLenForSuite(suite) != 32) return error.InvalidTicket;
                @memcpy(psk[0..32], plain[43..75]);
            },
            .v1 => {
                if (handshakeMod.hashLenForSuite(suite) != 32) return error.InvalidTicket;
                @memcpy(psk[0..32], plain[22..54]);
            },
        }
        return .{
            .psk = psk,
            .suite = suite,
            .createdMs = created,
            .lifetimeSecs = lifetime,
            .ageAdd = ageAdd,
            .maxEarlyData = maxEarlyData,
            .alpn = alpn,
            .alpnLen = alpnLen,
        };
    }
};

test "ticket seal/open round trip with expiry and rotation" {
    var keys = TicketKeys{ .current = (@as([32]u8, @splat(0x11))) };
    const psk = (@as([32]u8, @splat(0x42)));
    const blob = try keys.seal(testIo.get(), psk[0..], .AES_128_GCM_SHA256, 1_000_000, 3600, 0xA11CE, 0xFFFFFFFF, "h3");
    const opened = try keys.open(&blob, 1_000_000 + 1000);
    try std.testing.expectEqualSlices(u8, psk[0..], opened.psk[0..32]);
    try std.testing.expectEqual(tls.CipherSuite.AES_128_GCM_SHA256, opened.suite);
    try std.testing.expectEqual(@as(u64, 1_000_000), opened.createdMs);
    try std.testing.expectEqual(@as(u32, 3600), opened.lifetimeSecs);
    try std.testing.expectEqual(@as(u32, 0xA11CE), opened.ageAdd);
    try std.testing.expectEqual(@as(u32, 0xFFFFFFFF), opened.maxEarlyData);
    try std.testing.expectEqual(@as(u8, 2), opened.alpnLen);
    try std.testing.expectEqualStrings("h3", opened.alpn[0..opened.alpnLen]);

    // Expired tickets fail closed.
    try std.testing.expectError(error.TicketExpired, keys.open(&blob, 1_000_000 + 3600 * 1000 + ticketSkewMs + 1));
    // Corrupted blobs fail closed.
    var bad = blob;
    bad[20] ^= 0xFF;
    try std.testing.expectError(error.InvalidTicket, keys.open(&bad, 1_000_000 + 1000));

    // Rotation: old tickets still verify via `previous`, then die.
    keys.rotate((@as([32]u8, @splat(0x22))));
    const reopened = try keys.open(&blob, 1_000_000 + 1000);
    try std.testing.expectEqualSlices(u8, psk[0..], reopened.psk[0..32]);
    keys.rotate((@as([32]u8, @splat(0x33))));
    try std.testing.expectError(error.InvalidTicket, keys.open(&blob, 1_000_000 + 1000));
}

test "ticket seal/open round trip for SHA-384 PSK" {
    var keys = TicketKeys{ .current = (@as([32]u8, @splat(0x21))) };
    const psk: [48]u8 = @splat(0x7A);
    const blob = try keys.seal(testIo.get(), psk[0..], .AES_256_GCM_SHA384, 2_000_000, 7200, 0xBEEF, 0, "http/1.1");
    try std.testing.expectEqual(ticketBlobLen, blob.len);
    const opened = try keys.open(&blob, 2_000_000 + 1000);
    try std.testing.expectEqual(tls.CipherSuite.AES_256_GCM_SHA384, opened.suite);
    try std.testing.expectEqualSlices(u8, psk[0..], opened.psk[0..]);
    try std.testing.expectEqual(@as(u32, 0xBEEF), opened.ageAdd);
    try std.testing.expectEqualStrings("http/1.1", opened.alpn[0..opened.alpnLen]);

    // Wrong PSK length for the suite is rejected on seal.
    try std.testing.expectError(error.InvalidTicket, keys.seal(testIo.get(), psk[0..32], .AES_256_GCM_SHA384, 2_000_000, 7200, 1, 0, ""));
}

test "replay cache records and detects duplicates within window" {
    const a = std.testing.allocator;
    var rc = ReplayCache.init(a, 4);
    defer rc.deinit();

    // First attempt succeeds
    try std.testing.expect(rc.checkAndRecord("ticket_alpha_binder", 1000));
    // Immediate duplicate fails
    try std.testing.expect(!rc.checkAndRecord("ticket_alpha_binder", 1001));

    // Another distinct ticket succeeds
    try std.testing.expect(rc.checkAndRecord("ticket_beta_binder", 1002));
    try std.testing.expect(!rc.checkAndRecord("ticket_beta_binder", 1003));

    // After expiration window (10s), expired entry is purged
    try std.testing.expect(rc.checkAndRecord("ticket_gamma", 20000));
}

test "replay cache retains entries until the ticket expiry" {
    const a = std.testing.allocator;
    var rc = ReplayCache.init(a, 4);
    defer rc.deinit();
    // Ticket created at 1000 with a 3600s lifetime: retention until
    // 1000 + 3600s + skew, far beyond the 10s default window.
    rc.setTicketRetention(1_000, 3600);

    try std.testing.expect(rc.checkAndRecord("ticket_alpha_binder", 1_000));
    try std.testing.expect(!rc.checkAndRecord("ticket_alpha_binder", 1_001));
    // Well past the old 10s window but inside the ticket lifetime,
    // the same ticket is still a replay.
    try std.testing.expect(!rc.checkAndRecord("ticket_alpha_binder", 20_000));
    // A distinct ticket is still allowed (entry not expired).
    try std.testing.expect(rc.checkAndRecord("ticket_beta_binder", 20_000));
    // Once the ticket's retention deadline passes, a duplicate is
    // no longer blocked by the replay cache.
    const skew: u64 = @intCast(ticketSkewMs);
    const nowPast: u64 = 1_000 + 3600 * 1000 + skew + 1;
    try std.testing.expect(rc.checkAndRecord("ticket_alpha_binder", nowPast));
}

test "client session usability is host-bound and time-bound" {
    const a = std.testing.allocator;
    var s = ClientSession{
        .ticket = try a.dupe(u8, "tok"),
        .psk = (@as([48]u8, @splat(0))),
        .ageAdd = 7,
        .createdMs = 5_000,
        .lifetimeSecs = 10,
        .suite = .AES_128_GCM_SHA256,
        .host = try a.dupe(u8, "example.com"),
    };
    defer s.deinit(a);
    try std.testing.expect(s.isUsable("example.com", 8_000));
    try std.testing.expect(!s.isUsable("other.com", 8_000));
    try std.testing.expect(!s.isUsable("example.com", 5_000 + 10 * 1000 + ticketSkewMs));
    // Obfuscation round-trips through wrapping arithmetic.
    const obf = s.obfuscatedAge(9_000);
    try std.testing.expectEqual(@as(u32, 4000) +% 7, obf);
}

test "client session duplication frees ticket when host allocation fails" {
    const allocator = std.testing.allocator;
    var session = ClientSession{
        .ticket = try allocator.dupe(u8, "ticket"),
        .psk = @splat(0x5a),
        .ageAdd = 0,
        .createdMs = 1,
        .lifetimeSecs = 60,
        .suite = .AES_128_GCM_SHA256,
        .host = try allocator.dupe(u8, "example.com"),
    };
    defer session.deinit(allocator);

    var failing = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, session.dupe(failing.allocator()));
    try std.testing.expect(failing.has_induced_failure);
    try std.testing.expectEqual(failing.allocations, failing.deallocations);
}

test "TicketKeys.open checks additionalKeys and ClientSession rejects empty ALPN mismatch" {
    const a = std.testing.allocator;
    var keys = TicketKeys{ .current = @splat(0x11) };
    const psk: [32]u8 = @splat(0x42);
    const blob = try keys.seal(testIo.get(), &psk, .AES_128_GCM_SHA256, 1_000, 60, 1, 0, "h2");
    keys.rotate(@splat(0x22));
    keys.rotate(@splat(0x33));
    const extra = [_][32]u8{@splat(0x11)};
    keys.additionalKeys = &extra;
    const opened = try keys.open(&blob, 2_000);
    try std.testing.expectEqualSlices(u8, &psk, opened.psk[0..32]);

    var s = ClientSession{
        .ticket = try a.dupe(u8, "tok"),
        .psk = @splat(0),
        .ageAdd = 0,
        .createdMs = 1_000,
        .lifetimeSecs = 60,
        .suite = .AES_128_GCM_SHA256,
        .host = try a.dupe(u8, "example.com"),
    };
    defer s.deinit(a);
    try std.testing.expect(!s.isUsableWithAlpn("example.com", 2_000, "h2"));
    s.lifetimeSecs = 0;
    try std.testing.expect(!s.isUsableWithAlpn("example.com", 2_000, null));
}
