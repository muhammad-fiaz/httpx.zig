//! Bounded, thread-safe client cache for native TLS 1.2 sessions
//! (RFC 5077 tickets and session-ID state), keyed by origin and policy hash.

const std = @import("std");
const syncMod = @import("../../../common/root.zig").sync;
const clientMod = @import("client.zig");

pub const Cache = struct {
    mutex: syncMod.Spinlock = .{},
    entries: [32]?Entry = @splat(null),
    nextSlot: usize = 0,

    const Entry = struct {
        host: [64]u8 = @splat(0),
        hostLen: u8 = 0,
        port: u16 = 0,
        policyHash: [32]u8 = @splat(0),
        session: clientMod.ClientSession = undefined,
    };

    fn wipeEntry(entry: *Entry) void {
        entry.session.zero();
    }

    /// Releases all cached session state.
    pub fn deinit(self: *Cache) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        for (&self.entries) |*slot| {
            if (slot.*) |*entry| wipeEntry(entry);
            slot.* = null;
        }
        self.nextSlot = 0;
    }

    /// Stores a copy of `session` for `host`/`port` under `policyHash`.
    /// Replaces an existing entry for the same origin and policy.
    pub fn putWithPolicy(
        self: *Cache,
        host: []const u8,
        port: u16,
        session: *const clientMod.ClientSession,
        policyHash: [32]u8,
    ) void {
        if (host.len == 0 or host.len > 64) return;
        if (session.ticketLen == 0 and session.id().len == 0) return;
        self.mutex.lock();
        defer self.mutex.unlock();

        for (&self.entries) |*slot| {
            if (slot.*) |*entry| {
                if (entry.port == port and entry.hostLen == host.len and
                    std.mem.eql(u8, entry.host[0..entry.hostLen], host) and
                    std.mem.eql(u8, &entry.policyHash, &policyHash))
                {
                    wipeEntry(entry);
                    entry.host = @splat(0);
                    @memcpy(entry.host[0..host.len], host);
                    entry.hostLen = @intCast(host.len);
                    entry.policyHash = policyHash;
                    entry.session = session.*;
                    return;
                }
            }
        }

        const target = &self.entries[self.nextSlot];
        if (target.*) |*old| wipeEntry(old);
        self.nextSlot = (self.nextSlot + 1) % self.entries.len;
        var fresh: Entry = .{
            .host = @splat(0),
            .hostLen = @intCast(host.len),
            .port = port,
            .policyHash = policyHash,
            .session = session.*,
        };
        @memcpy(fresh.host[0..host.len], host);
        target.* = fresh;
    }

    /// Returns a copy of the usable session for `host`/`port`, or null.
    /// The caller should call `zero()` on the returned value when done.
    pub fn getWithPolicy(
        self: *Cache,
        host: []const u8,
        port: u16,
        nowMs: i64,
        policyHash: [32]u8,
    ) ?clientMod.ClientSession {
        if (host.len == 0 or host.len > 64) return null;
        self.mutex.lock();
        defer self.mutex.unlock();
        for (&self.entries) |*slot| {
            if (slot.*) |*entry| {
                if (entry.port == port and entry.hostLen == host.len and
                    std.mem.eql(u8, entry.host[0..entry.hostLen], host) and
                    std.mem.eql(u8, &entry.policyHash, &policyHash))
                {
                    if (entry.session.ticketLen > 0) {
                        if (!entry.session.ticketUsable(nowMs)) return null;
                        return entry.session;
                    }
                    if (entry.session.id().len > 0) return entry.session;
                    return null;
                }
            }
        }
        return null;
    }
};

test "TLS 1.2 client session cache stores, keys by policy, and expires tickets" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var cache: Cache = .{};
    defer cache.deinit();

    const ticketKeys: @import("ticket.zig").TicketKeys = .{ .current = @splat(0x42) };
    const master: [48]u8 = @splat(0x11);
    const blob = try ticketKeys.seal(io, master, .ecdhe_ecdsa_aes_128_gcm_sha256, true, "http/1.1", 1000, 60);
    var session: clientMod.ClientSession = .{
        .sessionId = @splat(0),
        .sessionIdLen = 0,
        .masterSecret = master,
        .suite = .ecdhe_ecdsa_aes_128_gcm_sha256,
        .extendedMasterSecret = true,
        .ticketLen = blob.len,
        .ticketLifetimeSecs = 60,
        .ticketIssuedMs = 1000,
    };
    defer session.zero();
    @memcpy(session.ticketBuf[0..blob.len], &blob);

    const policy_a: [32]u8 = @splat(0xA1);
    const policy_b: [32]u8 = @splat(0xB2);
    cache.putWithPolicy("example.com", 443, &session, policy_a);

    var got = cache.getWithPolicy("example.com", 443, 2000, policy_a) orelse return error.MissingSession;
    defer got.zero();
    try std.testing.expectEqualSlices(u8, &blob, got.ticket());
    try std.testing.expect(cache.getWithPolicy("example.com", 443, 2000, policy_b) == null);
    try std.testing.expect(cache.getWithPolicy("other.com", 443, 2000, policy_a) == null);
    try std.testing.expect(cache.getWithPolicy("example.com", 443, 62_000, policy_a) == null);

    // Replacing the same origin/policy keeps one entry.
    session.ticketIssuedMs = 3000;
    cache.putWithPolicy("example.com", 443, &session, policy_a);
    var replaced = cache.getWithPolicy("example.com", 443, 4000, policy_a) orelse return error.MissingSession;
    defer replaced.zero();
    try std.testing.expectEqual(@as(u64, 3000), replaced.ticketIssuedMs);
}
