//! Connection pool: bounded reuse of plain-TCP and HTTP/2 connections.
//!
//! v2 semantics (documented honestly):
//!   * The pool PARKS healthy keep-alive connections and hands them back.
//!   * `maxConnections` caps total parked entries (plain + H2 combined).
//!   * `maxPerHost` caps parked entries per origin ("host", port, scheme).
//!   * Parked entries expire after `idleMs`, or after
//!     `maxParkedMs` measured from FIRST parking (plain) or from
//!     connection creation (H2, which carries its creation ledger).
//!   * HTTP/2 connections are pooled per origin+scheme (h2c vs h2-TLS
//!     never mix). A checked-out H2 connection is EXCLUSIVELY owned by
//!     its borrower until release — one request at a time per session,
//!     which reuses TCP+TLS+SETTINGS across sequential requests without
//!     any per-stream locking. Concurrent requests to one origin use
//!     multiple pooled sessions.
//!   * Everything dropped goes through drainThenClose (plain) or session
//!     deinit (H2) — no socket leaks.
//!
//! Thread-safety: internally synchronized; shareable across threads.
//! The pool spinlock is only ever held for list bookkeeping, never
//! across socket I/O.
//!
//! References:
//!   - RFC 9110 Section 9.3.4 — Connection Management (keep-alive)
//!   - RFC 9112 Section 9.6 — Persistence (connection reuse)
//!   - RFC 9113 Section 5.5 — HTTP/2 connection reuse across streams

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const tcp = @import("../sockets/root.zig").tcp;
const sync = @import("../common/root.zig").sync;
const clock = @import("../common/root.zig").clock;
const tlsClientMod = @import("../protocols/tls/root.zig").client;
const h2Transport = @import("../protocols/http2/root.zig").transport;
const h3Transport = @import("../protocols/http3/root.zig").transport;
const z = @import("zigantic");

/// Validation schema for `PoolConfig`.
pub const PoolConfigSchema = z.objectOf(.{
    // Maximum total parked connections. Defaults to `256`.
    .maxConnections = z.withDefault(z.nonNegativeInt(u32, .{}), 256),
    // Maximum parked connections per host. Defaults to `16`.
    .maxPerHost = z.withDefault(z.nonNegativeInt(u16, .{}), 16),
    // Idle time before a parked connection expires in milliseconds. Defaults to
    // `30000`; negative values expire parked connections immediately.
    .idleMs = z.withDefault(z.integer(i64, .{}), 30_000),
    // Maximum parked lifetime in milliseconds. Defaults to `300000`; negative
    // values expire parked connections immediately.
    .maxParkedMs = z.withDefault(z.integer(i64, .{}), 300_000),
}, .{});
/// Connection pool sizing and idle-time configuration.
pub const PoolConfig = PoolConfigSchema.Value;

/// Upper bound on expired HTTP/3 sessions detached under the pool lock and
/// destroyed after unlocking. PooledConn.deinit joins the QUIC pump thread,
/// so it must never run while `mu` is held.
const maxInlineReap = 256;

/// Point-in-time connection pool statistics.
pub const Snapshot = struct {
    /// Pool hit count.
    hits: u64,
    /// Pool miss count.
    misses: u64,
    /// Number of connections released back to the pool.
    released: u64,
    /// Number of connections currently parked.
    parkedNow: u64,
    /// Connections dropped because they expired.
    droppedStale: u64,
    /// Connections dropped because a pool limit was reached.
    droppedLimit: u64,
};

/// Atomic counters backing pool statistics snapshots.
pub const Stats = struct {
    /// Atomic count of pool hits.
    hits: std.atomic.Value(usize) = .init(0),
    /// Atomic count of pool misses.
    misses: std.atomic.Value(usize) = .init(0),
    /// Atomic count of released connections.
    released: std.atomic.Value(usize) = .init(0),
    /// Atomic count of currently parked connections.
    parkedNow: std.atomic.Value(usize) = .init(0),
    /// Atomic count of stale dropped connections.
    droppedStale: std.atomic.Value(usize) = .init(0),
    /// Atomic count of limit dropped connections.
    droppedLimit: std.atomic.Value(usize) = .init(0),

    /// Takes a consistent numeric snapshot of the pool counters.
    pub fn snapshot(self: *const Stats) Snapshot {
        return .{
            .hits = @intCast(self.hits.load(.monotonic)),
            .misses = @intCast(self.misses.load(.monotonic)),
            .released = @intCast(self.released.load(.monotonic)),
            .parkedNow = @intCast(self.parkedNow.load(.monotonic)),
            .droppedStale = @intCast(self.droppedStale.load(.monotonic)),
            .droppedLimit = @intCast(self.droppedLimit.load(.monotonic)),
        };
    }
};

const ConnKey = struct {
    host: [256]u8,
    hostLen: u16,
    port: u16,

    fn init(host: []const u8, port: u16) ?ConnKey {
        if (host.len == 0 or host.len > 255) return null;
        var k = ConnKey{ .host = undefined, .hostLen = @intCast(host.len), .port = port };
        @memcpy(k.host[0..host.len], host);
        return k;
    }

    fn eql(a: ConnKey, b: ConnKey) bool {
        return a.port == b.port and a.hostLen == b.hostLen and
            std.mem.eql(u8, a.host[0..a.hostLen], b.host[0..b.hostLen]);
    }
};

const IdleConn = struct {
    socket: tcp.Socket,
    key: ConnKey,
    /// Time the connection entered the pool, in milliseconds.
    parkedAtMs: i64,
};

/// Origin key for a pooled TLS HTTP/1.x connection.
const TlsKey = struct {
    host: [256]u8,
    hostLen: u16,
    port: u16,
    policy: [32]u8,

    fn init(host: []const u8, port: u16, policy: [32]u8) ?TlsKey {
        if (host.len == 0 or host.len > 255) return null;
        var k = TlsKey{ .host = undefined, .hostLen = @intCast(host.len), .port = port, .policy = policy };
        @memcpy(k.host[0..host.len], host);
        return k;
    }

    fn eql(a: TlsKey, b: TlsKey) bool {
        return a.port == b.port and a.hostLen == b.hostLen and
            std.mem.eql(u8, a.host[0..a.hostLen], b.host[0..b.hostLen]) and
            std.mem.eql(u8, &a.policy, &b.policy);
    }
};

const IdleTls = struct {
    client: *tlsClientMod.Client.PooledTlsConn,
    key: TlsKey,
    /// Time the connection entered the pool, in milliseconds.
    parkedAtMs: i64,
    /// Time the connection was created, in milliseconds.
    createdAtMs: i64,
};

/// Origin key for a pooled HTTP/2 session. The `tls` bit keeps h2c and
/// h2-TLS sessions in disjoint lanes (different transports entirely).
const H2Key = struct {
    host: [256]u8,
    hostLen: u16,
    port: u16,
    tls: bool,
    policy: [32]u8,

    fn init(host: []const u8, port: u16, tls: bool, policy: [32]u8) ?H2Key {
        if (host.len == 0 or host.len > 255) return null;
        var k = H2Key{ .host = undefined, .hostLen = @intCast(host.len), .port = port, .tls = tls, .policy = policy };
        @memcpy(k.host[0..host.len], host);
        return k;
    }

    fn eql(a: H2Key, b: H2Key) bool {
        return a.port == b.port and a.tls == b.tls and a.hostLen == b.hostLen and
            std.mem.eql(u8, a.host[0..a.hostLen], b.host[0..b.hostLen]) and
            std.mem.eql(u8, &a.policy, &b.policy);
    }
};

const IdleH2 = struct {
    client: *h2Transport.PooledConn,
    key: H2Key,
    /// Time the connection entered the pool, in milliseconds.
    parkedAtMs: i64,
    /// Time the connection was created, in milliseconds.
    createdAtMs: i64,
};

/// Origin key for a pooled HTTP/3 session.
const H3Key = struct {
    host: [256]u8,
    hostLen: u16,
    port: u16,
    policy: [32]u8,

    fn init(host: []const u8, port: u16, policy: [32]u8) ?H3Key {
        if (host.len == 0 or host.len > 255) return null;
        var k = H3Key{ .host = undefined, .hostLen = @intCast(host.len), .port = port, .policy = policy };
        @memcpy(k.host[0..host.len], host);
        return k;
    }

    fn eql(a: H3Key, b: H3Key) bool {
        return a.port == b.port and a.hostLen == b.hostLen and
            std.mem.eql(u8, a.host[0..a.hostLen], b.host[0..b.hostLen]) and
            std.mem.eql(u8, &a.policy, &b.policy);
    }
};

const IdleH3 = struct {
    client: *h3Transport.PooledConn,
    key: H3Key,
    /// Time the connection entered the pool, in milliseconds.
    parkedAtMs: i64,
    /// Time the connection was created, in milliseconds.
    createdAtMs: i64,
};

/// Keep-alive connection pool for HTTP/1, TLS, HTTP/2, and HTTP/3.
pub const Pool = struct {
    /// Allocator owning parked connection state.
    allocator: Allocator,
    /// I/O handle used for time queries.
    io: std.Io,
    /// Pool sizing and idle-time configuration.
    cfg: PoolConfig,
    /// Lock protecting parked connection lists.
    mu: sync.Spinlock = .{},
    /// Idle plain HTTP/1 connections.
    idle: std.ArrayList(IdleConn),
    /// Idle TLS HTTP/1 connections.
    idleTls: std.ArrayList(IdleTls),
    /// Idle HTTP/2 connections.
    idleH2: std.ArrayList(IdleH2),
    /// Idle HTTP/3 connections.
    idleH3: std.ArrayList(IdleH3),
    /// Pool hit and drop counters.
    stats: Stats = .{},

    /// Initializes an empty connection pool with configuration.
    pub fn init(allocator: Allocator, io: std.Io, cfg: PoolConfig) Pool {
        return .{
            .allocator = allocator,
            .io = io,
            .cfg = cfg,
            .idle = .empty,
            .idleTls = .empty,
            .idleH2 = .empty,
            .idleH3 = .empty,
        };
    }

    /// Closes and frees every parked connection.
    pub fn deinit(self: *Pool) void {
        self.purge();
        self.idle.deinit(self.allocator);
        self.idleTls.deinit(self.allocator);
        self.idleH2.deinit(self.allocator);
        self.idleH3.deinit(self.allocator);
    }

    /// Returns a numeric snapshot of pool statistics.
    pub fn statsSnapshot(self: *const Pool) Snapshot {
        return self.stats.snapshot();
    }

    fn totalParkedLocked(self: *const Pool) usize {
        return self.idle.items.len + self.idleTls.items.len + self.idleH2.items.len + self.idleH3.items.len;
    }

    /// Returns the number of currently parked connections.
    pub fn parkedCount(self: *Pool) usize {
        self.mu.lock();
        defer self.mu.unlock();
        return self.totalParkedLocked();
    }

    /// Pop a reusable TLS HTTP/1.x connection for this origin and security policy, or null.
    pub fn acquireTls(self: *Pool, host: []const u8, port: u16, policy: [32]u8) ?*tlsClientMod.Client.PooledTlsConn {
        const key = TlsKey.init(host, port, policy) orelse {
            _ = self.stats.misses.fetchAdd(1, .monotonic);
            return null;
        };
        const now = clock.monotonicMillis(self.io);
        while (true) {
            self.mu.lock();
            self.sweepTlsLocked(now);
            const idx: ?usize = blk: {
                for (self.idleTls.items, 0..) |*c, i| {
                    if (c.key.eql(key)) break :blk i;
                }
                break :blk null;
            };
            const i = idx orelse {
                self.mu.unlock();
                _ = self.stats.misses.fetchAdd(1, .monotonic);
                return null;
            };
            const entry = self.idleTls.swapRemove(i);
            _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
            self.mu.unlock();

            if (entry.client.isReusable()) {
                _ = self.stats.hits.fetchAdd(1, .monotonic);
                return entry.client;
            }
            entry.client.deinit();
            _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
        }
    }

    /// Return a TLS HTTP/1.x connection for future reuse. Destroyed when
    /// any cap is hit, when expired, or when no longer reusable.
    pub fn releaseTls(self: *Pool, host: []const u8, port: u16, policy: [32]u8, client: *tlsClientMod.Client.PooledTlsConn) void {
        const key = TlsKey.init(host, port, policy) orelse {
            client.deinit();
            return;
        };
        if (!client.isReusable()) {
            client.deinit();
            return;
        }
        const now = clock.monotonicMillis(self.io);
        self.mu.lock();
        if (!self.canParkTlsLocked(key)) {
            self.mu.unlock();
            client.deinit();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.idleTls.append(self.allocator, .{
            .client = client,
            .key = key,
            .parkedAtMs = now,
            .createdAtMs = client.createdAtMs,
        }) catch {
            self.mu.unlock();
            client.deinit();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
        self.mu.unlock();
    }

    fn canParkTlsLocked(self: *Pool, key: TlsKey) bool {
        if (self.totalParkedLocked() >= self.cfg.maxConnections) return false;
        var n: u32 = 0;
        for (self.idleTls.items) |*c| {
            if (c.key.eql(key)) n += 1;
        }
        return n < self.cfg.maxPerHost;
    }

    fn sweepTlsLocked(self: *Pool, now: i64) void {
        var i: usize = 0;
        while (i < self.idleTls.items.len) {
            const c = &self.idleTls.items[i];
            const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
            const lifeExpired = self.cfg.maxParkedMs != 0 and
                now - c.createdAtMs > self.cfg.maxParkedMs;
            if (idleExpired or lifeExpired or !c.client.isReusable()) {
                const stale = self.idleTls.swapRemove(i);
                _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
                stale.client.deinit();
                _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
                continue;
            }
            i += 1;
        }
    }

    /// Pop a reusable HTTP/2 session for this origin+scheme, or null.
    /// The returned session is EXCLUSIVELY owned by the caller until
    /// `releaseH2` (or `deinit` when done). Stale (closed/GOAWAY/expired)
    /// sessions are destroyed instead of returned — never handed out.
    pub fn acquireH2(self: *Pool, host: []const u8, port: u16, tls: bool) ?*h2Transport.PooledConn {
        return self.acquireH2WithPolicy(host, port, tls, @splat(0));
    }

    /// Pop a reusable HTTP/2 session for this origin+scheme+TLS-policy, or null.
    pub fn acquireH2WithPolicy(self: *Pool, host: []const u8, port: u16, tls: bool, policy: [32]u8) ?*h2Transport.PooledConn {
        const key = H2Key.init(host, port, tls, policy) orelse {
            _ = self.stats.misses.fetchAdd(1, .monotonic);
            return null;
        };
        const now = clock.monotonicMillis(self.io);
        while (true) {
            self.mu.lock();
            self.sweepH2Locked(now);
            const idx: ?usize = blk: {
                for (self.idleH2.items, 0..) |*c, i| {
                    if (c.key.eql(key)) break :blk i;
                }
                break :blk null;
            };
            const i = idx orelse {
                self.mu.unlock();
                _ = self.stats.misses.fetchAdd(1, .monotonic);
                return null;
            };
            const entry = self.idleH2.swapRemove(i);
            _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
            self.mu.unlock();

            // Validate outside the spinlock: parked sessions are
            // untouched by anyone else, so no lock is needed to read
            // session state here.
            if (entry.client.isReusable()) {
                _ = self.stats.hits.fetchAdd(1, .monotonic);
                return entry.client;
            }
            entry.client.deinit();
            _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
        }
    }

    /// Return an H2 session for future reuse. Destroyed instead when any
    /// cap is hit, when expired, or when no longer reusable. Never leaks.
    pub fn releaseH2(self: *Pool, host: []const u8, port: u16, tls: bool, client: *h2Transport.PooledConn) void {
        self.releaseH2WithPolicy(host, port, tls, @splat(0), client);
    }

    /// Return an H2 session keyed by origin+scheme+TLS-policy for future reuse.
    pub fn releaseH2WithPolicy(self: *Pool, host: []const u8, port: u16, tls: bool, policy: [32]u8, client: *h2Transport.PooledConn) void {
        const key = H2Key.init(host, port, tls, policy) orelse {
            client.deinit();
            return;
        };
        if (!client.isReusable()) {
            client.deinit();
            return;
        }
        const now = clock.monotonicMillis(self.io);
        self.mu.lock();
        if (!self.canParkH2Locked(key)) {
            self.mu.unlock();
            client.deinit();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.idleH2.append(self.allocator, .{
            .client = client,
            .key = key,
            .parkedAtMs = now,
            .createdAtMs = client.createdAtMs,
        }) catch {
            self.mu.unlock();
            client.deinit();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
        self.mu.unlock();
    }

    fn canParkH2Locked(self: *Pool, key: H2Key) bool {
        if (self.totalParkedLocked() >= self.cfg.maxConnections) return false;
        var n: u32 = 0;
        for (self.idleH2.items) |*c| {
            if (c.key.eql(key)) n += 1;
        }
        return n < self.cfg.maxPerHost;
    }

    /// Pop a reusable HTTP/3 session for this origin and security policy, or null.
    pub fn acquireH3(self: *Pool, host: []const u8, port: u16, policy: [32]u8) ?*h3Transport.PooledConn {
        const key = H3Key.init(host, port, policy) orelse {
            _ = self.stats.misses.fetchAdd(1, .monotonic);
            return null;
        };
        const now = clock.monotonicMillis(self.io);
        while (true) {
            // Expired H3 sessions must be deinitialised outside the spinlock:
            // PooledConn.deinit joins the QUIC pump thread. A bounded batch
            // keeps the stack cost fixed; anything left over is swept on the
            // next call (the entry is not handed out because isReusable is
            // checked below only for entries removed by key).
            var staleBuf: [maxInlineReap]*h3Transport.PooledConn = undefined;
            var staleCount: usize = 0;
            self.mu.lock();
            self.sweepH3Locked(now, &staleBuf, &staleCount);
            const idx: ?usize = blk: {
                for (self.idleH3.items, 0..) |*c, i| {
                    if (!c.key.eql(key)) continue;
                    // A full reap batch can leave expired entries parked.
                    // Never hand one out just because its key matches.
                    const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
                    const lifeExpired = self.cfg.maxParkedMs != 0 and
                        now - c.createdAtMs > self.cfg.maxParkedMs;
                    if (idleExpired or lifeExpired) continue;
                    break :blk i;
                }
                break :blk null;
            };
            const i = idx orelse {
                self.mu.unlock();
                self.reapH3(staleBuf[0..staleCount]);
                _ = self.stats.misses.fetchAdd(1, .monotonic);
                return null;
            };
            const entry = self.idleH3.swapRemove(i);
            _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
            self.mu.unlock();
            self.reapH3(staleBuf[0..staleCount]);

            if (entry.client.isReusable()) {
                _ = self.stats.hits.fetchAdd(1, .monotonic);
                return entry.client;
            }
            entry.client.deinit();
            _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
        }
    }

    /// Return an H3 session for future reuse. Destroyed instead when any
    /// cap is hit, when expired, or when no longer reusable. Never leaks.
    pub fn releaseH3(self: *Pool, host: []const u8, port: u16, policy: [32]u8, client: *h3Transport.PooledConn) void {
        const key = H3Key.init(host, port, policy) orelse {
            client.deinit();
            return;
        };
        if (!client.isReusable()) {
            client.deinit();
            return;
        }
        const now = clock.monotonicMillis(self.io);
        self.mu.lock();
        if (!self.canParkH3Locked(key)) {
            self.mu.unlock();
            client.deinit();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.idleH3.append(self.allocator, .{
            .client = client,
            .key = key,
            .parkedAtMs = now,
            .createdAtMs = client.createdAtMs,
        }) catch {
            self.mu.unlock();
            client.deinit();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
        self.mu.unlock();
    }

    fn canParkH3Locked(self: *Pool, key: H3Key) bool {
        if (self.totalParkedLocked() >= self.cfg.maxConnections) return false;
        var n: u32 = 0;
        for (self.idleH3.items) |*c| {
            if (c.key.eql(key)) n += 1;
        }
        return n < self.cfg.maxPerHost;
    }

    /// Detach expired H3 sessions under the lock. The caller must deinit the
    /// returned pointers after unlocking (PooledConn.deinit joins a thread).
    fn sweepH3Locked(
        self: *Pool,
        now: i64,
        staleOut: []*h3Transport.PooledConn,
        staleCount: *usize,
    ) void {
        var i: usize = 0;
        while (i < self.idleH3.items.len) {
            const c = &self.idleH3.items[i];
            const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
            const lifeExpired = self.cfg.maxParkedMs != 0 and
                now - c.createdAtMs > self.cfg.maxParkedMs;
            if (idleExpired or lifeExpired) {
                if (staleCount.* == staleOut.len) {
                    // Batch full: leave the rest for the next sweep. They
                    // remain in the list and are never returned because the
                    // expiry check above runs before key matching.
                    i += 1;
                    continue;
                }
                const stale = self.idleH3.swapRemove(i);
                _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
                staleOut[staleCount.*] = stale.client;
                staleCount.* += 1;
                _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
                continue;
            }
            i += 1;
        }
    }

    /// Deinitialise detached H3 sessions. Never called while `mu` is held.
    fn reapH3(self: *Pool, stale: []*h3Transport.PooledConn) void {
        _ = self;
        for (stale) |client| client.deinit();
    }

    /// Drop H2 entries expired by idle time or by connection lifetime
    /// (measured from creation). Caller holds `mu`. H2 session deinit
    /// performs no blocking I/O (socket close + allocator frees only),
    /// so destroying inline — like the plain-socket sweep's close —
    /// cannot stall borrowers.
    fn sweepH2Locked(self: *Pool, now: i64) void {
        var i: usize = 0;
        while (i < self.idleH2.items.len) {
            const c = &self.idleH2.items[i];
            const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
            const lifeExpired = self.cfg.maxParkedMs != 0 and
                now - c.createdAtMs > self.cfg.maxParkedMs;
            if (idleExpired or lifeExpired) {
                const stale = self.idleH2.swapRemove(i);
                _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
                stale.client.deinit();
                _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
                continue;
            }
            i += 1;
        }
    }

    /// Pop a healthy reusable connection for this origin, or null (miss).
    /// Lazily sweeps globally-expired entries first, so idle connections to
    /// cold origins do not sit ESTABLISHED past idleMs/maxParkedMs.
    pub fn acquire(self: *Pool, host: []const u8, port: u16) ?tcp.Socket {
        const key = ConnKey.init(host, port) orelse {
            _ = self.stats.misses.fetchAdd(1, .monotonic);
            return null;
        };
        const now = clock.monotonicMillis(self.io);
        var staleBuf: [maxInlineReap]*h3Transport.PooledConn = undefined;
        var staleCount: usize = 0;
        self.mu.lock();
        defer {
            self.mu.unlock();
            // H3 teardown joins the pump thread: never under the spinlock.
            self.reapH3(staleBuf[0..staleCount]);
        }

        // Global lazy sweep (no background thread): drop expired entries for
        // ANY origin. Skip empty protocol lanes and check each idle socket once.
        if (self.idleTls.items.len > 0) self.sweepTlsLocked(now);
        if (self.idleH2.items.len > 0) self.sweepH2Locked(now);
        if (self.idleH3.items.len > 0) self.sweepH3Locked(now, &staleBuf, &staleCount);
        var matchIdx: ?usize = null;
        var i: usize = 0;
        while (i < self.idle.items.len) {
            const c = &self.idle.items[i];
            const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
            const parkedExpired = self.cfg.maxParkedMs != 0 and
                now - c.parkedAtMs > self.cfg.maxParkedMs;
            if (idleExpired or parkedExpired or !c.socket.isAlive()) {
                const stale = self.idle.swapRemove(i);
                _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
                stale.socket.close();
                _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
                continue;
            }
            if (matchIdx == null and c.key.eql(key)) matchIdx = i;
            i += 1;
        }
        if (matchIdx) |idx| {
            const sock = self.idle.swapRemove(idx).socket;
            _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
            _ = self.stats.hits.fetchAdd(1, .monotonic);
            return sock;
        }
        _ = self.stats.misses.fetchAdd(1, .monotonic);
        return null;
    }

    /// True when another connection may still be parked for this origin.
    pub fn canPark(self: *Pool, host: []const u8, port: u16) bool {
        const key = ConnKey.init(host, port) orelse return false;
        self.mu.lock();
        defer self.mu.unlock();
        if (self.totalParkedLocked() >= self.cfg.maxConnections) return false;
        var n: u32 = 0;
        for (self.idle.items) |*c| {
            if (c.key.eql(key)) n += 1;
        }
        return n < self.cfg.maxPerHost;
    }

    /// Return a healthy connection for future reuse. Drops it instead when
    /// any cap is hit. Never leaks.
    pub fn release(self: *Pool, host: []const u8, port: u16, socket: tcp.Socket) void {
        const key = ConnKey.init(host, port) orelse {
            socket.drainThenClose();
            return;
        };
        const now = clock.monotonicMillis(self.io);
        self.mu.lock();

        if (!self.canParkLocked(key)) {
            self.mu.unlock();
            // drainThenClose reads until EOF and may block on a peer that
            // keeps the socket open. Do it after unlocking so one rejected
            // connection cannot stall every borrower.
            socket.drainThenClose();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.idle.append(self.allocator, .{
            .socket = socket,
            .key = key,
            .parkedAtMs = now,
        }) catch {
            self.mu.unlock();
            socket.drainThenClose();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
        self.mu.unlock();
    }

    fn canParkLocked(self: *Pool, key: ConnKey) bool {
        if (self.totalParkedLocked() >= self.cfg.maxConnections) return false;
        var n: u32 = 0;
        for (self.idle.items) |*c| {
            if (c.key.eql(key)) n += 1;
        }
        return n < self.cfg.maxPerHost;
    }

    /// Close everything immediately. Pops entries under lock, then closes
    /// outside the lock so a blocking drain never stalls other borrowers.
    pub fn purge(self: *Pool) void {
        self.mu.lock();
        // Move the lists out without allocating. `toOwnedSlice` may need to
        // shrink its backing allocation and can fail; ignoring that failure
        // would leave live connections in a list that purge reports empty.
        const owned = self.idle;
        const ownedTls = self.idleTls;
        const ownedH2 = self.idleH2;
        const ownedH3 = self.idleH3;
        self.idle = .empty;
        self.idleTls = .empty;
        self.idleH2 = .empty;
        self.idleH3 = .empty;
        _ = self.stats.parkedNow.store(0, .monotonic);
        self.mu.unlock();
        for (owned.items) |*c| {
            c.socket.drainThenClose();
        }
        var plainList = owned;
        plainList.deinit(self.allocator);
        for (ownedTls.items) |*c| {
            c.client.deinit();
        }
        var tlsList = ownedTls;
        tlsList.deinit(self.allocator);
        for (ownedH2.items) |*c| {
            c.client.deinit();
        }
        var h2List = ownedH2;
        h2List.deinit(self.allocator);
        for (ownedH3.items) |*c| {
            c.client.deinit();
        }
        var h3List = ownedH3;
        h3List.deinit(self.allocator);
    }

    /// Drop stale/expired entries opportunistically (plain, TLS, H2, and H3).
    pub fn sweepExpired(self: *Pool) void {
        const now = clock.monotonicMillis(self.io);
        var staleBuf: [maxInlineReap]*h3Transport.PooledConn = undefined;
        var staleCount: usize = 0;
        self.mu.lock();
        self.sweepTlsLocked(now);
        self.sweepH2Locked(now);
        self.sweepH3Locked(now, &staleBuf, &staleCount);
        var i: usize = 0;
        while (i < self.idle.items.len) {
            const c = &self.idle.items[i];
            const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
            const parkedExpired = self.cfg.maxParkedMs != 0 and
                now - c.parkedAtMs > self.cfg.maxParkedMs;
            if (idleExpired or parkedExpired or !c.socket.isAlive()) {
                const stale = self.idle.swapRemove(i);
                _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
                // Non-blocking close: never drain under the spinlock.
                stale.socket.close();
                _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
            } else {
                i += 1;
            }
        }
        self.mu.unlock();
        self.reapH3(staleBuf[0..staleCount]);
    }

    fn dropAt(self: *Pool, i: usize) void {
        const c = self.idle.items[i];
        // Caller holds mu: use non-blocking close to avoid stalling the pool.
        c.socket.close();
        _ = self.idle.swapRemove(i);
        _ = self.stats.droppedStale.fetchAdd(1, .monotonic);
        _ = self.stats.parkedNow.store(self.totalParkedLocked(), .monotonic);
    }
};

// Tests

const tTcp = tcp;

test "release then acquire reuses connection" {
    if (builtin.single_threaded) return;
    var ctx = try tTcp.IoContext.init(std.testing.allocator);
    defer ctx.deinit();
    var l = tTcp.Listener.bind(ctx.io, 0) catch |err| return err;
    // LIFO runs these in reverse: release the accept, join, then close.
    const th = spawnEchoServer(&l, ctx.io, 1);
    defer l.close(ctx.io);
    defer th.join();
    defer releaseAcceptor(&l, ctx.io);
    defer releaseAcceptor(&l, ctx.io);

    const a = std.testing.allocator;
    var p = Pool.init(a, ctx.io, .{});
    defer p.deinit();

    const originPort = l.localPort();
    // Pool reuse means ONE physical connection: park it, pop it, close it.
    p.release("127.0.0.1", originPort, tTcp.connect(ctx.io, "127.0.0.1", originPort) catch return);

    const st1 = p.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st1.released);
    try std.testing.expectEqual(@as(usize, 1), p.parkedCount());

    const got = p.acquire("127.0.0.1", originPort);
    try std.testing.expect(got != null);
    got.?.close();

    const st2 = p.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st2.hits);
    try std.testing.expectEqual(@as(u64, 0), st2.misses);
}

/// Releases a blocked `accept` by connecting once and immediately closing,
/// so the acceptor thread sees EOF and returns.
///
/// This is what makes the join safe. Joining first would hang whenever
/// fewer than `count` connections arrive; closing the listener first would
/// let the woken `accept` observe a closed descriptor, which the standard
/// library reports as a programmer bug (EBADF). Neither order works alone:
/// the accept must be released, then joined, then the listener closed.
fn releaseAcceptor(l: *tTcp.Listener, io: std.Io) void {
    if (tTcp.connect(io, "127.0.0.1", l.localPort())) |s| {
        var waker = s;
        waker.close();
    } else |_| {}
}

/// Spawns a mock server accepting exactly `count` connections, reading once
/// per connection. Call `releaseAcceptor`, then `th.join()`, then
/// `listener.close()` — in that order.
fn spawnEchoServer(l: *tTcp.Listener, io: std.Io, count: usize) std.Thread {
    // Each connection gets its OWN thread: a client that parks (never writes)
    // must not block acceptance/service of other connections.
    const ConnT = struct {
        fn run(io2: std.Io, s: tTcp.Socket) void {
            _ = io2;
            defer s.close();
            var b: [8]u8 = undefined;
            _ = s.read(&b) catch {};
        }
    };
    const Acceptor = struct {
        fn run(lst: *tTcp.Listener, io2: std.Io, nTarget: usize) void {
            var n: usize = 0;
            while (n < nTarget) : (n += 1) {
                const s = lst.accept(io2) catch return;
                const t = std.Thread.spawn(.{}, ConnT.run, .{ io2, s }) catch {
                    s.close();
                    return;
                };
                t.detach();
            }
        }
    };
    return std.Thread.spawn(.{}, Acceptor.run, .{ l, io, count }) catch unreachable;
}

test "maxPerHost parking cap enforced" {
    if (builtin.single_threaded) return;
    var ctx = try tTcp.IoContext.init(std.testing.allocator);
    defer ctx.deinit();
    var l = tTcp.Listener.bind(ctx.io, 0) catch |err| return err;
    // Two PHYSICAL connections here: the second release exceeds the cap and
    // must be dropped (drainThenClose), not parked.
    const th = spawnEchoServer(&l, ctx.io, 2);
    defer l.close(ctx.io);
    defer th.join();
    defer releaseAcceptor(&l, ctx.io);

    const a = std.testing.allocator;
    var p = Pool.init(a, ctx.io, .{ .maxPerHost = 1 });
    defer p.deinit();

    const port = l.localPort();
    const s1 = tTcp.connect(ctx.io, "127.0.0.1", port) catch |err| return err;
    p.release("h", port, s1);
    try std.testing.expectEqual(@as(usize, 1), p.parkedCount());
    try std.testing.expect(!p.canPark("h", port));
    const s2 = tTcp.connect(ctx.io, "127.0.0.1", port) catch |err| return err;

    p.release("h", port, s2);

    try std.testing.expectEqual(@as(usize, 1), p.parkedCount());
    const st = p.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st.droppedLimit);

    // Different origin unaffected.
    try std.testing.expect(p.canPark("other", port));
}

test "total parking cap enforced" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var p = Pool.init(a, undefined, .{ .maxConnections = 0 });
    defer p.deinit();
    try std.testing.expect(!p.canPark("any", 80));
}

test "lazy sweep evicts expired idle connections without a reaper thread" {
    if (builtin.single_threaded) return;
    var ctx = try tTcp.IoContext.init(std.testing.allocator);
    defer ctx.deinit();
    var l = tTcp.Listener.bind(ctx.io, 0) catch |err| return err;
    const th = spawnEchoServer(&l, ctx.io, 1);
    defer l.close(ctx.io);
    defer th.join();
    defer releaseAcceptor(&l, ctx.io);

    const a = std.testing.allocator;
    // Negative idle timeout: every parked connection is instantly stale,
    // so the sweep is fully deterministic (no sleeps, no wall-clock race).
    var p = Pool.init(a, ctx.io, .{ .idleMs = -1 });
    defer p.deinit();

    const port = l.localPort();
    p.release("127.0.0.1", port, tTcp.connect(ctx.io, "127.0.0.1", port) catch return);
    try std.testing.expectEqual(@as(usize, 1), p.parkedCount());

    p.sweepExpired();
    try std.testing.expectEqual(@as(usize, 0), p.parkedCount());
    const st = p.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st.droppedStale);

    // A fresh acquire after the sweep misses (nothing reusable remains).
    try std.testing.expect(p.acquire("127.0.0.1", port) == null);
    const st2 = p.statsSnapshot();
    try std.testing.expectEqual(@as(u64, 1), st2.misses);
}

test "purge detaches and closes parked sockets" {
    if (builtin.single_threaded) return;
    var ctx = try tTcp.IoContext.init(std.testing.allocator);
    defer ctx.deinit();
    var l = tTcp.Listener.bind(ctx.io, 0) catch |err| return err;
    const th = spawnEchoServer(&l, ctx.io, 1);
    defer l.close(ctx.io);
    defer th.join();
    defer releaseAcceptor(&l, ctx.io);

    var p = Pool.init(std.testing.allocator, ctx.io, .{});
    defer p.deinit();

    const port = l.localPort();
    p.release("127.0.0.1", port, tTcp.connect(ctx.io, "127.0.0.1", port) catch return);
    try std.testing.expectEqual(@as(usize, 1), p.parkedCount());

    p.purge();
    try std.testing.expectEqual(@as(usize, 0), p.parkedCount());
    try std.testing.expectEqual(@as(u64, 0), p.statsSnapshot().parkedNow);
}
