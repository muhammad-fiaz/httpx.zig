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
//! The pool mutex is only ever held for list bookkeeping, never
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

/// Bounded, thread-safe, refcounted buffer pool for large response bodies
/// (64 KiB..1 MiB). Eliminates repeated `VirtualAlloc`/`VirtualFree` cycles
/// under slab allocators such as `std.heap.smp_allocator` (64 KiB slab limit)
/// while remaining safe even if a `Response` outlives its `Client`.
pub const BodyPool = struct {
    pub const minPooledLen: usize = 64 * 1024;
    pub const maxPooledLen: usize = 1024 * 1024;

    const bucketSizes = [_]usize{ 64 * 1024, 256 * 1024, 1024 * 1024 };
    const bucketCaps = [_]usize{ 64, 16, 12 };
    const maxBucketCap = 64;

    allocator: Allocator,
    io: std.Io,
    refs: std.atomic.Value(usize) = .init(1),
    closed: std.atomic.Value(bool) = .init(false),
    mu: std.Io.Mutex = .init,
    buckets: [bucketSizes.len][maxBucketCap][]u8 = undefined,
    counts: [bucketSizes.len]usize = @splat(0),

    fn bucketIndex(len: usize) ?usize {
        if (len < minPooledLen or len > maxPooledLen) return null;
        for (bucketSizes, 0..) |sz, i| {
            if (len <= sz) return i;
        }
        return null;
    }

    fn create(allocator: Allocator, io: std.Io) ?*BodyPool {
        const bp = allocator.create(BodyPool) catch return null;
        bp.* = .{ .allocator = allocator, .io = io };
        return bp;
    }

    /// Acquires a buffer with capacity >= `len` and retains one pool ref
    /// that must be released with `releaseAndUnref`.
    ///
    /// Retains the pool ref inside `mu` before unlocking so a concurrent
    /// `Pool.deinit()` cannot destroy `self` while the caller allocates or
    /// receives a popped buffer.
    pub fn acquire(self: *BodyPool, len: usize) ?[]u8 {
        const idx = bucketIndex(len) orelse return null;
        self.mu.lockUncancelable(self.io);
        if (self.closed.load(.acquire)) {
            self.mu.unlock(self.io);
            return null;
        }
        // Hold a ref before releasing `mu` so `deinit()` cannot free `self`.
        _ = self.refs.fetchAdd(1, .monotonic);
        var buf: ?[]u8 = null;
        if (self.counts[idx] > 0) {
            self.counts[idx] -= 1;
            buf = self.buckets[idx][self.counts[idx]];
        }
        self.mu.unlock(self.io);
        if (buf) |b| return b;
        return self.allocator.alloc(u8, bucketSizes[idx]) catch {
            self.releaseRef();
            return null;
        };
    }

    /// Returns `backing` to the pool (or frees it when closed/full) and drops
    /// the caller's pool reference.
    pub fn releaseAndUnref(self: *BodyPool, backing: []u8) void {
        if (bucketIndex(backing.len)) |idx| {
            if (backing.len == bucketSizes[idx] and !self.closed.load(.acquire)) {
                self.mu.lockUncancelable(self.io);
                if (!self.closed.load(.acquire) and self.counts[idx] < bucketCaps[idx]) {
                    if (std.debug.runtime_safety) {
                        for (self.buckets[idx][0..self.counts[idx]]) |existing| {
                            std.debug.assert(existing.ptr != backing.ptr);
                        }
                    }
                    self.buckets[idx][self.counts[idx]] = backing;
                    self.counts[idx] += 1;
                    self.mu.unlock(self.io);
                    self.releaseRef();
                    return;
                }
                self.mu.unlock(self.io);
            }
        }
        self.allocator.free(backing);
        self.releaseRef();
    }

    fn releaseRef(self: *BodyPool) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            for (0..bucketSizes.len) |idx| {
                for (self.buckets[idx][0..self.counts[idx]]) |buf| {
                    self.allocator.free(buf);
                }
                self.counts[idx] = 0;
            }
            const alloc = self.allocator;
            alloc.destroy(self);
        }
    }
};

const plainShardCount: usize = 16;

inline fn plainShardIndex() usize {
    if (comptime builtin.single_threaded) return 0;
    var x: u64 = @intCast(std.Thread.getCurrentId());
    x ^= x >> 16;
    x *%= 0x45d9f3b;
    x ^= x >> 16;
    return @intCast(x & (plainShardCount - 1));
}

const PlainShard = struct {
    mu: std.Io.Mutex align(std.atomic.cache_line) = .init,
    idle: std.ArrayList(IdleConn) = .empty,
    parked: std.atomic.Value(usize) = .init(0),
    hits: std.atomic.Value(usize) = .init(0),
    misses: std.atomic.Value(usize) = .init(0),
    released: std.atomic.Value(usize) = .init(0),
    droppedStale: std.atomic.Value(usize) = .init(0),
    droppedLimit: std.atomic.Value(usize) = .init(0),
};

/// Keep-alive connection pool for HTTP/1, TLS, HTTP/2, and HTTP/3.
pub const Pool = struct {
    /// Allocator owning parked connection state.
    allocator: Allocator,
    /// I/O handle used for time queries.
    io: std.Io,
    /// Pool sizing and idle-time configuration.
    cfg: PoolConfig,
    /// Lock protecting parked TLS/HTTP/2/HTTP/3 connection lists.
    mu: std.Io.Mutex align(std.atomic.cache_line) = .init,
    /// Sharded plain HTTP/1 keep-alive pools (reduces lock and cache-line contention).
    plainShards: [plainShardCount]PlainShard = @splat(.{}),
    /// Total parked entries across all lanes (plain + TLS + H2 + H3).
    parkedTotal: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),
    /// Parked entries in TLS/H2/H3 lanes (lets plain acquire skip `mu`).
    parkedOther: std.atomic.Value(usize) = .init(0),
    /// Idle TLS HTTP/1 connections.
    idleTls: std.ArrayList(IdleTls),
    /// Idle HTTP/2 connections.
    idleH2: std.ArrayList(IdleH2),
    /// Idle HTTP/3 connections.
    idleH3: std.ArrayList(IdleH3),
    /// Pool hit and drop counters for TLS/H2/H3 lanes.
    stats: Stats align(std.atomic.cache_line) = .{},
    /// Lazily allocated refcounted buffer pool for 64 KiB..1 MiB response bodies.
    bodyPool: std.atomic.Value(?*BodyPool) = .init(null),

    /// Initializes an empty connection pool with configuration.
    pub fn init(allocator: Allocator, io: std.Io, cfg: PoolConfig) Pool {
        return .{
            .allocator = allocator,
            .io = io,
            .cfg = cfg,
            .idleTls = .empty,
            .idleH2 = .empty,
            .idleH3 = .empty,
        };
    }

    /// Closes and frees every parked connection and detaches any body pool.
    pub fn deinit(self: *Pool) void {
        self.mu.lockUncancelable(self.io);
        const detached = self.bodyPool.swap(null, .acq_rel);
        self.mu.unlock(self.io);
        if (detached) |bp| {
            bp.mu.lockUncancelable(bp.io);
            bp.closed.store(true, .release);
            bp.mu.unlock(bp.io);
            bp.releaseRef();
        }
        self.purge();
        for (&self.plainShards) |*sh| {
            sh.idle.deinit(self.allocator);
        }
        self.idleTls.deinit(self.allocator);
        self.idleH2.deinit(self.allocator);
        self.idleH3.deinit(self.allocator);
    }

    /// Returns the lazily initialized refcounted buffer pool for large bodies.
    pub fn getOrCreateBodyPool(self: *Pool) ?*BodyPool {
        if (self.bodyPool.load(.acquire)) |bp| return bp;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.bodyPool.load(.acquire)) |bp| return bp;
        const bp = BodyPool.create(self.allocator, self.io) orelse return null;
        self.bodyPool.store(bp, .release);
        return bp;
    }

    /// Acquires a pooled buffer and retains a `BodyPool` reference while
    /// holding `self.mu`, so concurrent `Pool.deinit()` cannot free the
    /// `BodyPool` out from under the caller.
    pub fn acquireBody(self: *Pool, len: usize) ?struct { pool: *BodyPool, buf: []u8 } {
        const idx = BodyPool.bucketIndex(len) orelse return null;
        self.mu.lockUncancelable(self.io);
        const bp = self.bodyPool.load(.acquire) orelse blk: {
            const created = BodyPool.create(self.allocator, self.io) orelse {
                self.mu.unlock(self.io);
                return null;
            };
            self.bodyPool.store(created, .release);
            break :blk created;
        };
        bp.mu.lockUncancelable(bp.io);
        if (bp.closed.load(.acquire)) {
            bp.mu.unlock(bp.io);
            self.mu.unlock(self.io);
            return null;
        }
        _ = bp.refs.fetchAdd(1, .monotonic);
        var buf: ?[]u8 = null;
        if (bp.counts[idx] > 0) {
            bp.counts[idx] -= 1;
            buf = bp.buckets[idx][bp.counts[idx]];
        }
        bp.mu.unlock(bp.io);
        self.mu.unlock(self.io);
        if (buf) |b| return .{ .pool = bp, .buf = b };
        const fresh = bp.allocator.alloc(u8, BodyPool.bucketSizes[idx]) catch {
            bp.releaseRef();
            return null;
        };
        return .{ .pool = bp, .buf = fresh };
    }

    /// Returns a numeric snapshot of pool statistics across all shards.
    pub fn statsSnapshot(self: *const Pool) Snapshot {
        var snap = self.stats.snapshot();
        for (&self.plainShards) |*sh| {
            snap.hits += @intCast(sh.hits.load(.monotonic));
            snap.misses += @intCast(sh.misses.load(.monotonic));
            snap.released += @intCast(sh.released.load(.monotonic));
            snap.droppedStale += @intCast(sh.droppedStale.load(.monotonic));
            snap.droppedLimit += @intCast(sh.droppedLimit.load(.monotonic));
        }
        snap.parkedNow = @intCast(self.parkedTotal.load(.monotonic));
        return snap;
    }

    fn reserveTotalSlot(self: *Pool) bool {
        const cap: usize = self.cfg.maxConnections;
        if (cap == 0) return false;
        var cur = self.parkedTotal.load(.monotonic);
        while (cur < cap) {
            if (self.parkedTotal.cmpxchgWeak(cur, cur + 1, .acq_rel, .monotonic)) |actual| {
                cur = actual;
            } else {
                return true;
            }
        }
        return false;
    }

    fn releaseTotalSlot(self: *Pool) void {
        _ = self.parkedTotal.fetchSub(1, .acq_rel);
    }

    fn otherParkedLocked(self: *const Pool) usize {
        return self.idleTls.items.len + self.idleH2.items.len + self.idleH3.items.len;
    }

    /// Returns the number of currently parked connections.
    pub fn parkedCount(self: *Pool) usize {
        return self.parkedTotal.load(.acquire);
    }

    /// Pop a reusable TLS HTTP/1.x connection for this origin and security policy, or null.
    pub fn acquireTls(self: *Pool, host: []const u8, port: u16, policy: [32]u8) ?*tlsClientMod.Client.PooledTlsConn {
        const key = TlsKey.init(host, port, policy) orelse {
            _ = self.stats.misses.fetchAdd(1, .monotonic);
            return null;
        };
        const now = clock.monotonicMillis(self.io);
        while (true) {
            self.mu.lockUncancelable(self.io);
            self.sweepTlsLocked(now);
            const idx: ?usize = blk: {
                for (self.idleTls.items, 0..) |*c, i| {
                    if (c.key.eql(key)) break :blk i;
                }
                break :blk null;
            };
            const i = idx orelse {
                self.mu.unlock(self.io);
                _ = self.stats.misses.fetchAdd(1, .monotonic);
                return null;
            };
            const entry = self.idleTls.swapRemove(i);
            self.parkedOther.store(self.otherParkedLocked(), .monotonic);
            self.releaseTotalSlot();
            self.mu.unlock(self.io);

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
        if (!self.reserveTotalSlot()) {
            client.deinit();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.mu.lockUncancelable(self.io);
        if (!self.canParkTlsLocked(key)) {
            self.mu.unlock(self.io);
            self.releaseTotalSlot();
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
            self.mu.unlock(self.io);
            self.releaseTotalSlot();
            client.deinit();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        self.parkedOther.store(self.otherParkedLocked(), .monotonic);
        self.mu.unlock(self.io);
    }

    fn canParkTlsLocked(self: *Pool, key: TlsKey) bool {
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
                self.parkedOther.store(self.otherParkedLocked(), .monotonic);
                self.releaseTotalSlot();
                stale.client.deinit();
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
            self.mu.lockUncancelable(self.io);
            self.sweepH2Locked(now);
            const idx: ?usize = blk: {
                for (self.idleH2.items, 0..) |*c, i| {
                    if (c.key.eql(key)) break :blk i;
                }
                break :blk null;
            };
            const i = idx orelse {
                self.mu.unlock(self.io);
                _ = self.stats.misses.fetchAdd(1, .monotonic);
                return null;
            };
            const entry = self.idleH2.swapRemove(i);
            self.parkedOther.store(self.otherParkedLocked(), .monotonic);
            self.releaseTotalSlot();
            self.mu.unlock(self.io);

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
        if (!self.reserveTotalSlot()) {
            client.deinit();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.mu.lockUncancelable(self.io);
        if (!self.canParkH2Locked(key)) {
            self.mu.unlock(self.io);
            self.releaseTotalSlot();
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
            self.mu.unlock(self.io);
            self.releaseTotalSlot();
            client.deinit();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        self.parkedOther.store(self.otherParkedLocked(), .monotonic);
        self.mu.unlock(self.io);
    }

    fn canParkH2Locked(self: *Pool, key: H2Key) bool {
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
            self.mu.lockUncancelable(self.io);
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
                self.mu.unlock(self.io);
                self.reapH3(staleBuf[0..staleCount]);
                _ = self.stats.misses.fetchAdd(1, .monotonic);
                return null;
            };
            const entry = self.idleH3.swapRemove(i);
            self.parkedOther.store(self.otherParkedLocked(), .monotonic);
            self.releaseTotalSlot();
            self.mu.unlock(self.io);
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
        if (!self.reserveTotalSlot()) {
            client.deinit();
            _ = self.stats.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        self.mu.lockUncancelable(self.io);
        if (!self.canParkH3Locked(key)) {
            self.mu.unlock(self.io);
            self.releaseTotalSlot();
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
            self.mu.unlock(self.io);
            self.releaseTotalSlot();
            client.deinit();
            return;
        };
        _ = self.stats.released.fetchAdd(1, .monotonic);
        self.parkedOther.store(self.otherParkedLocked(), .monotonic);
        self.mu.unlock(self.io);
    }

    fn canParkH3Locked(self: *Pool, key: H3Key) bool {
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
                self.parkedOther.store(self.otherParkedLocked(), .monotonic);
                self.releaseTotalSlot();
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
                self.parkedOther.store(self.otherParkedLocked(), .monotonic);
                self.releaseTotalSlot();
                stale.client.deinit();
                continue;
            }
            i += 1;
        }
    }

    fn tryPopPlainShard(self: *Pool, sh: *PlainShard, key: ConnKey, now: i64) ?tcp.Socket {
        if (sh.parked.load(.monotonic) == 0) return null;
        while (true) {
            var expiredSocks: [64]tcp.Socket = undefined;
            var expiredCount: usize = 0;

            sh.mu.lockUncancelable(self.io);
            var i: usize = sh.idle.items.len;
            var picked: ?tcp.Socket = null;
            var dropped: usize = 0;
            while (i > 0) {
                i -= 1;
                const c = &sh.idle.items[i];
                const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
                const parkedExpired = self.cfg.maxParkedMs != 0 and
                    now - c.parkedAtMs > self.cfg.maxParkedMs;
                if (idleExpired or parkedExpired) {
                    if (expiredCount < expiredSocks.len) {
                        expiredSocks[expiredCount] = sh.idle.swapRemove(i).socket;
                        expiredCount += 1;
                        dropped += 1;
                    }
                    continue;
                }
                if (c.key.eql(key)) {
                    picked = sh.idle.swapRemove(i).socket;
                    break;
                }
            }
            const removed = dropped + @intFromBool(picked != null);
            if (removed > 0) {
                sh.parked.store(sh.idle.items.len, .monotonic);
                _ = self.parkedTotal.fetchSub(removed, .acq_rel);
                if (dropped > 0) _ = sh.droppedStale.fetchAdd(dropped, .monotonic);
            }
            sh.mu.unlock(self.io);

            for (expiredSocks[0..expiredCount]) |s| s.close();

            const sock = picked orelse return null;
            if (sock.isAlive()) {
                _ = sh.hits.fetchAdd(1, .monotonic);
                return sock;
            }
            sock.close();
            _ = sh.droppedStale.fetchAdd(1, .monotonic);
        }
    }

    /// Pop a healthy reusable connection for this origin, or null (miss).
    /// Checks the caller's thread-hashed shard first (O(1) LIFO under low
    /// contention), then steals from sibling shards so idle sockets are never
    /// stranded. Socket liveness is validated outside all locks.
    pub fn acquire(self: *Pool, host: []const u8, port: u16) ?tcp.Socket {
        const start = plainShardIndex();
        const key = ConnKey.init(host, port) orelse {
            _ = self.plainShards[start].misses.fetchAdd(1, .monotonic);
            return null;
        };
        const now = clock.monotonicMillis(self.io);

        if (self.parkedOther.load(.monotonic) > 0) {
            var staleBuf: [maxInlineReap]*h3Transport.PooledConn = undefined;
            var staleCount: usize = 0;
            self.mu.lockUncancelable(self.io);
            if (self.idleTls.items.len > 0) self.sweepTlsLocked(now);
            if (self.idleH2.items.len > 0) self.sweepH2Locked(now);
            if (self.idleH3.items.len > 0) self.sweepH3Locked(now, &staleBuf, &staleCount);
            self.mu.unlock(self.io);
            self.reapH3(staleBuf[0..staleCount]);
        }

        if (self.tryPopPlainShard(&self.plainShards[start], key, now)) |sock| return sock;
        if (self.parkedTotal.load(.monotonic) > self.parkedOther.load(.monotonic)) {
            var off: usize = 1;
            while (off < plainShardCount) : (off += 1) {
                const idx = (start + off) & (plainShardCount - 1);
                if (self.tryPopPlainShard(&self.plainShards[idx], key, now)) |sock| return sock;
            }
        }
        _ = self.plainShards[start].misses.fetchAdd(1, .monotonic);
        return null;
    }

    /// True when another connection may still be parked for this origin.
    pub fn canPark(self: *Pool, host: []const u8, port: u16) bool {
        const key = ConnKey.init(host, port) orelse return false;
        if (self.parkedTotal.load(.acquire) >= self.cfg.maxConnections) return false;
        if (self.parkedTotal.load(.acquire) < self.cfg.maxPerHost) return true;
        for (&self.plainShards) |*sh| sh.mu.lockUncancelable(self.io);
        defer for (&self.plainShards) |*sh| sh.mu.unlock(self.io);
        if (self.parkedTotal.load(.acquire) >= self.cfg.maxConnections) return false;
        var n: u32 = 0;
        for (&self.plainShards) |*sh| {
            for (sh.idle.items) |*c| {
                if (c.key.eql(key)) n += 1;
            }
        }
        return n < self.cfg.maxPerHost;
    }

    /// Return a healthy connection for future reuse. Drops it instead when
    /// any cap is hit. Never leaks.
    pub fn release(self: *Pool, host: []const u8, port: u16, socket: tcp.Socket) void {
        const start = plainShardIndex();
        const sh = &self.plainShards[start];
        const key = ConnKey.init(host, port) orelse {
            socket.drainThenClose();
            return;
        };
        if (!self.reserveTotalSlot()) {
            socket.drainThenClose();
            _ = sh.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        const now = clock.monotonicMillis(self.io);
        // Fast path: when total parked (including our reservation) cannot
        // exceed `maxPerHost`, only the caller's shard lock is needed.
        if (self.parkedTotal.load(.monotonic) <= self.cfg.maxPerHost) {
            sh.mu.lockUncancelable(self.io);
            sh.idle.append(self.allocator, .{
                .socket = socket,
                .key = key,
                .parkedAtMs = now,
            }) catch {
                sh.mu.unlock(self.io);
                self.releaseTotalSlot();
                socket.drainThenClose();
                return;
            };
            sh.parked.store(sh.idle.items.len, .monotonic);
            _ = sh.released.fetchAdd(1, .monotonic);
            sh.mu.unlock(self.io);
            return;
        }

        // Exact cross-shard per-host check: lock all shards in ascending order.
        // Any difference between `parkedTotal - 1` and the sum of currently
        // visible parked entries represents concurrent in-flight reservations
        // (fast-path or TLS/H2/H3) that may land on this origin; count them
        // conservatively so `maxPerHost` is never exceeded under contention.
        for (&self.plainShards) |*s| s.mu.lockUncancelable(self.io);
        var hostCount: u32 = 0;
        var visiblePlain: usize = 0;
        for (&self.plainShards) |*s| {
            visiblePlain += s.idle.items.len;
            for (s.idle.items) |*c| {
                if (c.key.eql(key)) hostCount += 1;
            }
        }
        const totalObserved = self.parkedTotal.load(.acquire);
        const visibleAll = visiblePlain + self.parkedOther.load(.acquire);
        const inFlight = (totalObserved -| 1) -| visibleAll;
        if (hostCount + inFlight >= self.cfg.maxPerHost) {
            for (&self.plainShards) |*s| s.mu.unlock(self.io);
            self.releaseTotalSlot();
            socket.drainThenClose();
            _ = sh.droppedLimit.fetchAdd(1, .monotonic);
            return;
        }
        sh.idle.append(self.allocator, .{
            .socket = socket,
            .key = key,
            .parkedAtMs = now,
        }) catch {
            for (&self.plainShards) |*s| s.mu.unlock(self.io);
            self.releaseTotalSlot();
            socket.drainThenClose();
            return;
        };
        sh.parked.store(sh.idle.items.len, .monotonic);
        _ = sh.released.fetchAdd(1, .monotonic);
        for (&self.plainShards) |*s| s.mu.unlock(self.io);
    }

    /// Close everything immediately. Pops entries under lock, then closes
    /// outside the lock so a blocking drain never stalls other borrowers.
    pub fn purge(self: *Pool) void {
        var ownedShards: [plainShardCount]std.ArrayList(IdleConn) = undefined;
        var drainedPlain: usize = 0;
        for (&self.plainShards, 0..) |*sh, idx| {
            sh.mu.lockUncancelable(self.io);
            ownedShards[idx] = sh.idle;
            sh.idle = .empty;
            drainedPlain += ownedShards[idx].items.len;
            sh.parked.store(0, .monotonic);
            sh.mu.unlock(self.io);
        }

        self.mu.lockUncancelable(self.io);
        const ownedTls = self.idleTls;
        const ownedH2 = self.idleH2;
        const ownedH3 = self.idleH3;
        const drainedOther = ownedTls.items.len + ownedH2.items.len + ownedH3.items.len;
        self.idleTls = .empty;
        self.idleH2 = .empty;
        self.idleH3 = .empty;
        self.parkedOther.store(0, .monotonic);
        self.mu.unlock(self.io);

        if (drainedPlain + drainedOther > 0) {
            _ = self.parkedTotal.fetchSub(drainedPlain + drainedOther, .acq_rel);
        }

        for (&ownedShards) |*plainList| {
            for (plainList.items) |*c| c.socket.drainThenClose();
            plainList.deinit(self.allocator);
        }
        for (ownedTls.items) |*c| c.client.deinit();
        var tlsList = ownedTls;
        tlsList.deinit(self.allocator);
        for (ownedH2.items) |*c| c.client.deinit();
        var h2List = ownedH2;
        h2List.deinit(self.allocator);
        for (ownedH3.items) |*c| c.client.deinit();
        var h3List = ownedH3;
        h3List.deinit(self.allocator);
    }

    /// Drop stale/expired entries opportunistically (plain, TLS, H2, and H3).
    pub fn sweepExpired(self: *Pool) void {
        const now = clock.monotonicMillis(self.io);
        if (self.parkedOther.load(.monotonic) > 0) {
            var staleBuf: [maxInlineReap]*h3Transport.PooledConn = undefined;
            var staleCount: usize = 0;
            self.mu.lockUncancelable(self.io);
            self.sweepTlsLocked(now);
            self.sweepH2Locked(now);
            self.sweepH3Locked(now, &staleBuf, &staleCount);
            self.mu.unlock(self.io);
            self.reapH3(staleBuf[0..staleCount]);
        }
        for (&self.plainShards) |*sh| {
            if (sh.parked.load(.monotonic) == 0) continue;
            var expiredSocks: [64]tcp.Socket = undefined;
            var expiredCount: usize = 0;
            while (true) {
                expiredCount = 0;
                sh.mu.lockUncancelable(self.io);
                var i: usize = 0;
                while (i < sh.idle.items.len and expiredCount < expiredSocks.len) {
                    const c = &sh.idle.items[i];
                    const idleExpired = now - c.parkedAtMs > self.cfg.idleMs;
                    const parkedExpired = self.cfg.maxParkedMs != 0 and
                        now - c.parkedAtMs > self.cfg.maxParkedMs;
                    if (idleExpired or parkedExpired or !c.socket.isAlive()) {
                        expiredSocks[expiredCount] = sh.idle.swapRemove(i).socket;
                        expiredCount += 1;
                    } else {
                        i += 1;
                    }
                }
                if (expiredCount > 0) {
                    sh.parked.store(sh.idle.items.len, .monotonic);
                    _ = self.parkedTotal.fetchSub(expiredCount, .acq_rel);
                    _ = sh.droppedStale.fetchAdd(expiredCount, .monotonic);
                }
                sh.mu.unlock(self.io);
                for (expiredSocks[0..expiredCount]) |s| s.close();
                if (expiredCount < expiredSocks.len) break;
            }
        }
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

test "BodyPool survives Pool.deinit while a buffer is checked out" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = Pool.init(a, io, .{});
    const bp = p.getOrCreateBodyPool() orelse return error.OutOfMemory;
    const buf = bp.acquire(64 * 1024) orelse return error.OutOfMemory;
    @memset(buf[0..64], 0x5a);
    // Destroy the pool before returning the buffer: must not leak or UAF.
    p.deinit();
    try std.testing.expectEqual(@as(u8, 0x5a), buf[0]);
    bp.releaseAndUnref(buf);
}

test "BodyPool handles concurrent acquire/release racing Pool.deinit" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = Pool.init(a, io, .{});
    const bp = p.getOrCreateBodyPool() orelse return error.OutOfMemory;
    // Retain one extra caller reference while workers race `Pool.deinit()` so
    // `bp` remains valid to call `acquire` until all workers exit (matching
    // safe pool shutdown where callers hold a live pointer before calling `acquire`).
    const extraRef = bp.acquire(64 * 1024) orelse return error.OutOfMemory;

    var stop: std.atomic.Value(bool) = .init(false);
    const Worker = struct {
        fn run(poolPtr: *BodyPool, stopFlag: *const std.atomic.Value(bool)) void {
            var i: usize = 0;
            while (!stopFlag.load(.acquire) or i < 8) : (i += 1) {
                if (poolPtr.acquire(64 * 1024)) |buf| {
                    buf[0] = @intCast(i & 0xff);
                    poolPtr.releaseAndUnref(buf);
                }
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads) |*th| th.* = try std.Thread.spawn(.{}, Worker.run, .{ bp, &stop });
    try std.Io.sleep(io, .fromMilliseconds(10), .awake);
    p.deinit();
    stop.store(true, .release);
    for (threads) |th| th.join();
    bp.releaseAndUnref(extraRef);
}

test "Pool never lends one socket to two threads or closes it while in use" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var ctx = try tTcp.IoContext.init(a);
    defer ctx.deinit();
    var l = tTcp.Listener.bind(ctx.io, 0) catch |err| return err;
    defer l.close(ctx.io);
    const sockCount = 6;
    const th = spawnEchoServer(&l, ctx.io, sockCount);
    defer th.join();
    defer releaseAcceptor(&l, ctx.io);

    var p = Pool.init(a, ctx.io, .{ .maxConnections = 16, .maxPerHost = 16 });
    defer p.deinit();
    const port = l.localPort();

    const socketKey = struct {
        fn of(sock: tTcp.Socket) usize {
            return switch (sock.inner) {
                .winsock => |w| if (builtin.os.tag == .windows) @intCast(w) else 0,
                .stream => |st| if (builtin.os.tag == .windows) @intFromPtr(st.socket.handle) else @intCast(st.socket.handle),
            };
        }
    }.of;

    var handles: [sockCount]usize = undefined;
    var inUse: [sockCount]std.atomic.Value(u8) = undefined;
    for (&inUse) |*f| f.* = .init(0);
    for (0..sockCount) |i| {
        const s = try tTcp.connect(ctx.io, "127.0.0.1", port);
        handles[i] = socketKey(s);
        p.release("127.0.0.1", port, s);
    }

    var dupFound: std.atomic.Value(bool) = .init(false);
    var closedInUse: std.atomic.Value(bool) = .init(false);
    var ops: std.atomic.Value(usize) = .init(0);
    const Shared = struct {
        pool: *Pool,
        port: u16,
        handles: []const usize,
        inUse: *[sockCount]std.atomic.Value(u8),
        dupFound: *std.atomic.Value(bool),
        closedInUse: *std.atomic.Value(bool),
        ops: *std.atomic.Value(usize),
    };
    const sh = Shared{
        .pool = &p,
        .port = port,
        .handles = &handles,
        .inUse = &inUse,
        .dupFound = &dupFound,
        .closedInUse = &closedInUse,
        .ops = &ops,
    };
    const Worker = struct {
        fn run(s: *const Shared) void {
            var i: usize = 0;
            while (i < 120) : (i += 1) {
                if (s.pool.acquire("127.0.0.1", s.port)) |sock| {
                    const key = socketKey(sock);
                    var idx: ?usize = null;
                    for (s.handles, 0..) |h, k| {
                        if (h == key) {
                            idx = k;
                            break;
                        }
                    }
                    if (idx) |k| {
                        if (s.inUse[k].swap(1, .acq_rel) != 0) s.dupFound.store(true, .release);
                        if (sock.closeFlag.load(.acquire) or !sock.isAlive()) s.closedInUse.store(true, .release);
                        std.Thread.yield() catch {};
                        if (s.inUse[k].swap(0, .acq_rel) != 1) s.dupFound.store(true, .release);
                    }
                    s.pool.release("127.0.0.1", s.port, sock);
                    _ = s.ops.fetchAdd(1, .monotonic);
                } else {
                    std.Thread.yield() catch {};
                }
            }
        }
    };
    var workers: [8]std.Thread = undefined;
    for (&workers) |*w| w.* = try std.Thread.spawn(.{}, Worker.run, .{&sh});
    for (workers) |w| w.join();

    try std.testing.expect(!dupFound.load(.acquire));
    try std.testing.expect(!closedInUse.load(.acquire));
    try std.testing.expect(ops.load(.acquire) > 0);
}
