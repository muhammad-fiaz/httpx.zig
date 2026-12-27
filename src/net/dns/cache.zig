//! DNS resolver cache: positive/negative TTL entries + single-flight
//! coalescing (N concurrent callers of the same host => one real lookup).
//!
//! The transport is injected (`LookupFn`), so tests substitute a counting
//! fake and production wires `dns.resolveA` without socket knowledge here.
//!
//! Thread-safety: internally synchronized. Network I/O never happens under
//! the lock. Returned slices are caller-owned clones — no shared buffers
//! escape. Key strings are owned by the map; values freed on every removal
//! path (expiry, eviction, deinit).

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const sync = @import("../../common/root.zig").sync;
const clock = @import("../../common/root.zig").clock;
const z = @import("zigantic");

/// DNS cache lookup errors.
pub const LookupError = error{
    DnsFailed,
    OutOfMemory,
};

/// Performs one REAL resolution of `name` into owned IPv4 strings.
pub const LookupFn = *const fn (
    ctx: ?*anyopaque,
    io: std.Io,
    name: []const u8,
    a: Allocator,
) LookupError![]const []const u8;

/// Validation schema for `Config`.
pub const ConfigSchema = z.objectOf(.{
    .ttlMs = z.withDefault(z.nonNegativeInt(i64, .{}), 60_000),
    .negativeTtlMs = z.withDefault(z.nonNegativeInt(i64, .{}), 5_000),
    .maxEntries = z.withDefault(z.positiveInt(u32, .{}), 1024),
}, .{});
/// TTL, negative-TTL, and size limits for the DNS cache.
pub const Config = ConfigSchema.Value;

const Entry = struct {
    addrs: []const []const u8,
    expiresAt: i64,
    failed: bool,
};

const Inflight = struct {
    sem: sync.Semaphore,
    failed: bool = false,
    addrs: []const []const u8 = &.{},
    /// The lookupFn payload itself; node OWNS it. Freed by whoever drops
    /// the final reference — safe because all readers hold a reference
    /// while cloning.
    owned: []const []const u8 = &.{},
    err: LookupError = error.DnsFailed,
    refs: usize = 1, // creator + joiners
};

/// In-memory cache.
pub const Cache = struct {
    allocator: Allocator,
    io: std.Io,
    cfg: Config,
    /// Lock protecting shared mutable state.
    mu: sync.Spinlock = .{},
    entries: std.StringHashMap(Entry),
    /// In-flight lookups keyed by hostname.
    inflight: std.StringHashMap(*Inflight),
    /// Lookup function.
    lookupFn: LookupFn,
    /// Optional lookup context.
    lookupCtx: ?*anyopaque,
    closing: bool = false,
    /// Number of active calls. Defaults to `0`.
    activeCalls: usize = 0,
    /// Number of completed calls.
    activeCallsDone: sync.Semaphore,

    // Observability (usize atomics: lock-free on both 32- and 64-bit)
    /// Number of cache hits.
    hits: std.atomic.Value(usize) = .init(0),
    /// Number of cache misses.
    misses: std.atomic.Value(usize) = .init(0),
    /// Number of resolution lookups started.
    lookupsStarted: std.atomic.Value(usize) = .init(0),
    /// Number of lookups coalesced onto an in-flight request.
    lookupsCoalesced: std.atomic.Value(usize) = .init(0),

    /// Creates a new `Cache` from `cfg`, `lookupFn`, and `lookupCtx`.
    pub fn init(
        allocator: Allocator,
        io: std.Io,
        cfg: Config,
        lookupFn: LookupFn,
        lookupCtx: ?*anyopaque,
    ) Cache {
        var validated = cfg;
        var scratch: [1024]u8 = undefined;
        const invalid = blk: {
            const issue = z.checkFirst(ConfigSchema, cfg, &scratch, .{}) catch break :blk true;
            break :blk issue != null;
        };
        if (invalid) {
            validated.maxEntries = @max(validated.maxEntries, 1);
            if (validated.ttlMs < 0) validated.ttlMs = 0;
            if (validated.negativeTtlMs < 0) validated.negativeTtlMs = 0;
        }
        return .{
            .allocator = allocator,
            .io = io,
            .cfg = validated,
            .entries = std.StringHashMap(Entry).init(allocator),
            .inflight = std.StringHashMap(*Inflight).init(allocator),
            .lookupFn = lookupFn,
            .lookupCtx = lookupCtx,
            .activeCallsDone = sync.Semaphore.init(io, 0),
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Cache) void {
        self.mu.lock();
        self.closing = true;
        const hasActiveCalls = self.activeCalls != 0;
        self.mu.unlock();

        // Existing lookups may be doing network I/O or serving single-flight
        // waiters. Let them finish before freeing maps, nodes, or semaphores.
        // Callers must still prevent new calls once deinit begins.
        if (hasActiveCalls) self.activeCallsDone.wait();

        var it = self.entries.iterator();
        while (it.next()) |kv| {
            self.freeAddrs(kv.value_ptr.addrs);
            self.allocator.free(kv.key_ptr.*);
        }
        self.entries.deinit();
        // All active calls have completed and remove their inflight nodes
        // before leaving, so there can be no remaining map-owned nodes here.
        self.inflight.deinit();
    }

    fn beginCall(self: *Cache) bool {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.closing) return false;
        self.activeCalls += 1;
        return true;
    }

    fn endCall(self: *Cache) void {
        self.mu.lock();
        self.activeCalls -= 1;
        const notify = self.closing and self.activeCalls == 0;
        self.mu.unlock();
        if (notify) self.activeCallsDone.post();
    }

    fn freeAddrs(self: *Cache, addrs: []const []const u8) void {
        for (addrs) |addr| self.allocator.free(addr);
        if (addrs.len > 0) self.allocator.free(addrs);
    }

    /// Resolve `name` via cache / inflight-join / fresh lookup.
    /// Caller owns returned slices.
    pub fn resolve(self: *Cache, name: []const u8) LookupError![]const []const u8 {
        if (!self.beginCall()) return error.DnsFailed;
        defer self.endCall();

        const now = clock.monotonicMillis(self.io);

        self.mu.lock();
        if (self.entries.get(name)) |e| {
            if (now < e.expiresAt) {
                _ = self.hits.fetchAdd(1, .monotonic);
                if (e.failed) {
                    self.mu.unlock();
                    return error.DnsFailed;
                }
                const copy = self.cloneAddrs(e.addrs) catch {
                    self.mu.unlock();
                    return error.OutOfMemory;
                };
                self.mu.unlock();
                return copy;
            }
            self.removeEntryLocked(name);
        }
        if (self.inflight.get(name)) |node| {
            node.refs += 1;
            _ = self.lookupsCoalesced.fetchAdd(1, .monotonic);
            self.mu.unlock();

            node.sem.wait();
            const failed = node.failed;
            const err = node.err;
            var copy: []const []const u8 = &.{};
            var oom = false;
            if (!failed) {
                if (self.cloneAddrs(node.addrs)) |cl| {
                    copy = cl;
                } else |_| {
                    oom = true;
                }
            }
            self.releaseNode(node);
            if (failed) return err;
            if (oom) return error.OutOfMemory;
            return copy;
        }
        // Publish node BEFORE unlocking so latecomers coalesce instead of
        // stampeding the resolver (thundering-herd prevention).
        const node = self.allocator.create(Inflight) catch {
            self.mu.unlock();
            return error.OutOfMemory;
        };
        node.* = .{ .sem = sync.Semaphore.init(self.io, 0) };
        const nameCopy = self.allocator.dupe(u8, name) catch {
            self.allocator.destroy(node);
            self.mu.unlock();
            return error.OutOfMemory;
        };
        self.inflight.put(nameCopy, node) catch {
            self.allocator.destroy(node);
            self.allocator.free(nameCopy);
            self.mu.unlock();
            return error.OutOfMemory;
        };
        _ = self.lookupsStarted.fetchAdd(1, .monotonic);
        _ = self.misses.fetchAdd(1, .monotonic);
        self.mu.unlock();

        // Network I/O strictly outside the lock.
        const outcome = self.lookupFn(self.lookupCtx, self.io, name, self.allocator);
        var fresh: []const []const u8 = &.{};
        var failedErr: ?LookupError = null;
        if (outcome) |okAddrs| {
            fresh = okAddrs;
        } else |e| {
            failedErr = e;
        }

        var joiners: usize = 0;
        if (failedErr == null) {
            self.mu.lock();
            node.owned = fresh; // ownership moves into the node
            node.addrs = fresh;
            joiners = node.refs - 1;
            _ = self.inflight.remove(nameCopy);
            const cloned = self.cloneAddrs(fresh) catch null;
            if (cloned) |cl| {
                if (self.entries.count() >= self.cfg.maxEntries) self.evictOneLocked();
                self.entries.put(nameCopy, .{
                    .addrs = cl,
                    .expiresAt = clock.monotonicMillis(self.io) +| self.cfg.ttlMs,
                    .failed = false,
                }) catch {
                    self.freeAddrs(cl);
                    self.allocator.free(nameCopy);
                };
            } else {
                // Cache write skipped on OOM; lookup still succeeds.
                self.allocator.free(nameCopy);
            }
            self.mu.unlock();
        } else {
            self.mu.lock();
            node.failed = true;
            node.err = failedErr.?;
            joiners = node.refs - 1;
            _ = self.inflight.remove(nameCopy);
            // Never negatively cache transient local resource exhaustion;
            // doing so turns an OOM into a 5s DnsFailed outage for everyone.
            if (failedErr.? != LookupError.OutOfMemory) {
                self.putNegativeLocked(nameCopy);
            } else {
                self.allocator.free(nameCopy);
            }
            self.mu.unlock();
        }

        // Wake EVERY joiner exactly once (refs froze at removal).
        var woken: usize = 0;
        while (woken < joiners) : (woken += 1) node.sem.post();

        // Clone our own return copy while we still hold a reference.
        var mine: []const []const u8 = &.{};
        var oom = false;
        if (failedErr == null) {
            if (self.cloneAddrs(fresh)) |cl| {
                mine = cl;
            } else |_| {
                oom = true;
            }
        }
        self.releaseNode(node);
        if (oom) return error.OutOfMemory;
        if (failedErr) |e| return e;
        return mine;
    }

    fn putNegativeLocked(self: *Cache, nameOwned: []u8) void {
        if (self.entries.count() >= self.cfg.maxEntries) self.evictOneLocked();
        self.entries.put(nameOwned, .{
            .addrs = &.{},
            .expiresAt = clock.monotonicMillis(self.io) +| self.cfg.negativeTtlMs,
            .failed = true,
        }) catch {
            self.allocator.free(nameOwned);
        };
    }

    /// Frees key+value and removes. Caller holds the lock.
    fn removeEntryLocked(self: *Cache, key: []const u8) void {
        if (self.entries.fetchRemove(key)) |kv| {
            self.freeAddrs(kv.value.addrs);
            self.allocator.free(kv.key);
        }
    }

    fn evictOneLocked(self: *Cache) void {
        const now = clock.monotonicMillis(self.io);
        var it = self.entries.iterator();
        var victimKey: ?[]const u8 = null;
        var earliestExp: i64 = std.math.maxInt(i64);

        while (it.next()) |kv| {
            if (kv.value_ptr.expiresAt <= now) {
                victimKey = kv.key_ptr.*;
                break;
            }
            if (kv.value_ptr.expiresAt < earliestExp) {
                earliestExp = kv.value_ptr.expiresAt;
                victimKey = kv.key_ptr.*;
            }
        }

        if (victimKey) |key| {
            if (self.entries.fetchRemove(key)) |kv| {
                self.freeAddrs(kv.value.addrs);
                self.allocator.free(kv.key);
            }
        }
    }

    fn releaseNode(self: *Cache, node: *Inflight) void {
        self.mu.lock();
        node.refs -= 1;
        const dead = node.refs == 0;
        self.mu.unlock();
        if (dead) {
            self.freeAddrs(node.owned);
            self.allocator.destroy(node);
        }
    }

    /// Returns a snapshot of statistics.
    pub fn statsSnapshot(self: *Cache) struct { hits: u64, misses: u64, started: u64, coalesced: u64 } {
        return .{
            .hits = @intCast(self.hits.load(.monotonic)),
            .misses = @intCast(self.misses.load(.monotonic)),
            .started = @intCast(self.lookupsStarted.load(.monotonic)),
            .coalesced = @intCast(self.lookupsCoalesced.load(.monotonic)),
        };
    }

    fn cloneAddrs(self: *Cache, addrs: []const []const u8) ![]const []const u8 {
        const out = try self.allocator.alloc([]const u8, addrs.len);
        var initialized: usize = 0;
        errdefer {
            for (out[0..initialized]) |addr| self.allocator.free(addr);
            self.allocator.free(out);
        }
        for (addrs, 0..) |a, i| {
            out[i] = try self.allocator.dupe(u8, a);
            initialized += 1;
        }
        return out;
    }
};

// Tests: injected fake proves caching, negatives, and single-flight

const FakeResolver = struct {
    calls: std.atomic.Value(u32) = .init(0),
    /// Number of delay loops to run. Defaults to `0`.
    delayLoops: usize = 0,

    fn lookup(ctx: ?*anyopaque, _: std.Io, name: []const u8, a: Allocator) LookupError![]const []const u8 {
        const self: *FakeResolver = @ptrCast(@alignCast(ctx.?));
        _ = self.calls.fetchAdd(1, .monotonic);
        var spins: usize = 0;
        while (spins < self.delayLoops) : (spins += 1) std.atomic.spinLoopHint();
        if (std.mem.eql(u8, name, "bad.example")) return error.DnsFailed;
        const out = try a.alloc([]const u8, 1);
        errdefer a.free(out);
        out[0] = try a.dupe(u8, "93.184.216.34");
        return out;
    }
};

fn freeAll(a: Allocator, addrs: []const []const u8) void {
    for (addrs) |x| a.free(x);
    a.free(addrs);
}

test "cache hit avoids second lookup" {
    var fake = FakeResolver{};
    var c = Cache.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{}, FakeResolver.lookup, &fake);
    defer c.deinit();

    const r1 = try c.resolve("example.com");
    defer freeAll(std.testing.allocator, r1);
    const r2 = try c.resolve("example.com");
    defer freeAll(std.testing.allocator, r2);

    try std.testing.expectEqual(@as(u32, 1), fake.calls.load(.monotonic));
    try std.testing.expectEqualStrings("93.184.216.34", r2[0]);
}

test "negative answers are cached briefly" {
    var fake = FakeResolver{};
    var c = Cache.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{}, FakeResolver.lookup, &fake);
    defer c.deinit();

    try std.testing.expectError(error.DnsFailed, c.resolve("bad.example"));
    try std.testing.expectError(error.DnsFailed, c.resolve("bad.example"));
    try std.testing.expectEqual(@as(u32, 1), fake.calls.load(.monotonic));
}

test "concurrent resolvers coalesce into one lookup" {
    if (builtin.single_threaded) return;
    var fake = FakeResolver{ .delayLoops = 50000 };
    var c = Cache.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{}, FakeResolver.lookup, &fake);
    defer c.deinit();

    const Worker = struct {
        fn run(cache: *Cache, done: *std.atomic.Value(u32), failed: *std.atomic.Value(bool)) void {
            defer _ = done.fetchAdd(1, .monotonic);
            const r = cache.resolve("coalesce.test") catch {
                failed.store(true, .release);
                return;
            };
            for (r) |a| cache.allocator.free(a);
            cache.allocator.free(r);
        }
    };

    var done = std.atomic.Value(u32).init(0);
    var failed = std.atomic.Value(bool).init(false);
    var threads: [4]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &c, &done, &failed });
    for (&threads) |*t| t.join();
    try std.testing.expect(!failed.load(.acquire));
    try std.testing.expectEqual(@as(u32, threads.len), done.load(.monotonic));

    const s = c.statsSnapshot();
    // At least one lookup was started; coalescing depends on timing but the
    // key invariant is that the resolver was called exactly once.
    try std.testing.expect(s.started >= 1);
    try std.testing.expectEqual(@as(u32, 1), fake.calls.load(.monotonic));
}

test "dnsCache TTL expiration forces fresh resolution" {
    var fake = FakeResolver{};
    var c = Cache.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{ .ttlMs = 1 }, FakeResolver.lookup, &fake);
    defer c.deinit();

    const r1 = try c.resolve("expire.test");
    defer freeAll(std.testing.allocator, r1);
    try std.testing.expectEqual(@as(u32, 1), fake.calls.load(.monotonic));

    // Sleep past the 1ms TTL
    clock.sleepMillis(c.io, 10);

    const r2 = try c.resolve("expire.test");
    defer freeAll(std.testing.allocator, r2);
    try std.testing.expectEqual(@as(u32, 2), fake.calls.load(.monotonic));
}

test "dnsCache capacity eviction removes oldest entry without leak" {
    var fake = FakeResolver{};
    var c = Cache.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{ .maxEntries = 2, .ttlMs = 60_000 }, FakeResolver.lookup, &fake);
    defer c.deinit();

    const r1 = try c.resolve("host1.test");
    defer freeAll(std.testing.allocator, r1);
    const r2 = try c.resolve("host2.test");
    defer freeAll(std.testing.allocator, r2);
    try std.testing.expectEqual(@as(usize, 2), c.entries.count());

    // Resolving a 3rd host triggers eviction, maintaining count <= 2
    const r3 = try c.resolve("host3.test");
    defer freeAll(std.testing.allocator, r3);
    try std.testing.expectEqual(@as(usize, 2), c.entries.count());
}

test "dnsCache negative answer expires and allows subsequent recovery" {
    const FlakyResolver = struct {
        /// Whether `lookup` returns `DnsFailed`. Defaults to `true`.
        shouldFail: bool = true,
        calls: u32 = 0,

        fn lookup(ctx: ?*anyopaque, _: std.Io, _: []const u8, a: Allocator) LookupError![]const []const u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            if (self.shouldFail) return error.DnsFailed;
            const out = try a.alloc([]const u8, 1);
            out[0] = try a.dupe(u8, "127.0.0.1");
            return out;
        }
    };

    var flaky = FlakyResolver{};
    // Leave enough time for the immediately repeated lookup even on a loaded
    // CI worker, then wait comfortably beyond expiry for the recovery check.
    var c = Cache.init(std.testing.allocator, std.Io.Threaded.global_single_threaded.io(), .{ .negativeTtlMs = 100 }, FlakyResolver.lookup, &flaky);
    defer c.deinit();

    try std.testing.expectError(error.DnsFailed, c.resolve("flaky.test"));
    try std.testing.expectEqual(@as(u32, 1), flaky.calls);

    // Negative cached: second call fails without calling resolver
    try std.testing.expectError(error.DnsFailed, c.resolve("flaky.test"));
    try std.testing.expectEqual(@as(u32, 1), flaky.calls);

    // Expire negative entry
    flaky.shouldFail = false;
    clock.sleepMillis(c.io, 150);

    const r = try c.resolve("flaky.test");
    defer freeAll(std.testing.allocator, r);
    try std.testing.expectEqual(@as(u32, 2), flaky.calls);
    try std.testing.expectEqualStrings("127.0.0.1", r[0]);
}

test "dnsCache clone frees completed address copies when allocation fails" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 2 });
    var c = Cache.init(failing.allocator(), std.Io.Threaded.global_single_threaded.io(), .{}, FakeResolver.lookup, null);
    defer c.deinit();

    const source = [_][]const u8{ "192.0.2.1", "198.51.100.2" };
    try std.testing.expectError(error.OutOfMemory, c.cloneAddrs(&source));
    try std.testing.expectEqual(failing.allocations, failing.deallocations);
}

test "dnsCache deinit waits for active lookups before freeing state" {
    if (builtin.single_threaded) return;
    const BlockingResolver = struct {
        started: sync.Semaphore,
        /// Gate that resumes the waiting operation.
        resumeGate: sync.Semaphore,

        fn lookup(ctx: ?*anyopaque, _: std.Io, _: []const u8, a: Allocator) LookupError![]const []const u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.started.post();
            self.resumeGate.wait();
            const out = a.alloc([]const u8, 1) catch return error.OutOfMemory;
            out[0] = a.dupe(u8, "203.0.113.8") catch {
                a.free(out);
                return error.OutOfMemory;
            };
            return out;
        }
    };
    const Worker = struct {
        fn resolve(cache: *Cache, done: *sync.Semaphore) void {
            if (cache.resolve("shutdown.test")) |addrs| {
                freeAll(cache.allocator, addrs);
            } else |_| {}
            done.post();
        }

        fn destroy(cache: *Cache, done: *sync.Semaphore) void {
            cache.deinit();
            done.post();
        }
    };

    const io = std.Io.Threaded.global_single_threaded.io();
    var blocking = BlockingResolver{
        .started = sync.Semaphore.init(io, 0),
        .resumeGate = sync.Semaphore.init(io, 0),
    };
    var cache = Cache.init(std.testing.allocator, io, .{}, BlockingResolver.lookup, &blocking);
    var resolved = sync.Semaphore.init(io, 0);
    var destroyed = sync.Semaphore.init(io, 0);

    const resolverThread = try std.Thread.spawn(.{}, Worker.resolve, .{ &cache, &resolved });
    blocking.started.wait();
    const destroyThread = try std.Thread.spawn(.{}, Worker.destroy, .{ &cache, &destroyed });

    // Wait for deinit to close admission before allowing the lookup to finish.
    while (true) {
        cache.mu.lock();
        const isClosing = cache.closing;
        cache.mu.unlock();
        if (isClosing) break;
        std.atomic.spinLoopHint();
    }
    blocking.resumeGate.post();
    resolved.wait();
    destroyed.wait();
    resolverThread.join();
    destroyThread.join();
}
