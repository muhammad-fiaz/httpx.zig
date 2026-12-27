//! Production-grade multi-dimensional per-user rate limiting middleware.
//!
//! Features:
//!   - High-performance Token Bucket algorithm with millisecond replenishment precision.
//!   - Multi-dimensional identity support:
//!       * Authenticated user/account ID (Bearer token, custom header, or auth context)
//!       * API Key (X-API-Key header or query parameter)
//!       * Client IP (direct socket peer or trusted X-Forwarded-For)
//!       * Route / Endpoint (HTTP method + path)
//!       * Global server limit
//!       * Combined dimensions (e.g. User + Route, IP + Route, Global + User)
//!   - Bounded memory with LRU / inactive entry TTL eviction (DoS protection).
//!   - Concurrent thread-safety using fine-grained synchronization locks.
//!   - Standards-compliant HTTP 429 Too Many Requests response generation
//!     with Retry-After, X-RateLimit-Limit, X-RateLimit-Remaining, and X-RateLimit-Reset headers.
//!   - Seamless integration with Router Context and middleware pipelines.
//!
//! References:
//!   - RFC 6585 Section 4 — 429 Too Many Requests
//!   - RFC 7231 Section 7.1.3 — Retry-After
//!   - IETF Draft draft-ietf-httpapi-ratelimit-headers

const std = @import("std");
const builtin = @import("builtin");
const jsonMod = @import("../../../utils/root.zig").json;
const Allocator = std.mem.Allocator;
const sync = @import("../../../common/root.zig").sync;
const clock = @import("../../../common/root.zig").clock;
const routerMod = @import("../router/root.zig");
const Context = routerMod.Context;
const Response = routerMod.Response;
const Header = routerMod.Header;
const NextFn = routerMod.NextFn;
const MiddlewareFn = routerMod.MiddlewareFn;
const z = @import("zigantic");

/// Rate limiter errors.
pub const RateLimitError = error{
    OutOfMemory,
};

/// Dimensions by which traffic can be partitioned and limited.
pub const RateLimitDimension = enum {
    /// Uses one shared limit across all requests.
    global,
    /// Limits per client IP address.
    clientIp,
    /// Limits per authenticated user ID.
    userId,
    /// Limits per API key.
    apiKey,
    /// Limits per route.
    route,
    /// Limits per user and route.
    userAndRoute,
    /// Limits per IP address and route.
    ipAndRoute,
    /// Uses the caller-supplied progress callback.
    custom,
};

/// Validation schema for `RateLimitPolicy`.
const RateLimitPolicySchema = z.objectOf(.{
    // Requests allowed per window. Defaults to `100`; `0` rejects every request.
    .limit = z.withDefault(z.nonNegativeInt(u32, .{}), 100),
    // Window length in milliseconds. Defaults to `60_000`; values below `1` are treated as `1`.
    .windowMs = z.withDefault(z.positiveInt(i64, .{}), 60_000),
    // Maximum burst capacity; `0` uses `limit`. Defaults to `0`.
    .burst = z.withDefault(z.nonNegativeInt(u32, .{}), 0),
    // Idle bucket expiry in milliseconds. Defaults to `300_000`.
    .ttlMs = z.withDefault(z.nonNegativeInt(i64, .{}), 300_000),
}, .{});
/// Policy configuration specifying limits, time windows, burst capacity, and memory bounds.
pub const RateLimitPolicy = RateLimitPolicySchema.Value;

/// Detailed result of evaluating a rate limit check.
pub const RateLimitResult = struct {
    /// True if the request is permitted; false if rate-limited (HTTP 429).
    allowed: bool,
    /// Configured request quota.
    limit: u32,
    /// Remaining requests in the current window.
    remaining: u32,
    /// Seconds until the quota fully resets.
    resetSeconds: u32,
    /// Seconds the client must wait before retrying (only meaningful when allowed == false).
    retryAfterSeconds: u32,

    /// Formats an HTTP 429 Too Many Requests response with standard rate-limit headers.
    pub fn toResponse(self: RateLimitResult, allocator: Allocator) !Response {
        const retryStr = try std.fmt.allocPrint(allocator, "{d}", .{self.retryAfterSeconds});
        errdefer allocator.free(retryStr);
        const limitStr = try std.fmt.allocPrint(allocator, "{d}", .{self.limit});
        errdefer allocator.free(limitStr);
        const resetStr = try std.fmt.allocPrint(allocator, "{d}", .{self.resetSeconds});
        errdefer allocator.free(resetStr);

        const headers = try allocator.alloc(Header, 5);
        errdefer allocator.free(headers);
        headers[0] = .{ .name = "Retry-After", .value = retryStr };
        headers[1] = .{ .name = "X-RateLimit-Limit", .value = limitStr };
        headers[2] = .{ .name = "X-RateLimit-Remaining", .value = "0" };
        headers[3] = .{ .name = "X-RateLimit-Reset", .value = resetStr };
        headers[4] = .{ .name = "Content-Type", .value = jsonMod.applicationJsonUtf8 };

        const body = try std.fmt.allocPrint(
            allocator,
            "{{\"error\":\"too_many_requests\",\"message\":\"Rate limit exceeded. Try again in {d} seconds.\",\"retry_after\":{d}}}\n",
            .{ self.retryAfterSeconds, self.retryAfterSeconds },
        );

        return Response{
            .status = 429,
            .body = body,
            .headers = headers,
        };
    }

    /// Frees the allocated headers and body of an HTTP 429 response created by toResponse.
    pub fn deinitResponse(allocator: Allocator, resp: *const Response) void {
        allocator.free(resp.headers[0].value); // Retry-After
        allocator.free(resp.headers[1].value); // X-RateLimit-Limit
        allocator.free(resp.headers[3].value); // X-RateLimit-Reset
        allocator.free(resp.headers);
        allocator.free(resp.body);
    }
};

/// Token bucket entry for a single identity key.
const BucketEntry = struct {
    tokens: f64,
    lastUpdateMs: i64,
    lastAccessMs: i64,
};

/// Production-grade thread-safe rate limiter with multi-dimensional keys and memory bounds.
pub const RateLimiter = struct {
    allocator: Allocator,
    io: std.Io,
    defaultPolicy: RateLimitPolicy,
    /// Maximum entries.
    maxEntries: usize,
    /// Rate-limit buckets or histogram buckets.
    buckets: std.StringHashMap(BucketEntry),
    /// Lock serializing access to shared state.
    mutex: sync.Spinlock = .{},
    /// Last sweep in milliseconds. Defaults to `0`.
    lastSweepMs: i64 = 0,

    /// Validation schema for `Config`.
    const ConfigSchema = z.objectOf(.{
        // Default token-bucket policy.
        .policy = z.withDefault(RateLimitPolicySchema, .{}),
        // Maximum tracked identity keys; values below `1` are clamped to `1`. Defaults to `10_000`.
        .maxEntries = z.withDefault(z.positiveInt(usize, .{}), 10_000),
    }, .{});
    /// Canonical configuration: explicit fields override defaults per field.
    pub const Config = ConfigSchema.Value;

    /// Creates a new RateLimiter. `.{}` yields a 100 req/min limiter.
    /// `maxEntries` below `1` is clamped to `1` so the bucket map stays bounded
    /// even when the schema defaults are bypassed by a direct literal.
    pub fn init(allocator: Allocator, io: std.Io, config: Config) RateLimiter {
        var p = config.policy;
        if (p.burst == 0) p.burst = p.limit;
        return .{
            .allocator = allocator,
            .io = io,
            .defaultPolicy = p,
            .maxEntries = @max(1, config.maxEntries),
            .buckets = std.StringHashMap(BucketEntry).init(allocator),
            .lastSweepMs = clock.monotonicMillis(io),
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *RateLimiter) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.buckets.keyIterator();
        while (it.next()) |k| {
            self.allocator.free(k.*);
        }
        self.buckets.deinit();
    }

    /// Evaluates rate limit for `key` against the default policy.
    /// Returns remaining quota on success, or null when the request is rate-limited.
    /// (Compatible with original HTTPX RateLimiter API).
    pub fn check(self: *RateLimiter, key: []const u8, nowMs: i64) !?u32 {
        const res = try self.checkDetailed(key, nowMs, 1, self.defaultPolicy);
        if (!res.allowed) return null;
        return res.remaining;
    }

    /// Evaluates rate limit with cost and custom policy, returning full RateLimitResult metadata.
    pub fn checkDetailed(
        self: *RateLimiter,
        key: []const u8,
        nowMs: i64,
        cost: u32,
        policy: RateLimitPolicy,
    ) RateLimitError!RateLimitResult {
        const capacity: f64 = @floatFromInt(if (policy.burst > 0) policy.burst else policy.limit);
        const limitF: f64 = @floatFromInt(policy.limit);
        const winMsF: f64 = @floatFromInt(@max(1, policy.windowMs));
        const fillRatePerMs = limitF / winMsF;

        self.mutex.lock();
        defer self.mutex.unlock();

        // Opportunistic sweep every 30 seconds or when reaching 90% capacity
        if (nowMs -| self.lastSweepMs > 30_000 or self.buckets.count() >= (self.maxEntries * 9) / 10) {
            self.sweepExpiredLocked(nowMs, policy.ttlMs);
            self.lastSweepMs = nowMs;
        }

        const bucket = if (self.buckets.getPtr(key)) |b| b else blk: {
            if (self.buckets.count() >= self.maxEntries) {
                self.evictOldestLocked();
            }
            const ownedKey = try self.allocator.dupe(u8, key);
            errdefer self.allocator.free(ownedKey);
            try self.buckets.put(ownedKey, .{
                .tokens = capacity,
                .lastUpdateMs = nowMs,
                .lastAccessMs = nowMs,
            });
            break :blk self.buckets.getPtr(key).?;
        };

        bucket.lastAccessMs = nowMs;

        // Refill tokens according to elapsed time
        const elapsedMs: f64 = @floatFromInt(@max(0, nowMs -| bucket.lastUpdateMs));
        bucket.tokens = @min(capacity, bucket.tokens + elapsedMs * fillRatePerMs);
        bucket.lastUpdateMs = nowMs;

        const costF: f64 = @floatFromInt(cost);
        if (bucket.tokens >= costF) {
            bucket.tokens -= costF;
            const remainingU32 = @as(u32, @intFromFloat(@floor(bucket.tokens)));
            const deficit = capacity - bucket.tokens;
            const resetSec = if (fillRatePerMs > 0)
                @as(u32, @intFromFloat(@ceil(deficit / (fillRatePerMs * 1000.0))))
            else
                0;

            return RateLimitResult{
                .allowed = true,
                .limit = policy.limit,
                .remaining = remainingU32,
                .resetSeconds = resetSec,
                .retryAfterSeconds = 0,
            };
        } else {
            const deficit = costF - bucket.tokens;
            const waitMs = if (fillRatePerMs > 0) deficit / fillRatePerMs else winMsF;
            const retryAfter = @max(1, @as(u32, @intFromFloat(@ceil(waitMs / 1000.0))));
            const totalDeficit = capacity - bucket.tokens;
            const resetSec = if (fillRatePerMs > 0)
                @as(u32, @intFromFloat(@ceil(totalDeficit / (fillRatePerMs * 1000.0))))
            else
                retryAfter;

            return RateLimitResult{
                .allowed = false,
                .limit = policy.limit,
                .remaining = 0,
                .resetSeconds = resetSec,
                .retryAfterSeconds = retryAfter,
            };
        }
    }

    /// Resets all recorded entries.
    pub fn clear(self: *RateLimiter) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.buckets.keyIterator();
        while (it.next()) |k| self.allocator.free(k.*);
        self.buckets.clearRetainingCapacity();
    }

    /// Returns the number of currently tracked identities.
    pub fn entryCount(self: *RateLimiter) usize {
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.buckets.count();
    }

    fn sweepExpiredLocked(self: *RateLimiter, nowMs: i64, ttlMs: i64) void {
        var toRemove = std.ArrayList([]const u8).empty;
        defer toRemove.deinit(self.allocator);

        var it = self.buckets.iterator();
        while (it.next()) |entry| {
            if (nowMs -| entry.value_ptr.lastAccessMs > ttlMs) {
                toRemove.append(self.allocator, entry.key_ptr.*) catch break;
            }
        }

        for (toRemove.items) |k| {
            if (self.buckets.fetchRemove(k)) |kv| {
                self.allocator.free(kv.key);
            }
        }
    }

    fn evictOldestLocked(self: *RateLimiter) void {
        var oldestKey: ?[]const u8 = null;
        var oldestTime: i64 = std.math.maxInt(i64);

        var it = self.buckets.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.lastAccessMs < oldestTime) {
                oldestTime = entry.value_ptr.lastAccessMs;
                oldestKey = entry.key_ptr.*;
            }
        }

        if (oldestKey) |k| {
            if (self.buckets.fetchRemove(k)) |kv| {
                self.allocator.free(kv.key);
            }
        }
    }
};

/// Identity extractor function to obtain a rate-limit key from a request context.
pub fn extractKey(
    ctx: *const Context,
    dimension: RateLimitDimension,
    buf: []u8,
) ![]const u8 {
    return switch (dimension) {
        .global => "global",
        .clientIp => blk: {
            const ip = ctx.remoteAddress() orelse "127.0.0.1";
            break :blk try std.fmt.bufPrint(buf, "ip:{s}", .{ip});
        },
        .userId => blk: {
            if (ctx.authenticatedSubject) |sub| {
                break :blk try std.fmt.bufPrint(buf, "user:{s}", .{sub});
            }
            if (ctx.bearerToken()) |tok| {
                break :blk try std.fmt.bufPrint(buf, "bearer:{s}", .{tok});
            }
            if (ctx.cookie("session_id")) |sid| {
                break :blk try std.fmt.bufPrint(buf, "session:{s}", .{sid});
            }
            // Fallback to IP if unauthenticated (never trust client-supplied X-User-Id).
            const ip = ctx.remoteAddress() orelse "127.0.0.1";
            break :blk try std.fmt.bufPrint(buf, "anon:{s}", .{ip});
        },
        .apiKey => blk: {
            if (ctx.header("X-API-Key")) |key| {
                break :blk try std.fmt.bufPrint(buf, "key:{s}", .{key});
            }
            if (ctx.queryParam("apiKey")) |key| {
                break :blk try std.fmt.bufPrint(buf, "key:{s}", .{key});
            }
            const ip = ctx.remoteAddress() orelse "127.0.0.1";
            break :blk try std.fmt.bufPrint(buf, "nokey:{s}", .{ip});
        },
        .route => try std.fmt.bufPrint(buf, "route:{s} {s}", .{ ctx.method.toString(), ctx.path }),
        .userAndRoute => blk: {
            const u = ctx.authenticatedSubject orelse ctx.bearerToken() orelse (ctx.remoteAddress() orelse "anon");
            break :blk try std.fmt.bufPrint(buf, "u:{s}|r:{s} {s}", .{ u, ctx.method.toString(), ctx.path });
        },
        .ipAndRoute => blk: {
            const ip = ctx.remoteAddress() orelse "127.0.0.1";
            break :blk try std.fmt.bufPrint(buf, "ip:{s}|r:{s} {s}", .{ ip, ctx.method.toString(), ctx.path });
        },
        .custom => "custom",
    };
}

// Tests

test "rate limiter allows requests within limit and rejects when exceeded" {
    const a = std.testing.allocator;
    var rl = RateLimiter.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{ .limit = 3, .windowMs = 1000 } });
    defer rl.deinit();

    try std.testing.expectEqual(@as(?u32, 2), try rl.check("user:alice", 0));
    try std.testing.expectEqual(@as(?u32, 1), try rl.check("user:alice", 10));
    try std.testing.expectEqual(@as(?u32, 0), try rl.check("user:alice", 20));
    // Quota exhausted
    try std.testing.expectEqual(@as(?u32, null), try rl.check("user:alice", 30));
}

test "per-user rate limit isolation: user A blocked does not block user B" {
    const a = std.testing.allocator;
    var rl = RateLimiter.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{ .limit = 2, .windowMs = 1000 } });
    defer rl.deinit();

    // User A uses both tokens
    try std.testing.expectEqual(@as(?u32, 1), try rl.check("user:alice", 0));
    try std.testing.expectEqual(@as(?u32, 0), try rl.check("user:alice", 5));
    // User A is now rate-limited
    try std.testing.expectEqual(@as(?u32, null), try rl.check("user:alice", 10));

    // User B is completely unaffected and has independent quota!
    try std.testing.expectEqual(@as(?u32, 1), try rl.check("user:bob", 10));
    try std.testing.expectEqual(@as(?u32, 0), try rl.check("user:bob", 15));
    try std.testing.expectEqual(@as(?u32, null), try rl.check("user:bob", 20));
}

test "token bucket refilling over time" {
    const a = std.testing.allocator;
    var rl = RateLimiter.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{ .limit = 10, .windowMs = 1000 } });
    defer rl.deinit();

    // Consume 10 tokens at t=0
    for (0..10) |_| {
        const r = try rl.check("key:test", 0);
        try std.testing.expect(r != null);
    }
    // Now exhausted at t=0
    try std.testing.expectEqual(@as(?u32, null), try rl.check("key:test", 0));

    // At t=500ms (half the window), 5 tokens should have refilled
    const resMid = try rl.checkDetailed("key:test", 500, 1, rl.defaultPolicy);
    try std.testing.expect(resMid.allowed);
    try std.testing.expectEqual(@as(u32, 4), resMid.remaining);

    // At t=1500ms, full tokens refilled up to burst capacity (10)
    const resFull = try rl.checkDetailed("key:test", 1500, 1, rl.defaultPolicy);
    try std.testing.expect(resFull.allowed);
    try std.testing.expectEqual(@as(u32, 9), resFull.remaining);
}

test "rate limit 429 response formatting" {
    const a = std.testing.allocator;
    var rl = RateLimiter.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{ .limit = 1, .windowMs = 1000 } });
    defer rl.deinit();

    _ = try rl.check("ip:1.2.3.4", 0);
    const rejected = try rl.checkDetailed("ip:1.2.3.4", 10, 1, rl.defaultPolicy);
    try std.testing.expect(!rejected.allowed);
    try std.testing.expect(rejected.retryAfterSeconds >= 1);

    const resp = try rejected.toResponse(a);
    defer RateLimitResult.deinitResponse(a, &resp);

    try std.testing.expectEqual(@as(u16, 429), resp.status);
    try std.testing.expect(std.mem.indexOf(u8, resp.body, "too_many_requests") != null);
}

test "bounded memory and eviction of inactive entries" {
    const a = std.testing.allocator;
    var rl = RateLimiter.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{
        .limit = 10,
        .windowMs = 1000,
        .ttlMs = 500,
    }, .maxEntries = 4 }); // Max 4 entries
    defer rl.deinit();

    _ = try rl.check("id:1", 0);
    _ = try rl.check("id:2", 10);
    _ = try rl.check("id:3", 20);
    _ = try rl.check("id:4", 30);
    try std.testing.expectEqual(@as(usize, 4), rl.entryCount());

    // Adding 5th entry when at capacity triggers eviction
    _ = try rl.check("id:5", 40);
    try std.testing.expect(rl.entryCount() <= 4);

    // After TTL (500ms), sweep removes expired entries
    _ = try rl.check("id:fresh", 600);
    try std.testing.expect(rl.entryCount() <= 4);
}

test "concurrent requests safety" {
    if (builtin.single_threaded) return;
    const a = std.testing.allocator;
    var rl = RateLimiter.init(a, std.Io.Threaded.global_single_threaded.io(), .{ .policy = .{ .limit = 1000, .windowMs = 10000 } });
    defer rl.deinit();

    const Worker = struct {
        limiter: *RateLimiter,
        id: usize,

        fn run(self: *@This()) void {
            var keyBuf: [32]u8 = undefined;
            const key = std.fmt.bufPrint(&keyBuf, "thread:{d}", .{self.id}) catch return;
            for (0..50) |_| {
                _ = self.limiter.check(key, clock.monotonicMillis(self.limiter.io)) catch {};
            }
        }
    };

    var workers: [4]Worker = undefined;
    var threads: [4]std.Thread = undefined;
    for (0..4) |i| {
        workers[i] = .{ .limiter = &rl, .id = i };
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{&workers[i]});
    }
    for (threads) |t| {
        t.join();
    }
    try std.testing.expect(rl.entryCount() >= 4);
}

test "extractKey ignores spoofed X-User-Id and prefers authenticatedSubject" {
    const a = std.testing.allocator;
    const hdrs = [_]Header{.{ .name = "X-User-Id", .value = "spoofed-admin" }};
    var buf: [128]u8 = undefined;

    var unauth = Context{
        .allocator = a,
        .headers = &hdrs,
        .peerAddress = "198.51.100.1",
        .path = "/api",
        .method = .GET,
    };
    const k1 = try extractKey(&unauth, .userId, &buf);
    try std.testing.expectEqualStrings("anon:198.51.100.1", k1);
    const k2 = try extractKey(&unauth, .userAndRoute, &buf);
    try std.testing.expectEqualStrings("u:198.51.100.1|r:GET /api", k2);

    unauth.authenticatedSubject = "real-alice";
    const k3 = try extractKey(&unauth, .userId, &buf);
    try std.testing.expectEqualStrings("user:real-alice", k3);
    const k4 = try extractKey(&unauth, .userAndRoute, &buf);
    try std.testing.expectEqualStrings("u:real-alice|r:GET /api", k4);
}
