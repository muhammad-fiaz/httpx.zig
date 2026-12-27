//! RFC 9111 HTTP Response Cache for `httpx.Client`.
//!
//! Implements private (default) and shared HTTP response caching:
//!   - Cacheability checks (`GET`/`HEAD`, status rules, `no-store`, `private`, `Vary: *`)
//!   - Freshness lifetime (`s-maxage`, `max-age`, `Expires - Date`) and `Age` calculation
//!   - Request directives (`no-store`, `no-cache`, `max-age`, `min-fresh`, `max-stale`, `only-if-cached`)
//!   - Conditional validation (`If-None-Match`, `If-Modified-Since`) and `304 Not Modified` merging
//!   - `Vary` header matching
//!   - Unsafe method invalidation (`POST`, `PUT`, `DELETE`, `PATCH`)
//!   - Thread-safe LRU eviction bounded by `maxEntries` and `maxBytes`
//!
//! References:
//!   - RFC 9111 — HTTP Caching (Sections 3, 4, 5)

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");
const sync = @import("../common/root.zig").sync;
const clock = @import("../common/root.zig").clock;
const fsMod = @import("../common/root.zig").fs;
const parseMod = @import("../common/root.zig").parse;
const Method = @import("../common/http/root.zig").method.Method;
const HttpVersion = @import("../common/http/root.zig").version.HttpVersion;
const headersMod = @import("../common/http/root.zig").headers;
const reqMod = @import("http/request.zig");

/// HTTP header name/value pair.
pub const Header = headersMod.Header;
/// Client HTTP response type stored in the cache.
pub const Response = reqMod.Response;

/// Validation schema for `CacheConfig`.
pub const CacheConfigSchema = z.objectOf(.{
    // Enables the response cache. Defaults to `false`.
    .enabled = z.withDefault(z.boolean(.{}), false),
    // Maximum cached entries. Defaults to `256`.
    .maxEntries = z.withDefault(z.positiveInt(usize, .{}), 256),
    // Maximum total cached bytes. Defaults to 16 MiB.
    .maxBytes = z.withDefault(z.positiveInt(usize, .{}), 16 * 1024 * 1024),
    // Maximum cached response body size in bytes. Defaults to 2 MiB.
    .maxBodyBytes = z.withDefault(z.positiveInt(usize, .{}), 2 * 1024 * 1024),
    // Allows shared-cache behavior. Defaults to `false`.
    .shared = z.withDefault(z.boolean(.{}), false),
}, .{});
/// HTTP response cache configuration.
pub const CacheConfig = CacheConfigSchema.Value;

/// Parsed `Cache-Control` response directives.
pub const CacheDirectives = struct {
    /// `no-store`: response must not be cached.
    noStore: bool = false,
    /// `no-cache`: cached response must be revalidated before reuse.
    noCache: bool = false,
    /// `must-revalidate`: stale responses must not be used.
    mustRevalidate: bool = false,
    /// `private`: response is intended for one user.
    isPrivate: bool = false,
    /// `public`: response may be stored by shared caches.
    isPublic: bool = false,
    /// `only-if-cached`: fail instead of contacting the origin.
    onlyIfCached: bool = false,
    /// `max-age` freshness lifetime in seconds.
    maxAge: ?u64 = null,
    /// `s-maxage` shared-cache freshness lifetime in seconds.
    sMaxAge: ?u64 = null,
    /// `min-fresh` required remaining freshness in seconds.
    minFresh: ?u64 = null,
    /// `max-stale` accepted stale time in seconds.
    maxStale: ?u64 = null,
    /// `stale-while-revalidate` window in seconds (RFC 5861).
    staleWhileRevalidate: ?u64 = null,
    /// `stale-if-error` window in seconds (RFC 5861).
    staleIfError: ?u64 = null,
    /// True when `max-stale` appeared without a value.
    hasMaxStale: bool = false,
};

/// Parses `Cache-Control` headers into directive flags and durations.
pub fn parseCacheControl(headers: []const Header) CacheDirectives {
    var out = CacheDirectives{};
    var sawCacheControl = false;
    var sawPragmaNoCache = false;
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "cache-control")) {
            sawCacheControl = true;
            var it = std.mem.splitScalar(u8, h.value, ',');
            while (it.next()) |raw| {
                const tok = std.mem.trim(u8, raw, " \t");
                if (tok.len == 0) continue;
                if (std.mem.indexOfScalar(u8, tok, '=')) |eq| {
                    const k = std.mem.trim(u8, tok[0..eq], " \t");
                    var v = std.mem.trim(u8, tok[eq + 1 ..], " \t");
                    if (v.len >= 2 and v[0] == '"' and v[v.len - 1] == '"') {
                        v = v[1 .. v.len - 1];
                    }
                    if (std.ascii.eqlIgnoreCase(k, "max-age")) {
                        out.maxAge = std.fmt.parseInt(u64, v, 10) catch null;
                    } else if (std.ascii.eqlIgnoreCase(k, "s-maxage")) {
                        out.sMaxAge = std.fmt.parseInt(u64, v, 10) catch null;
                    } else if (std.ascii.eqlIgnoreCase(k, "min-fresh")) {
                        out.minFresh = std.fmt.parseInt(u64, v, 10) catch null;
                    } else if (std.ascii.eqlIgnoreCase(k, "max-stale")) {
                        out.hasMaxStale = true;
                        out.maxStale = std.fmt.parseInt(u64, v, 10) catch null;
                    } else if (std.ascii.eqlIgnoreCase(k, "stale-while-revalidate")) {
                        out.staleWhileRevalidate = std.fmt.parseInt(u64, v, 10) catch null;
                    } else if (std.ascii.eqlIgnoreCase(k, "stale-if-error")) {
                        out.staleIfError = std.fmt.parseInt(u64, v, 10) catch null;
                    } else if (std.ascii.eqlIgnoreCase(k, "no-cache")) {
                        out.noCache = true;
                    } else if (std.ascii.eqlIgnoreCase(k, "private")) {
                        out.isPrivate = true;
                    }
                } else {
                    if (std.ascii.eqlIgnoreCase(tok, "no-store")) out.noStore = true else if (std.ascii.eqlIgnoreCase(tok, "no-cache")) out.noCache = true else if (std.ascii.eqlIgnoreCase(tok, "must-revalidate")) out.mustRevalidate = true else if (std.ascii.eqlIgnoreCase(tok, "private")) out.isPrivate = true else if (std.ascii.eqlIgnoreCase(tok, "public")) out.isPublic = true else if (std.ascii.eqlIgnoreCase(tok, "only-if-cached")) out.onlyIfCached = true else if (std.ascii.eqlIgnoreCase(tok, "max-stale")) out.hasMaxStale = true;
                }
            }
        } else if (std.ascii.eqlIgnoreCase(h.name, "pragma")) {
            if (parseMod.hasToken(h.value, "no-cache")) {
                sawPragmaNoCache = true;
            }
        }
    }
    if (!sawCacheControl and sawPragmaNoCache) {
        out.noCache = true;
    }
    return out;
}

/// Result of a cache lookup.
pub const LookupResult = union(enum) {
    /// No usable cached response exists.
    miss,
    /// Cached fresh response.
    hit: Response,
    /// Inputs required to revalidate a stale cached response.
    revalidate: struct {
        /// `ETag` value for `If-None-Match`, or `null`.
        ifNoneMatch: ?[]u8,
        /// `Last-Modified` value for `If-Modified-Since`, or `null`.
        ifModifiedSince: ?[]u8,

        /// Frees the owned header values in this result.
        pub fn deinit(self: *@This(), allocator: Allocator) void {
            if (self.ifNoneMatch) |v| allocator.free(v);
            if (self.ifModifiedSince) |v| allocator.free(v);
        }
    },
    /// Origin cannot be used because `only-if-cached` is set.
    onlyIfCachedMiss,
};

const CacheEntry = struct {
    keyUrl: []u8,
    method: Method,
    status: u16,
    version: HttpVersion,
    headers: []Header,
    body: []u8,
    /// Vary header names used as cache key components.
    varyHeaders: []Header,
    /// Request timestamp in seconds.
    requestTimeSec: u64,
    /// Response timestamp in seconds.
    responseTimeSec: u64,
    dateSec: ?u64,
    ageSec: u64,
    expiresSec: ?u64,
    directives: CacheDirectives,
    etag: ?[]const u8,
    /// Optional last-modified timestamp.
    lastModified: ?[]const u8,
    /// Approximate memory size in bytes.
    approxBytes: usize,
    /// Last access sequence number.
    lastAccessSeq: u64,

    fn deinit(self: *CacheEntry, allocator: Allocator) void {
        allocator.free(self.keyUrl);
        for (self.headers) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        allocator.free(self.headers);
        allocator.free(self.body);
        for (self.varyHeaders) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        allocator.free(self.varyHeaders);
    }

    fn cloneResponse(self: *const CacheEntry, allocator: Allocator) !Response {
        const hdrs = try allocator.alloc(Header, self.headers.len);
        var built: usize = 0;
        errdefer {
            for (hdrs[0..built]) |h| {
                allocator.free(h.name);
                allocator.free(h.value);
            }
            allocator.free(hdrs);
        }
        for (self.headers, 0..) |h, i| {
            const n = try allocator.dupe(u8, h.name);
            errdefer allocator.free(n);
            const v = try allocator.dupe(u8, h.value);
            hdrs[i] = .{ .name = n, .value = v };
            built += 1;
        }
        const bodyCopy = try allocator.dupe(u8, self.body);
        return .{
            .allocator = allocator,
            .status = self.status,
            .version = self.version,
            .headers = hdrs,
            .body = bodyCopy,
        };
    }
};

/// Pluggable persistence backend for `HttpCache` (disk, SQLite, Redis, or custom stores).
pub const StorageBackend = struct {
    ctx: ?*anyopaque = null,
    loadFn: *const fn (ctx: ?*anyopaque, allocator: Allocator) anyerror!?[]u8,
    saveFn: *const fn (ctx: ?*anyopaque, bytes: []const u8) anyerror!void,
};

const SerializedHeader = struct {
    name: []const u8,
    value: []const u8,
};

const SerializedEntry = struct {
    keyUrl: []const u8,
    method: []const u8,
    status: u16,
    headers: []const SerializedHeader,
    varyHeaders: []const SerializedHeader,
    bodyBase64: []const u8,
    requestTimeSec: u64,
    responseTimeSec: u64,
};

const SerializedSnapshot = struct {
    version: u32 = 1,
    entries: []const SerializedEntry,
};

/// In-memory RFC 9111 HTTP response cache shared by client requests,
/// with JSON/file persistence and pluggable `StorageBackend` support.
pub const HttpCache = struct {
    /// Allocator owning all cached entries and strings.
    allocator: Allocator,
    /// I/O handle used for time queries.
    io: std.Io,
    /// Cache sizing and behavior configuration.
    cfg: CacheConfig,
    /// Lock protecting shared mutable state.
    mu: sync.Spinlock = .{},
    entries: std.ArrayList(CacheEntry) = .empty,
    /// Total bytes currently occupied by cached entries.
    totalBytes: usize = 0,
    /// Monotonic access sequence used for eviction ordering.
    accessSeq: u64 = 0,

    /// Initializes an empty response cache with configuration.
    pub fn init(allocator: Allocator, io: std.Io, cfg: CacheConfig) HttpCache {
        return .{
            .allocator = allocator,
            .io = io,
            .cfg = cfg,
        };
    }

    /// Frees every cached entry and releases cache storage.
    pub fn deinit(self: *HttpCache) void {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.entries.items) |*e| e.deinit(self.allocator);
        self.entries.deinit(self.allocator);
        self.totalBytes = 0;
    }

    /// Returns the number of currently cached entries.
    pub fn count(self: *HttpCache) usize {
        self.mu.lock();
        defer self.mu.unlock();
        return self.entries.items.len;
    }

    /// Frees all cached entries while keeping the cache reusable.
    pub fn clear(self: *HttpCache) void {
        self.mu.lock();
        defer self.mu.unlock();
        for (self.entries.items) |*e| e.deinit(self.allocator);
        self.entries.clearRetainingCapacity();
        self.totalBytes = 0;
    }

    /// Removes cached entries matching `url` (ignoring `#fragment`), per RFC 9111 Section 4.4.
    pub fn invalidate(self: *HttpCache, url: []const u8) void {
        const key = stripFragment(url);
        self.mu.lock();
        defer self.mu.unlock();
        var i: usize = 0;
        while (i < self.entries.items.len) {
            if (std.mem.eql(u8, self.entries.items[i].keyUrl, key)) {
                self.removeAtLocked(i);
            } else {
                i += 1;
            }
        }
    }

    /// Looks up a cached response for `(method, url, reqHeaders)`.
    pub fn lookup(
        self: *HttpCache,
        outAllocator: Allocator,
        method: Method,
        url: []const u8,
        reqHeaders: []const Header,
    ) LookupResult {
        if (!self.cfg.enabled) return .miss;
        if (method != .GET and method != .HEAD) return .miss;

        const reqDirs = parseCacheControl(reqHeaders);
        if (reqDirs.noStore) return .miss;

        const key = stripFragment(url);
        const nowSec = nowSeconds(self.io);

        self.mu.lock();
        defer self.mu.unlock();

        const idx = self.findMatchLocked(method, key, reqHeaders) orelse {
            return if (reqDirs.onlyIfCached) .onlyIfCachedMiss else .miss;
        };
        var entry = &self.entries.items[idx];
        self.accessSeq += 1;
        entry.lastAccessSeq = self.accessSeq;

        const fresh = self.isEntryFreshLocked(entry, reqDirs, nowSec);
        if (fresh and !reqDirs.noCache and !entry.directives.noCache) {
            const resp = entry.cloneResponse(outAllocator) catch return .miss;
            return .{ .hit = resp };
        }

        if (reqDirs.onlyIfCached) {
            if (!entry.directives.noCache and !entry.directives.mustRevalidate and !reqDirs.noCache) {
                const resp = entry.cloneResponse(outAllocator) catch return .onlyIfCachedMiss;
                return .{ .hit = resp };
            }
            return .onlyIfCachedMiss;
        }

        if (entry.etag != null or entry.lastModified != null) {
            const inm: ?[]u8 = if (entry.etag) |et| (outAllocator.dupe(u8, et) catch null) else null;
            const ims: ?[]u8 = if (entry.lastModified) |lm| (outAllocator.dupe(u8, lm) catch null) else null;
            if (inm != null or ims != null) {
                return .{ .revalidate = .{ .ifNoneMatch = inm, .ifModifiedSince = ims } };
            }
        }
        return .miss;
    }

    /// Stores a response when permitted by RFC 9111 Section 3.
    pub fn store(
        self: *HttpCache,
        method: Method,
        url: []const u8,
        reqHeaders: []const Header,
        resp: *const Response,
        reqTimeSec: u64,
        respTimeSec: u64,
    ) void {
        if (!self.cfg.enabled) return;
        if (method != .GET and method != .HEAD) return;
        if (resp.body.len > self.cfg.maxBodyBytes) return;

        const reqDirs = parseCacheControl(reqHeaders);
        if (reqDirs.noStore) return;

        const respDirs = parseCacheControl(resp.headers);
        if (respDirs.noStore) return;

        if (self.cfg.shared) {
            if (respDirs.isPrivate) return;
            if (findHeader(reqHeaders, "authorization") != null) {
                if (!respDirs.isPublic and !respDirs.mustRevalidate and respDirs.sMaxAge == null) {
                    return;
                }
            }
        }

        if (hasVaryStar(resp.headers)) return;

        const dateSec = parseHeaderDate(resp.headers, "date");
        const expiresSec = parseHeaderDate(resp.headers, "expires");
        const hasExplicitFreshness = respDirs.maxAge != null or
            (self.cfg.shared and respDirs.sMaxAge != null) or
            expiresSec != null;
        const hasValidator = findHeader(resp.headers, "etag") != null or
            findHeader(resp.headers, "last-modified") != null;

        if (!isDefaultCacheableStatus(resp.status) and !hasExplicitFreshness and !respDirs.isPublic and !(respDirs.isPrivate and !self.cfg.shared)) {
            return;
        }
        // Without explicit freshness or validators, only store if Cache-Control allows it.
        if (!hasExplicitFreshness and !hasValidator and !respDirs.noCache) {
            return;
        }

        const key = stripFragment(url);
        var newEntry = buildEntry(
            self.allocator,
            key,
            method,
            resp.status,
            resp.version,
            resp.headers,
            resp.body,
            reqHeaders,
            reqTimeSec,
            respTimeSec,
            dateSec,
            expiresSec,
            respDirs,
        ) catch return;

        if (newEntry.approxBytes > self.cfg.maxBytes) {
            newEntry.deinit(self.allocator);
            return;
        }

        self.mu.lock();
        defer self.mu.unlock();

        if (self.findMatchLocked(method, key, reqHeaders)) |existingIdx| {
            self.removeAtLocked(existingIdx);
        }

        while ((self.entries.items.len >= self.cfg.maxEntries or newEntry.approxBytes > self.cfg.maxBytes -| self.totalBytes) and self.entries.items.len > 0) {
            self.evictLruLocked();
        }

        self.accessSeq += 1;
        newEntry.lastAccessSeq = self.accessSeq;
        self.entries.append(self.allocator, newEntry) catch {
            newEntry.deinit(self.allocator);
            return;
        };
        self.totalBytes +|= newEntry.approxBytes;
    }

    /// Merges a `304 Not Modified` response into the matching cached entry
    /// (RFC 9111 Section 4.3.4) and returns the refreshed response, or null.
    pub fn applyNotModified(
        self: *HttpCache,
        outAllocator: Allocator,
        method: Method,
        url: []const u8,
        reqHeaders: []const Header,
        resp304: *const Response,
        reqTimeSec: u64,
        respTimeSec: u64,
    ) ?Response {
        if (!self.cfg.enabled or resp304.status != 304) return null;
        const key = stripFragment(url);

        self.mu.lock();
        defer self.mu.unlock();

        const idx = self.findMatchLocked(method, key, reqHeaders) orelse return null;
        var entry = &self.entries.items[idx];

        const merged = mergeHeaders(self.allocator, entry.headers, resp304.headers) catch return null;
        var oldHdrBytes: usize = 0;
        for (entry.headers) |h| {
            oldHdrBytes +|= h.name.len +| h.value.len;
            self.allocator.free(h.name);
            self.allocator.free(h.value);
        }
        self.allocator.free(entry.headers);
        entry.headers = merged;
        var newHdrBytes: usize = 0;
        for (entry.headers) |h| newHdrBytes +|= h.name.len +| h.value.len;
        self.totalBytes -|= entry.approxBytes;
        entry.approxBytes = (entry.approxBytes -| oldHdrBytes) +| newHdrBytes;
        self.totalBytes +|= entry.approxBytes;

        entry.requestTimeSec = reqTimeSec;
        entry.responseTimeSec = respTimeSec;
        entry.dateSec = parseHeaderDate(entry.headers, "date");
        entry.expiresSec = parseHeaderDate(entry.headers, "expires");
        entry.ageSec = parseAgeHeader(entry.headers);
        entry.directives = parseCacheControl(entry.headers);
        entry.etag = findHeader(entry.headers, "etag");
        entry.lastModified = findHeader(entry.headers, "last-modified");
        self.accessSeq += 1;
        entry.lastAccessSeq = self.accessSeq;

        const cloned = entry.cloneResponse(outAllocator) catch null;
        const entryTooBig = entry.approxBytes > self.cfg.maxBytes;
        if (entryTooBig) {
            self.removeAtLocked(idx);
        } else {
            // Keep totalBytes bounded after merged 304 headers grow an entry.
            while (self.totalBytes > self.cfg.maxBytes and self.entries.items.len > 1) {
                var oldestIdx: ?usize = null;
                var oldestSeq: u64 = 0;
                for (self.entries.items, 0..) |e, i| {
                    if (e.lastAccessSeq == self.accessSeq and std.mem.eql(u8, e.keyUrl, key)) continue;
                    if (oldestIdx == null or e.lastAccessSeq < oldestSeq) {
                        oldestIdx = i;
                        oldestSeq = e.lastAccessSeq;
                    }
                }
                const evict = oldestIdx orelse break;
                self.removeAtLocked(evict);
            }
        }
        return cloned;
    }

    /// Returns a cloned cached response when an origin error occurs within the
    /// entry's or request's RFC 5861 `stale-if-error` window.
    pub fn lookupStaleIfError(
        self: *HttpCache,
        outAllocator: Allocator,
        method: Method,
        url: []const u8,
        reqHeaders: []const Header,
    ) ?Response {
        if (!self.cfg.enabled) return null;
        if (method != .GET and method != .HEAD) return null;
        const reqDirs = parseCacheControl(reqHeaders);
        if (reqDirs.noStore) return null;

        const key = stripFragment(url);
        const nowSec = nowSeconds(self.io);

        self.mu.lock();
        defer self.mu.unlock();

        const idx = self.findMatchLocked(method, key, reqHeaders) orelse return null;
        var entry = &self.entries.items[idx];
        if (entry.directives.mustRevalidate or entry.directives.noStore) return null;

        const window = reqDirs.staleIfError orelse entry.directives.staleIfError orelse return null;
        const lifetime = computeFreshnessLifetime(entry, self.cfg.shared) orelse 0;
        const age = computeCurrentAge(entry, nowSec);
        const staleness = if (age > lifetime) age - lifetime else 0;
        if (staleness > window) return null;

        self.accessSeq += 1;
        entry.lastAccessSeq = self.accessSeq;
        return entry.cloneResponse(outAllocator) catch null;
    }

    /// Stale cached response paired with conditional validators for RFC 5861
    /// `stale-while-revalidate` asynchronous background refresh.
    pub const StaleRevalidateHit = struct {
        response: Response,
        ifNoneMatch: ?[]u8,
        ifModifiedSince: ?[]u8,

        /// Releases the response and owned validator strings.
        pub fn deinit(self: *StaleRevalidateHit, allocator: Allocator) void {
            self.response.deinit();
            if (self.ifNoneMatch) |v| allocator.free(v);
            if (self.ifModifiedSince) |v| allocator.free(v);
        }
    };

    /// Returns a stale cached response and conditional validators when the entry
    /// lies within its RFC 5861 `stale-while-revalidate` window so callers can
    /// serve the stale representation immediately while revalidating asynchronously.
    pub fn lookupStaleWhileRevalidate(
        self: *HttpCache,
        outAllocator: Allocator,
        method: Method,
        url: []const u8,
        reqHeaders: []const Header,
    ) ?StaleRevalidateHit {
        if (!self.cfg.enabled) return null;
        if (method != .GET and method != .HEAD) return null;
        const reqDirs = parseCacheControl(reqHeaders);
        if (reqDirs.noStore or reqDirs.noCache) return null;

        const key = stripFragment(url);
        const nowSec = nowSeconds(self.io);

        self.mu.lock();
        defer self.mu.unlock();

        const idx = self.findMatchLocked(method, key, reqHeaders) orelse return null;
        var entry = &self.entries.items[idx];
        if (entry.directives.mustRevalidate or entry.directives.noStore) return null;

        const window = entry.directives.staleWhileRevalidate orelse return null;
        const lifetime = computeFreshnessLifetime(entry, self.cfg.shared) orelse 0;
        const age = computeCurrentAge(entry, nowSec);
        if (age < lifetime) return null; // still fresh; normal lookup handles it
        const staleness = age - lifetime;
        if (staleness > window) return null;

        const resp = entry.cloneResponse(outAllocator) catch return null;
        const inm: ?[]u8 = if (entry.etag) |e| (outAllocator.dupe(u8, e) catch null) else null;
        const ims: ?[]u8 = if (entry.lastModified) |lm| (outAllocator.dupe(u8, lm) catch null) else null;

        self.accessSeq += 1;
        entry.lastAccessSeq = self.accessSeq;
        return .{ .response = resp, .ifNoneMatch = inm, .ifModifiedSince = ims };
    }

    /// Serializes all currently cached entries to a portable JSON document
    /// (with base64-encoded bodies so binary payloads round-trip cleanly).
    pub fn exportJson(self: *HttpCache, outAllocator: Allocator) ![]u8 {
        var arena = std.heap.ArenaAllocator.init(outAllocator);
        defer arena.deinit();
        const tmp = arena.allocator();

        self.mu.lock();
        errdefer self.mu.unlock();
        const snapEntries = try tmp.alloc(SerializedEntry, self.entries.items.len);
        for (self.entries.items, 0..) |e, idx| {
            const hdrs = try tmp.alloc(SerializedHeader, e.headers.len);
            for (e.headers, 0..) |h, hi| hdrs[hi] = .{
                .name = try tmp.dupe(u8, h.name),
                .value = try tmp.dupe(u8, h.value),
            };
            const vhdrs = try tmp.alloc(SerializedHeader, e.varyHeaders.len);
            for (e.varyHeaders, 0..) |vh, vi| vhdrs[vi] = .{
                .name = try tmp.dupe(u8, vh.name),
                .value = try tmp.dupe(u8, vh.value),
            };

            const b64Len = std.base64.standard.Encoder.calcSize(e.body.len);
            const b64Buf = try tmp.alloc(u8, b64Len);
            _ = std.base64.standard.Encoder.encode(b64Buf, e.body);

            snapEntries[idx] = .{
                .keyUrl = try tmp.dupe(u8, e.keyUrl),
                .method = e.method.toString(),
                .status = e.status,
                .headers = hdrs,
                .varyHeaders = vhdrs,
                .bodyBase64 = b64Buf,
                .requestTimeSec = e.requestTimeSec,
                .responseTimeSec = e.responseTimeSec,
            };
        }
        self.mu.unlock();

        const snap = SerializedSnapshot{ .version = 1, .entries = snapEntries };
        return std.json.Stringify.valueAlloc(outAllocator, snap, .{});
    }

    /// Loads cached entries from a JSON snapshot previously created by `exportJson`.
    pub fn importJson(self: *HttpCache, jsonBytes: []const u8) !void {
        var parsed = try std.json.parseFromSlice(SerializedSnapshot, self.allocator, jsonBytes, .{
            .ignore_unknown_fields = true,
        });
        defer parsed.deinit();

        for (parsed.value.entries) |se| {
            const method = Method.fromString(se.method) orelse continue;
            if (se.headers.len > 4096 or se.varyHeaders.len > 256) continue;
            const decLen = std.base64.standard.Decoder.calcSizeForSlice(se.bodyBase64) catch continue;
            if (decLen > self.cfg.maxBodyBytes) continue;
            const rawBody = try self.allocator.alloc(u8, decLen);
            defer self.allocator.free(rawBody);
            std.base64.standard.Decoder.decode(rawBody, se.bodyBase64) catch continue;

            const respHdrs = try self.allocator.alloc(Header, se.headers.len);
            defer self.allocator.free(respHdrs);
            for (se.headers, 0..) |h, i| respHdrs[i] = .{ .name = h.name, .value = h.value };

            const reqHdrs = try self.allocator.alloc(Header, se.varyHeaders.len);
            defer self.allocator.free(reqHdrs);
            for (se.varyHeaders, 0..) |vh, i| reqHdrs[i] = .{ .name = vh.name, .value = vh.value };

            const fakeResp = Response{
                .allocator = self.allocator,
                .status = se.status,
                .headers = respHdrs,
                .body = rawBody,
            };
            self.store(method, se.keyUrl, reqHdrs, &fakeResp, se.requestTimeSec, se.responseTimeSec);
        }
    }

    /// Persists the cache snapshot to `path` on disk.
    pub fn saveToFile(self: *HttpCache, path: []const u8) !void {
        const bytes = try self.exportJson(self.allocator);
        defer self.allocator.free(bytes);
        try fsMod.writeFile(path, bytes);
    }

    /// Restores cached entries from `path` on disk (capped at `maxBytes * 2 + 64 KiB`).
    pub fn loadFromFile(self: *HttpCache, path: []const u8) !void {
        const cap = self.cfg.maxBytes *| 2 +| (64 * 1024);
        const bytes = try fsMod.readFileLimited(self.allocator, path, cap);
        defer self.allocator.free(bytes);
        try self.importJson(bytes);
    }

    /// Persists the cache snapshot through a custom `StorageBackend`.
    pub fn saveToBackend(self: *HttpCache, backend: StorageBackend) !void {
        const bytes = try self.exportJson(self.allocator);
        defer self.allocator.free(bytes);
        try backend.saveFn(backend.ctx, bytes);
    }

    /// Restores cached entries from a custom `StorageBackend` (no-op when backend returns `null`).
    pub fn loadFromBackend(self: *HttpCache, backend: StorageBackend) !void {
        const maybeBytes = try backend.loadFn(backend.ctx, self.allocator);
        const bytes = maybeBytes orelse return;
        defer self.allocator.free(bytes);
        try self.importJson(bytes);
    }

    fn isEntryFreshLocked(self: *const HttpCache, entry: *const CacheEntry, reqDirs: CacheDirectives, nowSec: u64) bool {
        if (entry.directives.noCache) return false;
        const lifetime = computeFreshnessLifetime(entry, self.cfg.shared) orelse return false;
        const age = computeCurrentAge(entry, nowSec);

        if (reqDirs.maxAge) |reqMax| {
            if (reqMax == 0 or age > reqMax) return false;
        }
        if (reqDirs.minFresh) |minF| {
            if (lifetime < age +| minF) return false;
        }
        if (age < lifetime) return true;

        // Stale: check max-stale unless must-revalidate forbids serving stale.
        if (reqDirs.hasMaxStale and !entry.directives.mustRevalidate) {
            if (reqDirs.maxStale) |ms| {
                return (age - lifetime) <= ms;
            }
            return true;
        }
        return false;
    }

    fn findMatchLocked(self: *const HttpCache, method: Method, keyUrl: []const u8, reqHeaders: []const Header) ?usize {
        var bestIdx: ?usize = null;
        var bestSeq: u64 = 0;
        for (self.entries.items, 0..) |*e, i| {
            if (e.method != method) continue;
            if (!std.mem.eql(u8, e.keyUrl, keyUrl)) continue;
            if (!varyMatches(e.varyHeaders, reqHeaders)) continue;
            if (bestIdx == null or e.lastAccessSeq >= bestSeq) {
                bestIdx = i;
                bestSeq = e.lastAccessSeq;
            }
        }
        return bestIdx;
    }

    fn removeAtLocked(self: *HttpCache, idx: usize) void {
        var removed = self.entries.swapRemove(idx);
        self.totalBytes -|= removed.approxBytes;
        removed.deinit(self.allocator);
    }

    fn evictLruLocked(self: *HttpCache) void {
        if (self.entries.items.len == 0) return;
        var oldestIdx: usize = 0;
        var oldestSeq: u64 = self.entries.items[0].lastAccessSeq;
        for (self.entries.items[1..], 1..) |e, i| {
            if (e.lastAccessSeq < oldestSeq) {
                oldestSeq = e.lastAccessSeq;
                oldestIdx = i;
            }
        }
        self.removeAtLocked(oldestIdx);
    }
};

fn buildEntry(
    allocator: Allocator,
    keyUrl: []const u8,
    method: Method,
    status: u16,
    version: HttpVersion,
    respHeaders: []const Header,
    body: []const u8,
    reqHeaders: []const Header,
    reqTimeSec: u64,
    respTimeSec: u64,
    dateSec: ?u64,
    expiresSec: ?u64,
    directives: CacheDirectives,
) !CacheEntry {
    const ownedKey = try allocator.dupe(u8, keyUrl);
    errdefer allocator.free(ownedKey);

    const hdrs = try cloneHeaders(allocator, respHeaders);
    errdefer freeHeaderSlice(allocator, hdrs);

    const bodyCopy = try allocator.dupe(u8, body);
    errdefer allocator.free(bodyCopy);

    const varyHdrs = try extractVaryHeaders(allocator, respHeaders, reqHeaders);
    errdefer freeHeaderSlice(allocator, varyHdrs);

    var total: usize = ownedKey.len +| bodyCopy.len;
    for (hdrs) |h| total +|= h.name.len +| h.value.len;
    for (varyHdrs) |h| total +|= h.name.len +| h.value.len;

    return .{
        .keyUrl = ownedKey,
        .method = method,
        .status = status,
        .version = version,
        .headers = hdrs,
        .body = bodyCopy,
        .varyHeaders = varyHdrs,
        .requestTimeSec = reqTimeSec,
        .responseTimeSec = respTimeSec,
        .dateSec = dateSec,
        .ageSec = parseAgeHeader(hdrs),
        .expiresSec = expiresSec,
        .directives = directives,
        .etag = findHeader(hdrs, "etag"),
        .lastModified = findHeader(hdrs, "last-modified"),
        .approxBytes = total,
        .lastAccessSeq = 0,
    };
}

fn cloneHeaders(allocator: Allocator, src: []const Header) ![]Header {
    const out = try allocator.alloc(Header, src.len);
    var built: usize = 0;
    errdefer {
        for (out[0..built]) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        allocator.free(out);
    }
    for (src, 0..) |h, i| {
        const n = try allocator.dupe(u8, h.name);
        errdefer allocator.free(n);
        const v = try allocator.dupe(u8, h.value);
        out[i] = .{ .name = n, .value = v };
        built += 1;
    }
    return out;
}

fn freeHeaderSlice(allocator: Allocator, hdrs: []Header) void {
    for (hdrs) |h| {
        allocator.free(h.name);
        allocator.free(h.value);
    }
    allocator.free(hdrs);
}

fn mergeHeaders(allocator: Allocator, oldHdrs: []const Header, newHdrs: []const Header) ![]Header {
    var list = std.ArrayList(Header).empty;
    errdefer {
        for (list.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        list.deinit(allocator);
    }
    for (oldHdrs) |oh| {
        // Keep old header unless replaced by 304 (except content-length/encoding stay from stored rep)
        var replaced = false;
        if (!std.ascii.eqlIgnoreCase(oh.name, "content-length") and
            !std.ascii.eqlIgnoreCase(oh.name, "content-encoding"))
        {
            for (newHdrs) |nh| {
                if (std.ascii.eqlIgnoreCase(oh.name, nh.name)) {
                    replaced = true;
                    break;
                }
            }
        }
        if (!replaced) {
            try list.append(allocator, .{
                .name = try allocator.dupe(u8, oh.name),
                .value = try allocator.dupe(u8, oh.value),
            });
        }
    }
    for (newHdrs) |nh| {
        if (std.ascii.eqlIgnoreCase(nh.name, "content-length") or
            std.ascii.eqlIgnoreCase(nh.name, "content-encoding")) continue;
        try list.append(allocator, .{
            .name = try allocator.dupe(u8, nh.name),
            .value = try allocator.dupe(u8, nh.value),
        });
    }
    return list.toOwnedSlice(allocator);
}

fn extractVaryHeaders(allocator: Allocator, respHeaders: []const Header, reqHeaders: []const Header) ![]Header {
    var list = std.ArrayList(Header).empty;
    errdefer {
        for (list.items) |h| {
            allocator.free(h.name);
            allocator.free(h.value);
        }
        list.deinit(allocator);
    }
    for (respHeaders) |rh| {
        if (!std.ascii.eqlIgnoreCase(rh.name, "vary")) continue;
        var it = std.mem.splitScalar(u8, rh.value, ',');
        while (it.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0) continue;
            var dup = false;
            for (list.items) |existing| {
                if (std.ascii.eqlIgnoreCase(existing.name, name)) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            const val = findHeader(reqHeaders, name) orelse "";
            try list.append(allocator, .{
                .name = try allocator.dupe(u8, name),
                .value = try allocator.dupe(u8, val),
            });
        }
    }
    return list.toOwnedSlice(allocator);
}

fn varyMatches(varyHeaders: []const Header, reqHeaders: []const Header) bool {
    for (varyHeaders) |vh| {
        const cur = findHeader(reqHeaders, vh.name) orelse "";
        if (!std.mem.eql(u8, cur, vh.value)) return false;
    }
    return true;
}

fn hasVaryStar(headers: []const Header) bool {
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "vary")) continue;
        var it = std.mem.splitScalar(u8, h.value, ',');
        while (it.next()) |raw| {
            if (std.mem.eql(u8, std.mem.trim(u8, raw, " \t"), "*")) return true;
        }
    }
    return false;
}

fn computeFreshnessLifetime(entry: *const CacheEntry, shared: bool) ?u64 {
    if (shared) {
        if (entry.directives.sMaxAge) |sma| return sma;
    }
    if (entry.directives.maxAge) |ma| return ma;
    if (entry.expiresSec) |exp| {
        const ref = entry.dateSec orelse entry.responseTimeSec;
        return if (exp > ref) exp - ref else 0;
    }
    return null;
}

fn computeCurrentAge(entry: *const CacheEntry, nowSec: u64) u64 {
    const apparentAge = if (entry.dateSec) |d| (if (entry.responseTimeSec > d) entry.responseTimeSec - d else 0) else 0;
    const responseDelay = if (entry.responseTimeSec > entry.requestTimeSec) entry.responseTimeSec - entry.requestTimeSec else 0;
    const correctedAge = entry.ageSec +| responseDelay;
    const initialAge = @max(apparentAge, correctedAge);
    const residentTime = if (nowSec > entry.responseTimeSec) nowSec - entry.responseTimeSec else 0;
    return initialAge +| residentTime;
}

fn isDefaultCacheableStatus(status: u16) bool {
    return switch (status) {
        200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501 => true,
        else => false,
    };
}

fn stripFragment(url: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, url, '#')) |i| return url[0..i];
    return url;
}

const findHeader = headersMod.findValue;

fn parseHeaderDate(headers: []const Header, name: []const u8) ?u64 {
    const raw = findHeader(headers, name) orelse return null;
    const secs = parseMod.parseHttpDate(raw) orelse return null;
    return if (secs > 0) @intCast(secs) else 0;
}

fn parseAgeHeader(headers: []const Header) u64 {
    const raw = findHeader(headers, "age") orelse return 0;
    return std.fmt.parseInt(u64, std.mem.trim(u8, raw, " \t"), 10) catch 0;
}

fn nowSeconds(io: std.Io) u64 {
    const ms = clock.millisNow(io);
    return if (ms > 0) @intCast(@divTrunc(ms, 1000)) else 0;
}

// Tests

/// Direct name for the HTTP client response cache.
pub const Cache = HttpCache;

test "httpCache stores and serves fresh max-age response" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var cache = HttpCache.init(a, io, .{ .enabled = true });
    defer cache.deinit();

    const h = try cloneHeaders(a, &.{.{ .name = "Cache-Control", .value = "max-age=60" }});
    var resp = Response{
        .allocator = a,
        .status = 200,
        .headers = h,
        .body = try a.dupe(u8, "cached-body"),
    };
    defer resp.deinit();

    const now = nowSeconds(io);
    cache.store(.GET, "http://example.com/a", &.{}, &resp, now, now);
    try std.testing.expectEqual(@as(usize, 1), cache.count());

    var res = cache.lookup(a, .GET, "http://example.com/a#frag", &.{});
    try std.testing.expect(res == .hit);
    defer res.hit.deinit();
    try std.testing.expectEqual(@as(u16, 200), res.hit.status);
    try std.testing.expectEqualStrings("cached-body", res.hit.body);
}

test "httpCache never stores no-store or Vary:*" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var cache = HttpCache.init(a, io, .{ .enabled = true });
    defer cache.deinit();
    const now = nowSeconds(io);

    const h1 = try cloneHeaders(a, &.{.{ .name = "Cache-Control", .value = "no-store, max-age=60" }});
    var r1 = Response{ .allocator = a, .status = 200, .headers = h1, .body = try a.dupe(u8, "secret") };
    defer r1.deinit();
    cache.store(.GET, "http://example.com/ns", &.{}, &r1, now, now);
    try std.testing.expectEqual(@as(usize, 0), cache.count());

    const h2 = try cloneHeaders(a, &.{
        .{ .name = "Cache-Control", .value = "max-age=60" },
        .{ .name = "Vary", .value = "*" },
    });
    var r2 = Response{ .allocator = a, .status = 200, .headers = h2, .body = try a.dupe(u8, "star") };
    defer r2.deinit();
    cache.store(.GET, "http://example.com/vs", &.{}, &r2, now, now);
    try std.testing.expectEqual(@as(usize, 0), cache.count());
}

test "httpCache enforces Vary, revalidation 304, and unsafe invalidation" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var cache = HttpCache.init(a, io, .{ .enabled = true });
    defer cache.deinit();
    const now = nowSeconds(io);

    const h = try cloneHeaders(a, &.{
        .{ .name = "Cache-Control", .value = "no-cache" },
        .{ .name = "ETag", .value = "\"v1\"" },
        .{ .name = "Vary", .value = "Accept" },
    });
    var r = Response{ .allocator = a, .status = 200, .headers = h, .body = try a.dupe(u8, "json-v1") };
    defer r.deinit();

    const reqJson = [_]Header{.{ .name = "Accept", .value = "application/json" }};
    const reqXml = [_]Header{.{ .name = "Accept", .value = "application/xml" }};
    cache.store(.GET, "http://example.com/item", &reqJson, &r, now, now);

    // Different Vary header misses
    try std.testing.expect(cache.lookup(a, .GET, "http://example.com/item", &reqXml) == .miss);

    // Matching Vary with no-cache asks for revalidation with ETag
    var l = cache.lookup(a, .GET, "http://example.com/item", &reqJson);
    try std.testing.expect(l == .revalidate);
    try std.testing.expectEqualStrings("\"v1\"", l.revalidate.ifNoneMatch.?);
    l.revalidate.deinit(a);

    // 304 Not Modified refreshes entry to max-age=120
    const h304 = try cloneHeaders(a, &.{.{ .name = "Cache-Control", .value = "max-age=120" }});
    var r304 = Response{ .allocator = a, .status = 304, .headers = h304, .body = try a.dupe(u8, "") };
    defer r304.deinit();
    var merged = cache.applyNotModified(a, .GET, "http://example.com/item", &reqJson, &r304, now, now).?;
    defer merged.deinit();
    try std.testing.expectEqual(@as(u16, 200), merged.status);
    try std.testing.expectEqualStrings("json-v1", merged.body);

    // Now fresh hit!
    var hit = cache.lookup(a, .GET, "http://example.com/item", &reqJson);
    try std.testing.expect(hit == .hit);
    hit.hit.deinit();

    // Unsafe method invalidation
    cache.invalidate("http://example.com/item");
    try std.testing.expectEqual(@as(usize, 0), cache.count());
}

test "httpCache private vs shared and only-if-cached" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var sharedCache = HttpCache.init(a, io, .{ .enabled = true, .shared = true });
    defer sharedCache.deinit();
    const now = nowSeconds(io);

    const hp = try cloneHeaders(a, &.{.{ .name = "Cache-Control", .value = "private, max-age=60" }});
    var rp = Response{ .allocator = a, .status = 200, .headers = hp, .body = try a.dupe(u8, "priv") };
    defer rp.deinit();
    sharedCache.store(.GET, "http://example.com/priv", &.{}, &rp, now, now);
    try std.testing.expectEqual(@as(usize, 0), sharedCache.count());

    const onlyCached = [_]Header{.{ .name = "Cache-Control", .value = "only-if-cached" }};
    try std.testing.expect(sharedCache.lookup(a, .GET, "http://example.com/priv", &onlyCached) == .onlyIfCachedMiss);
}

test "httpCache exportJson/importJson, custom StorageBackend, and stale-if-error" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const now = nowSeconds(io);

    var c1 = HttpCache.init(a, io, .{ .enabled = true });
    defer c1.deinit();

    const hdrs = try cloneHeaders(a, &.{.{ .name = "Cache-Control", .value = "max-age=10, stale-if-error=120" }});
    var r = Response{ .allocator = a, .status = 200, .headers = hdrs, .body = try a.dupe(u8, "persisted-payload") };
    defer r.deinit();
    // Stored 30 seconds ago: stale for normal lookup (30 > 10), valid for stale-if-error (20 <= 120).
    const past = if (now > 30) now - 30 else 0;
    c1.store(.GET, "http://example.com/res", &.{}, &r, past, past);

    const MemBackend = struct {
        stored: ?[]u8 = null,
        alloc: Allocator,

        fn save(ctx: ?*anyopaque, bytes: []const u8) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.stored) |old| self.alloc.free(old);
            self.stored = try self.alloc.dupe(u8, bytes);
        }

        fn load(ctx: ?*anyopaque, outAlloc: Allocator) anyerror!?[]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const s = self.stored orelse return null;
            return try outAlloc.dupe(u8, s);
        }
    };

    var mem = MemBackend{ .alloc = a };
    defer if (mem.stored) |s| a.free(s);
    const backend = StorageBackend{ .ctx = &mem, .loadFn = MemBackend.load, .saveFn = MemBackend.save };

    try c1.saveToBackend(backend);

    var c2 = HttpCache.init(a, io, .{ .enabled = true });
    defer c2.deinit();
    try c2.loadFromBackend(backend);
    try std.testing.expectEqual(@as(usize, 1), c2.count());

    // Normal lookup misses because max-age=10 expired, while lookupStaleIfError succeeds!
    try std.testing.expect(c2.lookup(a, .GET, "http://example.com/res", &.{}) == .miss);
    var sie = c2.lookupStaleIfError(a, .GET, "http://example.com/res", &.{}).?;
    defer sie.deinit();
    try std.testing.expectEqualStrings("persisted-payload", sie.body);
}

test "httpCache Pragma case-insensitivity, 304 byte accounting, and importJson body cap" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    const pragmaHdr = [_]Header{.{ .name = "Pragma", .value = "NO-CACHE" }};
    try std.testing.expect(parseCacheControl(&pragmaHdr).noCache);
    const pragmaOther = [_]Header{.{ .name = "Pragma", .value = "x-no-cache-ext" }};
    try std.testing.expect(!parseCacheControl(&pragmaOther).noCache);

    var c = HttpCache.init(a, io, .{ .enabled = true, .maxBytes = 128, .maxBodyBytes = 16 });
    defer c.deinit();
    const now = nowSeconds(io);
    const h = try cloneHeaders(a, &.{
        .{ .name = "Cache-Control", .value = "max-age=60" },
        .{ .name = "ETag", .value = "\"1\"" },
    });
    var r = Response{ .allocator = a, .status = 200, .headers = h, .body = try a.dupe(u8, "ok") };
    defer r.deinit();
    c.store(.GET, "http://example.com/sz", &.{}, &r, now, now);
    const beforeBytes = c.totalBytes;
    try std.testing.expect(beforeBytes > 0);

    const bigVal = try a.alloc(u8, 60);
    defer a.free(bigVal);
    @memset(bigVal, 'x');
    const h304 = try cloneHeaders(a, &.{
        .{ .name = "Cache-Control", .value = "max-age=60" },
        .{ .name = "X-Pad", .value = bigVal },
    });
    var r304 = Response{ .allocator = a, .status = 304, .headers = h304, .body = try a.dupe(u8, "") };
    defer r304.deinit();
    var merged = c.applyNotModified(a, .GET, "http://example.com/sz", &.{}, &r304, now, now).?;
    defer merged.deinit();
    try std.testing.expect(c.totalBytes > beforeBytes);
    try std.testing.expect(c.totalBytes <= c.cfg.maxBytes);

    // Oversized base64 payload (> maxBodyBytes=16) is skipped before decoding.
    const bigJson =
        \\{"version":1,"entries":[{"keyUrl":"http://example.com/big","method":"GET","status":200,"headers":[{"name":"Cache-Control","value":"max-age=60"}],"varyHeaders":[],"bodyBase64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","requestTimeSec":1,"responseTimeSec":1}]}
    ;
    try c.importJson(bigJson);
    try std.testing.expectEqual(@as(usize, 1), c.count());
}
