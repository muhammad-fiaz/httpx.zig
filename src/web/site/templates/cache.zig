//! Thread-safe compiled template cache with dependency graph tracking.

const std = @import("std");
const Allocator = std.mem.Allocator;
const parserMod = @import("parser.zig");
const z = @import("zigantic");
pub const TemplateAst = parserMod.TemplateAst;

/// Compiled template and its source.
pub const CachedTemplate = struct {
    /// Owned template name; also used as the cache map key.
    name: []const u8,
    /// Compiled template AST owned by this entry.
    ast: TemplateAst,
    /// Owned template source text.
    source: []const u8,
    /// Monotonic access counter used for least-recently-used eviction.
    lastUseSeq: u64 = 0,
};

/// An evicted entry awaiting safe release once no render references it.
/// Holds the same heap allocation the map owned, so a parked borrow
/// keeps pointing at live memory.
pub const GarbageEntry = *CachedTemplate;

const CacheConfigSchema = z.objectOf(.{
    // Enables caching. When disabled, `put` frees the AST and source and `get`
    // always returns `null`. Defaults to `true`.
    .enabled = z.withDefault(z.boolean(.{}), true),
    // Maximum number of cached templates; the least recently used entry is
    // evicted when full. Defaults to `1024`.
    .maxTemplates = z.withDefault(z.positiveInt(usize, .{}), 1024),
}, .{});
/// Template cache enablement and capacity.
pub const CacheConfig = CacheConfigSchema.Value;

const sync = @import("../../../common/root.zig").sync;

/// Thread-safe compiled template cache.
pub const Cache = struct {
    allocator: Allocator,
    config: CacheConfig,
    /// Lock protecting cached state.
    lock: sync.Spinlock = .{},
    // map templateName -> CachedTemplate
    // templateName -> heap CachedTemplate. The value must not live inline,
    // or a borrow can outlive the map slot it points into.
    entries: std.StringHashMap(*CachedTemplate),
    // map dependencyName -> list of dependents
    // e.g. "base.html" -> ["index.html", "about.html"]
    /// Template dependency graph.
    dependents: std.StringHashMap(std.ArrayList([]const u8)),
    /// Renders currently borrowing AST pointers. Evicted entries are
    /// parked in `garbage` (not freed) while this is nonzero, so a
    /// concurrent `invalidate`/`put` can never free an AST under an
    /// in-flight render. Drained when the last render ends.
    activeRenders: usize = 0,
    /// Evicted templates awaiting release.
    garbage: std.ArrayList(*CachedTemplate) = .empty,
    /// Monotonic access counter for least-recently-used eviction.
    useSeq: u64 = 0,

    /// Initializes an empty cache. `config.maxTemplates` defaults to `1024`;
    /// zero is normalized to `1` so the cache always makes progress.
    pub fn init(allocator: Allocator, config: CacheConfig) Cache {
        var cfg = config;
        if (cfg.maxTemplates == 0) cfg.maxTemplates = 1;
        return .{
            .allocator = allocator,
            .config = cfg,
            .entries = std.StringHashMap(*CachedTemplate).init(allocator),
            .dependents = std.StringHashMap(std.ArrayList([]const u8)).init(allocator),
        };
    }

    /// Marks a render as borrowing ASTs; pair with `endRender`.
    pub fn beginRender(self: *Cache) void {
        self.lock.lock();
        defer self.lock.unlock();
        self.activeRenders += 1;
    }

    /// Ends a render borrow, freeing parked entries when idle.
    pub fn endRender(self: *Cache) void {
        self.lock.lock();
        defer self.lock.unlock();
        if (self.activeRenders == 0) return;
        self.activeRenders -= 1;
        if (self.activeRenders == 0) self.drainGarbageLocked();
    }

    /// Releases an entry's payload. The name is NOT freed here: a
    /// StringHashMap stores its key slice without copying, so
    /// `entry.name` and the map key are the same allocation and the
    /// caller that removed the entry owns freeing it.
    fn freeEntry(self: *Cache, entry: *CachedTemplate) void {
        self.allocator.free(entry.source);
        entry.ast.deinit();
        self.allocator.destroy(entry);
    }

    fn retireLocked(self: *Cache, entry: *CachedTemplate) void {
        if (self.activeRenders > 0) {
            self.garbage.append(self.allocator, entry) catch {
                // OOM while parking: leak rather than use-after-free.
                return;
            };
            return;
        }
        self.freeEntry(entry);
    }

    fn drainGarbageLocked(self: *Cache) void {
        for (self.garbage.items) |g| self.freeEntry(g);
        self.garbage.clearRetainingCapacity();
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Cache) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it = self.entries.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.freeEntry(entry.value_ptr.*);
        }
        self.entries.deinit();

        var depIt = self.dependents.iterator();
        while (depIt.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            for (entry.value_ptr.items) |dep| {
                self.allocator.free(dep);
            }
            entry.value_ptr.deinit(self.allocator);
        }
        self.dependents.deinit();

        for (self.garbage.items) |g| self.freeEntry(g);
        self.garbage.deinit(self.allocator);
    }

    /// Looks up a compiled template AST by name. Caller must not retain pointer beyond cache lifetime.
    pub fn get(self: *Cache, name: []const u8) ?*const TemplateAst {
        if (!self.config.enabled) return null;

        self.lock.lock();
        defer self.lock.unlock();

        if (self.entries.get(name)) |entry| {
            self.useSeq += 1;
            entry.lastUseSeq = self.useSeq;
            return &entry.ast;
        }
        return null;
    }

    /// Removes references to `dependent_name` from the reverse dependency map.
    fn removeDependentRefsLocked(self: *Cache, dependent_name: []const u8) void {
        var it = self.dependents.iterator();
        while (it.next()) |entry| {
            const list = &entry.value_ptr.*;
            var i: usize = 0;
            while (i < list.items.len) {
                if (std.mem.eql(u8, list.items[i], dependent_name)) {
                    self.allocator.free(list.items[i]);
                    _ = list.swapRemove(i);
                } else {
                    i += 1;
                }
            }
        }
    }

    /// Evicts the least recently used entry while the cache is at capacity.
    fn evictToCapacityLocked(self: *Cache) void {
        while (self.entries.count() >= self.config.maxTemplates) {
            var victim: ?*CachedTemplate = null;
            var oldest: u64 = std.math.maxInt(u64);
            var it = self.entries.iterator();
            while (it.next()) |entry| {
                if (entry.value_ptr.*.lastUseSeq <= oldest) {
                    oldest = entry.value_ptr.*.lastUseSeq;
                    victim = entry.value_ptr.*;
                }
            }
            const v = victim orelse return;
            _ = self.entries.remove(v.name);
            self.removeDependentRefsLocked(v.name);
            self.allocator.free(v.name);
            self.retireLocked(v);
        }
    }

    /// Stores a compiled template AST and records its dependency relationships.
    pub fn put(
        self: *Cache,
        name: []const u8,
        source: []const u8,
        ast: TemplateAst,
    ) !void {
        if (!self.config.enabled) {
            var mutAst = ast;
            mutAst.deinit();
            self.allocator.free(source);
            return;
        }

        self.lock.lock();
        defer self.lock.unlock();

        // If existing entry, retire it first (parked while renders borrow it)
        if (self.entries.fetchRemove(name)) |kv| {
            // The map key and entry.name alias, so the key is freed here
            // and retireLocked handles only the payload.
            self.allocator.free(kv.key);
            self.retireLocked(kv.value);
        }

        self.evictToCapacityLocked();
        self.useSeq += 1;

        const ownedName = self.allocator.dupe(u8, name) catch |err| return err;
        const entry = self.allocator.create(CachedTemplate) catch |err| {
            self.allocator.free(ownedName);
            return err;
        };
        entry.* = .{ .name = ownedName, .ast = ast, .source = source, .lastUseSeq = self.useSeq };

        // Ownership of `entry` — and of its `name`, `ast` and `source` —
        // transfers to the map here. No errdefer may stay armed past this
        // point: addDependencyInternal below can fail, and freeing the
        // name on that path would leave the map holding freed memory,
        // which freeEntry would then free a second time.
        self.entries.put(ownedName, entry) catch |err| {
            self.allocator.destroy(entry);
            self.allocator.free(ownedName);
            return err;
        };

        // Track dependencies: if this template extends a parent or includes partials,
        // register this template as a dependent of those parent/partial templates.
        if (ast.extendsPath) |parent| {
            try self.addDependencyInternal(parent, name);
        }
        for (ast.includes) |inc| {
            try self.addDependencyInternal(inc, name);
        }
    }

    fn addDependencyInternal(self: *Cache, target: []const u8, dependent: []const u8) !void {
        const gop = try self.dependents.getOrPut(target);
        if (!gop.found_existing) {
            gop.value_ptr.* = std.ArrayList([]const u8).empty;
            gop.key_ptr.* = self.allocator.dupe(u8, target) catch |err| {
                self.dependents.removeByPtr(gop.key_ptr);
                return err;
            };
        }

        // Avoid duplicates
        for (gop.value_ptr.items) |existing| {
            if (std.mem.eql(u8, existing, dependent)) return;
        }

        const ownedDep = try self.allocator.dupe(u8, dependent);
        errdefer self.allocator.free(ownedDep);
        try gop.value_ptr.append(self.allocator, ownedDep);
    }

    /// Invalidates a template and recursively invalidates all templates that depend on it.
    pub fn invalidate(self: *Cache, name: []const u8) void {
        self.lock.lock();
        defer self.lock.unlock();

        self.invalidateRecursive(name);
    }

    fn invalidateRecursive(self: *Cache, name: []const u8) void {
        // Invalidate target
        if (self.entries.fetchRemove(name)) |kv| {
            // The map key and entry.name alias, so the key is freed here
            // and retireLocked handles only the payload.
            self.allocator.free(kv.key);
            self.retireLocked(kv.value);
        }

        // Drop outgoing references held by this template so later
        // invalidations cannot follow stale edges.
        self.removeDependentRefsLocked(name);

        // Take the reverse-dependency list out of the map before recursing:
        // removing it breaks include/extends cycles (including self-cycles)
        // so invalidate always terminates even with cyclic templates.
        if (self.dependents.fetchRemove(name)) |kv| {
            var list = kv.value;
            defer {
                self.allocator.free(kv.key);
                for (list.items) |dep| self.allocator.free(dep);
                list.deinit(self.allocator);
            }
            for (list.items) |dep| {
                self.invalidateRecursive(dep);
            }
        }
    }

    /// Invalidates all cached templates.
    pub fn invalidateAll(self: *Cache) void {
        self.lock.lock();
        defer self.lock.unlock();

        var it = self.entries.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.retireLocked(entry.value_ptr.*);
        }
        self.entries.clearRetainingCapacity();

        var depIt = self.dependents.iterator();
        while (depIt.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            for (entry.value_ptr.items) |dep| {
                self.allocator.free(dep);
            }
            entry.value_ptr.deinit(self.allocator);
        }
        self.dependents.clearRetainingCapacity();
    }
};

test "Cache stores and invalidates with dependency tracking" {
    const testing = std.testing;
    const alloc = testing.allocator;

    var cache = Cache.init(alloc, .{});
    defer cache.deinit();

    // Create a base template AST
    const baseSrc = try alloc.dupe(u8, "<html>{% block body %}{% endblock %}</html>");
    var baseParser = parserMod.Parser.init(alloc, "base.html", baseSrc);
    const baseAst = try baseParser.parse();
    try cache.put("base.html", baseSrc, baseAst);

    // Create a child template AST that extends base.html
    const childSrc = try alloc.dupe(u8, "{% extends \"base.html\" %}{% block body %}Hello{% endblock %}");
    var childParser = parserMod.Parser.init(alloc, "index.html", childSrc);
    const childAst = try childParser.parse();
    try cache.put("index.html", childSrc, childAst);

    try testing.expect(cache.get("base.html") != null);
    try testing.expect(cache.get("index.html") != null);

    // Invalidating base.html should also invalidate index.html!
    cache.invalidate("base.html");
    try testing.expect(cache.get("base.html") == null);
    try testing.expect(cache.get("index.html") == null);

    // Re-insert and test invalidateAll
    const newBaseSrc = try alloc.dupe(u8, "<html>new</html>");
    var newParser = parserMod.Parser.init(alloc, "new.html", newBaseSrc);
    const newAst = try newParser.parse();
    try cache.put("new.html", newBaseSrc, newAst);
    try testing.expect(cache.get("new.html") != null);
    cache.invalidateAll();
    try testing.expect(cache.get("new.html") == null);
}

test "Cache invalidation terminates on self and mutual include cycles" {
    const testing = std.testing;
    const alloc = testing.allocator;

    var cache = Cache.init(alloc, .{});
    defer cache.deinit();

    // Self-cycle: a.html includes itself.
    const selfSrc = try alloc.dupe(u8, "{% include \"self.html\" %}");
    var selfParser = parserMod.Parser.init(alloc, "self.html", selfSrc);
    try cache.put("self.html", selfSrc, try selfParser.parse());
    cache.invalidate("self.html");
    try testing.expect(cache.get("self.html") == null);

    // Mutual cycle: left includes right, right includes left.
    const leftSrc = try alloc.dupe(u8, "{% include \"right.html\" %}");
    var leftParser = parserMod.Parser.init(alloc, "left.html", leftSrc);
    try cache.put("left.html", leftSrc, try leftParser.parse());
    const rightSrc = try alloc.dupe(u8, "{% include \"left.html\" %}");
    var rightParser = parserMod.Parser.init(alloc, "right.html", rightSrc);
    try cache.put("right.html", rightSrc, try rightParser.parse());

    cache.invalidate("left.html");
    try testing.expect(cache.get("left.html") == null);
    try testing.expect(cache.get("right.html") == null);
}

test "Cache evicts least recently used template at maxTemplates" {
    const testing = std.testing;
    const alloc = testing.allocator;
    var cache = Cache.init(alloc, .{ .maxTemplates = 2 });
    defer cache.deinit();

    const srcA = try alloc.dupe(u8, "a");
    var parserA = parserMod.Parser.init(alloc, "a.html", srcA);
    try cache.put("a.html", srcA, try parserA.parse());
    const srcB = try alloc.dupe(u8, "b");
    var parserB = parserMod.Parser.init(alloc, "b.html", srcB);
    try cache.put("b.html", srcB, try parserB.parse());

    _ = cache.get("a.html");
    const srcC = try alloc.dupe(u8, "c");
    var parserC = parserMod.Parser.init(alloc, "c.html", srcC);
    try cache.put("c.html", srcC, try parserC.parse());

    try testing.expect(cache.get("a.html") != null);
    try testing.expect(cache.get("b.html") == null);
    try testing.expect(cache.get("c.html") != null);
}
