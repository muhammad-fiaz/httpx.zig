//! Asset serving and embedded documentation-UI assets.
//!
//! `AssetStore` holds embedded production assets (HTML, templates, CSS, JS,
//! images) in memory and is used by static, SPA, site-host, and template
//! loaders. The `swagger`, `redoc`, `scalar`, and `graphiql` namespaces embed
//! the vendored documentation UIs from `src/assets/vendor/` at compile time
//! and are used only by the documentation-serving module.

const std = @import("std");
const Allocator = std.mem.Allocator;
const mime = @import("../../utils/root.zig").mime;
const sync = @import("../../common/root.zig").sync;
const z = @import("zigantic");

/// Validation schema for `Asset`.
const AssetSchema = z.objectOf(.{
    // Normalized logical web path (e.g. "index.html", "css/app.css").
    .path = z.string(.{ .min = 1 }),
    // Immutable byte content.
    .content = z.string(.{}),
    // MIME content type (e.g. "text/html; charset=utf-8").
    .contentType = z.string(.{ .min = 1 }),
    // Strong ETag for conditional HTTP requests (e.g. "\"a1b2c3d4\"").
    .etag = z.string(.{}),
    // Modification timestamp in nanoseconds.
    .mtimeNs = z.withDefault(z.integer(i128, .{}), 0),
    // True if embedded in binary memory; false if loaded from disk.
    .isEmbedded = z.withDefault(z.boolean(.{}), true),
}, .{});
/// A single web asset (HTML, template, CSS, JS, image, font, etc.).
pub const Asset = AssetSchema.Value;

/// Thread-safe registry for embedded production assets and filesystem fallback.
pub const AssetStore = struct {
    allocator: Allocator,
    /// Registered custom assets.
    assets: std.StringHashMap(Asset),
    /// Lock protecting the asset map.
    lock: sync.Spinlock = .{},
    fsRoot: ?[]const u8 = null,

    /// Creates a new `AssetStore`.
    pub fn init(allocator: Allocator) AssetStore {
        return .{
            .allocator = allocator,
            .assets = std.StringHashMap(Asset).init(allocator),
            .fsRoot = null,
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *AssetStore) void {
        self.lock.lock();
        var it = self.assets.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.etag);
        }
        self.assets.deinit();
        self.lock.unlock();
    }

    /// Normalizes path by stripping leading slashes and converting Windows backslashes to forward slashes.
    pub fn normalizePath(buf: []u8, rawPath: []const u8) []const u8 {
        var trimmed = rawPath;
        while (trimmed.len > 0 and (trimmed[0] == '/' or trimmed[0] == '\\')) {
            trimmed = trimmed[1..];
        }
        const copyLen = @min(buf.len, trimmed.len);
        for (trimmed[0..copyLen], 0..) |c, i| {
            buf[i] = if (c == '\\') '/' else c;
        }
        return buf[0..copyLen];
    }

    /// Registers an embedded asset into the store.
    pub fn register(
        self: *AssetStore,
        rawPath: []const u8,
        content: []const u8,
        customContentType: ?[]const u8,
    ) !void {
        var normBuf: [512]u8 = undefined;
        var trimmed = rawPath;
        while (trimmed.len > 0 and (trimmed[0] == '/' or trimmed[0] == '\\')) {
            trimmed = trimmed[1..];
        }
        if (trimmed.len > normBuf.len) return error.PathTooLong;
        const normPath = normalizePath(&normBuf, rawPath);

        const ownedKey = try self.allocator.dupe(u8, normPath);
        errdefer self.allocator.free(ownedKey);

        const ct = customContentType orelse mime.fromPath(normPath);

        // Generate deterministic ETag from content hash
        var hashBuf: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(content, &hashBuf, .{});
        const hex = std.fmt.bytesToHex(hashBuf[0..8], .lower);
        const etagStr = try std.fmt.allocPrint(self.allocator, "\"{s}\"", .{&hex});
        errdefer self.allocator.free(etagStr);

        self.lock.lock();
        defer self.lock.unlock();

        if (self.assets.fetchRemove(normPath)) |old| {
            self.allocator.free(old.key);
            self.allocator.free(old.value.etag);
        }

        try self.assets.put(ownedKey, .{
            .path = ownedKey,
            .content = content,
            .contentType = ct,
            .etag = etagStr,
            .mtimeNs = 0,
            .isEmbedded = true,
        });
    }

    /// Removes a previously registered embedded asset. No-op if absent.
    pub fn unregister(self: *AssetStore, rawPath: []const u8) void {
        var normBuf: [512]u8 = undefined;
        var trimmed = rawPath;
        while (trimmed.len > 0 and (trimmed[0] == '/' or trimmed[0] == '\\')) {
            trimmed = trimmed[1..];
        }
        if (trimmed.len > normBuf.len) return;
        const normPath = normalizePath(&normBuf, rawPath);

        self.lock.lock();
        defer self.lock.unlock();

        if (self.assets.fetchRemove(normPath)) |old| {
            self.allocator.free(old.key);
            self.allocator.free(old.value.etag);
        }
    }
    /// Looks up an asset by logical path.
    pub fn get(self: *AssetStore, rawPath: []const u8) ?Asset {
        var normBuf: [512]u8 = undefined;
        var trimmed = rawPath;
        while (trimmed.len > 0 and (trimmed[0] == '/' or trimmed[0] == '\\')) {
            trimmed = trimmed[1..];
        }
        if (trimmed.len > normBuf.len) return null;
        const normPath = normalizePath(&normBuf, rawPath);

        self.lock.lock();
        defer self.lock.unlock();

        if (self.assets.get(normPath)) |a| {
            return a;
        }

        // Try directory index fallback (e.g. "" or "admin" -> "index.html" or "admin/index.html")
        if (normPath.len == 0) {
            return self.assets.get("index.html");
        }

        var idxBuf: [512]u8 = undefined;
        const idxPath = std.fmt.bufPrint(&idxBuf, "{s}/index.html", .{normPath}) catch return null;
        return self.assets.get(idxPath);
    }

    /// Returns true if the store has an embedded asset for the given path.
    pub fn has(self: *AssetStore, rawPath: []const u8) bool {
        return self.get(rawPath) != null;
    }

    /// Returns the total count of registered embedded assets.
    pub fn count(self: *AssetStore) usize {
        self.lock.lock();
        defer self.lock.unlock();
        return self.assets.count();
    }
};

// Global default asset store for application-wide single-file embedding
var gAssetStore: ?AssetStore = null;
var gAssetLock: sync.Spinlock = .{};

/// Returns the process-wide asset store allocated with `allocator`.
pub fn globalStore(allocator: Allocator) *AssetStore {
    gAssetLock.lock();
    defer gAssetLock.unlock();

    if (gAssetStore == null) {
        gAssetStore = AssetStore.init(allocator);
    }
    return &gAssetStore.?;
}

/// Registers an embedded asset into the global registry.
pub fn registerEmbedded(
    allocator: Allocator,
    path: []const u8,
    content: []const u8,
    contentType: ?[]const u8,
) !void {
    const store = globalStore(allocator);
    try store.register(path, content, contentType);
}

/// Validation schema for `EmbeddedFile`.
pub const EmbeddedFileSchema = z.objectOf(.{
    .path = z.string(.{ .min = 1 }),
    .content = z.string(.{}),
}, .{});
/// One entry of an explicit embedded-file manifest: a logical web path plus
/// the bytes embedded for it (typically via `@embedFile`). The manifest is
/// declared in user code, one entry per file.
pub const EmbeddedFile = EmbeddedFileSchema.Value;

/// Registers a whole explicit embedded-file manifest with one call. MIME types
/// resolve through the shared MIME system unless an entry needs an
/// override, in which case register that path individually afterwards.
pub fn registerEmbeddedDir(allocator: Allocator, files: []const EmbeddedFile) !void {
    for (files) |f| try registerEmbedded(allocator, f.path, f.content, null);
}

/// Removes a previously registered embedded asset. No-op if absent.
pub fn unregisterEmbedded(allocator: Allocator, rawPath: []const u8) void {
    const store = globalStore(allocator);
    store.unregister(rawPath);
}

/// Retrieves an embedded asset from the global registry.
pub fn getEmbedded(rawPath: []const u8) ?Asset {
    gAssetLock.lock();
    defer gAssetLock.unlock();

    if (gAssetStore) |*store| {
        return store.get(rawPath);
    }
    return null;
}

/// Checks if an embedded asset exists in the global registry.
pub fn hasEmbedded(rawPath: []const u8) bool {
    return getEmbedded(rawPath) != null;
}

/// Deinitializes and frees the global asset store, resetting it to null.
pub fn deinitGlobalStore() void {
    gAssetLock.lock();
    defer gAssetLock.unlock();

    if (gAssetStore) |*store| {
        store.deinit();
        gAssetStore = null;
    }
}

test "AssetStore register and lookup" {
    const alloc = std.testing.allocator;
    var store = AssetStore.init(alloc);
    defer store.deinit();

    try store.register("index.html", "<h1>Hello Embedded</h1>", null);
    try store.register("css\\style.css", "body { color: red; }", null);

    const a1 = store.get("index.html");
    try std.testing.expect(a1 != null);
    try std.testing.expectEqualStrings("<h1>Hello Embedded</h1>", a1.?.content);
    try std.testing.expectEqualStrings("text/html; charset=utf-8", a1.?.contentType);
    try std.testing.expect(a1.?.isEmbedded);

    // Test backslash normalization
    const a2 = store.get("css/style.css");
    try std.testing.expect(a2 != null);
    try std.testing.expectEqualStrings("text/css; charset=utf-8", a2.?.contentType);

    // Test missing asset
    try std.testing.expect(store.get("missing.js") == null);
}

test "globalStore register, lookup, and deinitGlobalStore" {
    const alloc = std.testing.allocator;
    defer deinitGlobalStore();

    try registerEmbedded(alloc, "spa/app.js", "console.log('spa');", null);
    const asset = getEmbedded("spa/app.js");
    try std.testing.expect(asset != null);
    try std.testing.expectEqualStrings("console.log('spa');", asset.?.content);
    try std.testing.expect(hasEmbedded("spa/app.js"));
    try std.testing.expect(!hasEmbedded("spa/other.js"));
}

// Vendored documentation-UI assets.

/// Embedded asset file.
pub const File = struct {
    name: []const u8,
    contentType: []const u8,
    data: []const u8,
};

fn find(files: []const File, name: []const u8) ?*const File {
    for (files) |*file| {
        if (std.mem.eql(u8, file.name, name)) return file;
    }
    return null;
}

/// Reads the `name version` header of a vendored `VERSION.txt` file.
pub fn versionFromManifest(comptime manifest: []const u8) []const u8 {
    return comptime blk: {
        const end = std.mem.indexOfScalar(u8, manifest, '\n') orelse manifest.len;
        const line = std.mem.trim(u8, manifest[0..end], " \t\r");
        const separator = std.mem.lastIndexOfScalar(u8, line, ' ') orelse
            @compileError("vendor VERSION.txt must start with a package name and version");
        break :blk line[separator + 1 ..];
    };
}

/// Embedded swagger UI vendor assets.
pub const swagger = struct {
    pub const names = [_][]const u8{
        "swagger-ui-bundle.js",
        "swagger-ui-standalone-preset.js",
        "swagger-ui.css",
        "oauth2-redirect.html",
        "oauth2-redirect.js",
        "favicon-16x16.png",
        "favicon-32x32.png",
    };
    pub const files = [_]File{
        .{ .name = names[0], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/swagger-ui/swagger-ui-bundle.js") },
        .{ .name = names[1], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/swagger-ui/swagger-ui-standalone-preset.js") },
        .{ .name = names[2], .contentType = "text/css; charset=utf-8", .data = @embedFile("../../assets/vendor/swagger-ui/swagger-ui.css") },
        .{ .name = names[3], .contentType = "text/html; charset=utf-8", .data = @embedFile("../../assets/vendor/swagger-ui/oauth2-redirect.html") },
        .{ .name = names[4], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/swagger-ui/oauth2-redirect.js") },
        .{ .name = names[5], .contentType = "image/png", .data = @embedFile("../../assets/vendor/swagger-ui/favicon-16x16.png") },
        .{ .name = names[6], .contentType = "image/png", .data = @embedFile("../../assets/vendor/swagger-ui/favicon-32x32.png") },
    };
    /// Returns the embedded asset named `name`, or `null` when absent.
    pub fn lookup(name: []const u8) ?*const File {
        return find(&files, name);
    }
    pub const version = versionFromManifest(@embedFile("../../assets/vendor/swagger-ui/VERSION.txt"));
};

/// Embedded redoc vendor assets.
pub const redoc = struct {
    pub const names = [_][]const u8{"redoc.standalone.js"};
    pub const files = [_]File{.{ .name = names[0], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/redoc/redoc.standalone.js") }};
    /// Returns the embedded asset named `name`, or `null` when absent.
    pub fn lookup(name: []const u8) ?*const File {
        return find(&files, name);
    }
    pub const version = versionFromManifest(@embedFile("../../assets/vendor/redoc/VERSION.txt"));
};

/// Embedded scalar vendor assets.
pub const scalar = struct {
    pub const names = [_][]const u8{"standalone.js"};
    pub const files = [_]File{.{ .name = names[0], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/scalar/standalone.js") }};
    /// Returns the embedded asset named `name`, or `null` when absent.
    pub fn lookup(name: []const u8) ?*const File {
        return find(&files, name);
    }
    pub const version = versionFromManifest(@embedFile("../../assets/vendor/scalar/VERSION.txt"));
};

/// Embedded graphiql vendor assets.
pub const graphiql = struct {
    pub const names = [_][]const u8{
        "graphiql.js",
        "graphiql.css",
        "editor.worker.js",
        "json.worker.js",
        "graphql.worker.js",
        "codicon-jdswhhtn.ttf",
    };
    pub const files = [_]File{
        .{ .name = names[0], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/graphiql/graphiql.js") },
        .{ .name = names[1], .contentType = "text/css; charset=utf-8", .data = @embedFile("../../assets/vendor/graphiql/graphiql.css") },
        .{ .name = names[2], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/graphiql/editor.worker.js") },
        .{ .name = names[3], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/graphiql/json.worker.js") },
        .{ .name = names[4], .contentType = "text/javascript; charset=utf-8", .data = @embedFile("../../assets/vendor/graphiql/graphql.worker.js") },
        .{ .name = names[5], .contentType = "font/ttf", .data = @embedFile("../../assets/vendor/graphiql/codicon-jdswhhtn.ttf") },
    };
    /// Returns the embedded asset named `name`, or `null` when absent.
    pub fn lookup(name: []const u8) ?*const File {
        return find(&files, name);
    }
    pub const version = versionFromManifest(@embedFile("../../assets/vendor/graphiql/VERSION.txt"));
};

test "parses a manifest header" {
    try std.testing.expectEqualStrings("1.2.3", versionFromManifest("pkg 1.2.3\nSource: https://example.com\n"));
    try std.testing.expectEqualStrings("2.0.0", versionFromManifest("@scope/pkg 2.0.0"));
}
