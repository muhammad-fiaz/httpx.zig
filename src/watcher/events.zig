//! Normalized filesystem event model for the HTTPX watcher.
//!
//! Native backends (windows/linux/macos) translate OS events into this
//! single representation. Also owns file classification (which paths are
//! templates, assets, configs, sources) and save-storm coalescing, so the
//! reload layer sees one logical change per file.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

/// Kind of filesystem watch event.
pub const WatchEventKind = enum {
    /// File or directory created.
    created,
    /// File modified.
    modified,
    /// File deleted.
    deleted,
    /// File or directory renamed.
    renamed,
    /// Directory created.
    directoryCreated,
    /// Directory deleted.
    directoryDeleted,
};

/// Strategy automatically determined for resource reloading (hot/warm/cold/restart).
pub const ReloadStrategy = enum {
    /// Reloads changed modules without dropping connections.
    hotReload,
    /// Reloads changed modules while draining connections.
    warmReload,
    /// Restarts the server process.
    coldReload,
    /// Restarts the process.
    restart,
    /// Selects the reload strategy for `path`.
    pub fn forPath(path: []const u8) ReloadStrategy {
        if (std.mem.endsWith(u8, path, ".css")) return .hotReload;
        if (std.mem.endsWith(u8, path, ".zig")) return .restart;
        if (std.mem.endsWith(u8, path, ".json") or
            std.mem.endsWith(u8, path, ".env") or
            std.mem.endsWith(u8, path, ".toml") or
            std.mem.endsWith(u8, path, ".yaml") or
            std.mem.endsWith(u8, path, ".conf"))
        {
            return .coldReload;
        }
        return .warmReload;
    }
};

const WatchEventSchema = z.objectOf(.{
    .path = z.string(.{ .min = 1 }),
    .oldPath = z.optional(z.string(.{ .min = 1 })),
    .kind = z.enumType(WatchEventKind, .{}),
    .strategy = z.withDefault(z.enumType(ReloadStrategy, .{}), .warmReload),
    .isDirectory = z.withDefault(z.boolean(.{}), false),
    .timestampMs = z.withDefault(z.integer(i64, .{}), 0),
}, .{});
/// Filesystem change event.
pub const WatchEvent = WatchEventSchema.Value;

/// A watcher event that owns its path strings.
///
/// The event payload itself is the shared `WatchEvent` schema, so the event
/// fields are declared exactly once; this type only adds the owned buffers
/// the borrowed view points into.
pub const OwnedWatchEvent = struct {
    /// Owned copy of the path. `event.path` borrows from it.
    pathBuf: []u8,
    /// Owned copy of the previous path, for rename events.
    oldPathBuf: ?[]u8 = null,
    /// The borrowed view of this event.
    event: WatchEvent,

    /// Copies `path`/`oldPath` into allocator-owned memory and builds the
    /// borrowed view that points at them.
    pub fn init(
        allocator: Allocator,
        path: []const u8,
        oldPath: ?[]const u8,
        kind: WatchEventKind,
        strategy: ReloadStrategy,
        isDirectory: bool,
        timestampMs: i64,
    ) !OwnedWatchEvent {
        const pathBuf = try allocator.dupe(u8, path);
        errdefer allocator.free(pathBuf);
        const oldPathBuf: ?[]u8 = if (oldPath) |op| try allocator.dupe(u8, op) else null;
        return .{
            .pathBuf = pathBuf,
            .oldPathBuf = oldPathBuf,
            .event = .{
                .path = pathBuf,
                .oldPath = oldPathBuf,
                .kind = kind,
                .strategy = strategy,
                .isDirectory = isDirectory,
                .timestampMs = timestampMs,
            },
        };
    }

    /// Releases the owned buffers.
    pub fn deinit(self: *OwnedWatchEvent, allocator: Allocator) void {
        allocator.free(self.pathBuf);
        if (self.oldPathBuf) |op| {
            allocator.free(op);
        }
        self.* = undefined;
    }

    /// The borrowed view of this event.
    pub fn asView(self: *const OwnedWatchEvent) WatchEvent {
        return self.event;
    }
};

/// What kind of reload pipeline a path belongs to. Structural analysis
/// applies to template/html/structured kinds only; everything else reloads
/// directly without syntax parsing.
pub const FileKind = enum {
    /// Template file.
    template,
    /// HTML file.
    html,
    /// Stylesheet file.
    stylesheet,
    /// Script file.
    script,
    /// Image file.
    image,
    /// Configuration file.
    config,
    /// Source file.
    source,
    /// Other asset file.
    asset,
    /// Ignored file.
    ignored,
    /// Classifies a path into a file kind.
    pub fn classify(path: []const u8) FileKind {
        if (std.mem.endsWith(u8, path, ".html") or std.mem.endsWith(u8, path, ".htm")) {
            return if (isTemplatePath(path)) .template else .html;
        }
        if (std.mem.endsWith(u8, path, ".css")) return .stylesheet;
        if (std.mem.endsWith(u8, path, ".js") or std.mem.endsWith(u8, path, ".ts")) return .script;
        if (std.mem.endsWith(u8, path, ".png") or std.mem.endsWith(u8, path, ".jpg") or
            std.mem.endsWith(u8, path, ".jpeg") or std.mem.endsWith(u8, path, ".gif") or
            std.mem.endsWith(u8, path, ".svg") or std.mem.endsWith(u8, path, ".webp") or
            std.mem.endsWith(u8, path, ".ico") or std.mem.endsWith(u8, path, ".woff") or
            std.mem.endsWith(u8, path, ".woff2") or std.mem.endsWith(u8, path, ".ttf")) return .image;
        if (std.mem.endsWith(u8, path, ".json") or std.mem.endsWith(u8, path, ".toml") or
            std.mem.endsWith(u8, path, ".yaml") or std.mem.endsWith(u8, path, ".yml") or
            std.mem.endsWith(u8, path, ".env") or std.mem.endsWith(u8, path, ".conf") or
            std.mem.endsWith(u8, path, ".xml")) return .config;
        if (std.mem.endsWith(u8, path, ".zig")) return .source;
        if (std.mem.endsWith(u8, path, ".md")) return .asset;
        return .asset;
    }
    fn isTemplatePath(path: []const u8) bool {
        return std.mem.indexOf(u8, path, "template") != null or
            std.mem.indexOf(u8, path, "views") != null;
    }
    /// Reports whether this file kind triggers a structure reload.
    pub fn wantsStructure(self: FileKind) bool {
        return switch (self) {
            .template, .html, .config => true,
            else => false,
        };
    }
};

/// Editor/swap artifacts from atomic saves that must never become events.
pub fn isEditorTempFile(path: []const u8) bool {
    const base = std.Io.Dir.path.basename(path);
    if (std.mem.startsWith(u8, base, ".#") or std.mem.startsWith(u8, base, "#")) return true;
    if (std.mem.endsWith(u8, base, "~") or std.mem.endsWith(u8, base, ".tmp") or std.mem.endsWith(u8, base, ".swp")) return true;
    return false;
}

/// Save-storm coalescing: repeated events for the same path within the
/// debounce window collapse into one logical change. A kind transition
/// (e.g. modified -> deleted) always passes through.
pub const Coalescer = struct {
    /// Window in milliseconds. Defaults to `50`.
    windowMs: i64 = 50,
    /// Last in milliseconds. Defaults to `0`.
    lastMs: i64 = 0,
    lastKind: WatchEventKind = .modified,
    lastPath: [512]u8 = undefined,
    /// Last path length. Defaults to `0`.
    lastPathLen: usize = 0,

    /// Reports whether a coalesced event should be emitted at `nowMs`.
    pub fn shouldEmit(self: *Coalescer, nowMs: i64, path: []const u8, kind: WatchEventKind) bool {
        if (self.windowMs > 0 and (nowMs - self.lastMs) < self.windowMs) {
            if (kind == self.lastKind and
                self.lastPathLen == path.len and
                std.mem.eql(u8, self.lastPath[0..self.lastPathLen], path))
            {
                return false;
            }
        }
        self.lastMs = nowMs;
        self.lastKind = kind;
        const copyLen = @min(path.len, self.lastPath.len);
        @memcpy(self.lastPath[0..copyLen], path[0..copyLen]);
        self.lastPathLen = copyLen;
        return true;
    }
};

/// Rejects paths escaping the configured root: absolute paths, drive or
/// UNC prefixes, and `..` components. Watch roots are relative; anything
/// else is untrusted filesystem-event data.
pub fn isPathInsideRoot(root: []const u8, path: []const u8) bool {
    if (path.len == 0) return false;
    if (path[0] == '/' or path[0] == '\\') return false;
    if (path.len >= 2 and path[1] == ':') return false;
    if (path.len >= 2 and path[0] == '\\' and path[1] == '\\') return false;
    var it = std.mem.splitAny(u8, path, "/\\");
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, "..")) return false;
    }
    _ = root;
    return true;
}

test "event classification covers template, asset, config, source" {
    try std.testing.expectEqual(FileKind.template, FileKind.classify("templates/index.html"));
    try std.testing.expectEqual(FileKind.html, FileKind.classify("public/about.html"));
    try std.testing.expectEqual(FileKind.stylesheet, FileKind.classify("a/b.css"));
    try std.testing.expectEqual(FileKind.config, FileKind.classify("config.json"));
    try std.testing.expectEqual(FileKind.source, FileKind.classify("src/main.zig"));
    try std.testing.expectEqual(FileKind.image, FileKind.classify("img/x.png"));
    try std.testing.expect(FileKind.classify("templates/a.html").wantsStructure());
    try std.testing.expect(!FileKind.classify("a.css").wantsStructure());
}

test "coalescer collapses save storms but passes kind transitions" {
    var c = Coalescer{ .windowMs = 10_000 };
    try std.testing.expect(c.shouldEmit(1000, "a.html", .modified));
    try std.testing.expect(!c.shouldEmit(1001, "a.html", .modified));
    try std.testing.expect(c.shouldEmit(1002, "a.html", .deleted));
    try std.testing.expect(c.shouldEmit(1003, "b.html", .modified));
}

test "path validation rejects escapes" {
    try std.testing.expect(isPathInsideRoot("templates", "index.html"));
    try std.testing.expect(isPathInsideRoot("templates", "sub/a.html"));
    try std.testing.expect(!isPathInsideRoot("templates", "../secret.txt"));
    try std.testing.expect(!isPathInsideRoot("templates", "/etc/passwd"));
    try std.testing.expect(!isPathInsideRoot("templates", "C:\\win\\x"));
}
