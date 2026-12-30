//! File-based website serving: one mount for pages, assets and templates.
//!
//! A `Host` discovers page files (a filesystem directory in development, or
//! an explicit embedded-file manifest in production), builds a deterministic
//! route table, and registers it on the existing `Router`: HTML pages render
//! through the shared template engine, every other asset flows through the
//! existing static/SPA pipeline (which already prefers embedded bytes).
//! Normally mount last, after explicit API routes; exact file routes outscore
//! static wildcards by router priority.
//!
//! ```zig
//! var site = try httpx.Host.init(allocator, io, .{ .filesystem = "dist" });
//! defer site.deinit();
//! try site.mount(&server); // register pages + static layer
//! ```
//!
//! Ownership: `init` receives allocator and IO once. `mount` borrows the
//! server (Host must outlive serving; deinit after `server.stop()`).
//! `urlFor`/`staticUrl` return caller-owned slices.

const std = @import("std");
const Allocator = std.mem.Allocator;
const routerMod = @import("../http/router/root.zig");
const routesMod = @import("routes.zig");
const Context = routerMod.Context;
const Response = routerMod.Response;
const uri = @import("../../common/http/root.zig").uri;
const parseMod = @import("../../common/root.zig").parse;
const assetsMod = @import("assets.zig");
const templatesMod = @import("templates/root.zig");
const staticFiles = @import("static.zig");
const spa = @import("spa.zig");
const reload = @import("../../watcher/root.zig").reload;
const z = @import("zigantic");

pub const TrailingSlash = routerMod.TrailingSlash;

const SiteConfigBase = z.objectOf(.{
    .filesystem = z.optional(z.string(.{ .min = 1 })),
    .embedded = z.optional(z.array(assetsMod.EmbeddedFileSchema, .{})),
    .base = z.withDefault(z.string(.{ .min = 1, .prefix = "/" }), "/"),
    .urls = z.withDefault(z.enumType(routesMod.UrlStyle, .{}), .both),
    .trailing = z.withDefault(z.enumType(TrailingSlash, .{}), .serveBoth),
    .indexBase = z.withDefault(z.string(.{ .min = 1 }), "index"),
    .spaFallback = z.optional(z.string(.{ .min = 1 })),
    .watch = z.withDefault(z.boolean(.{}), true),
    .reload = z.withDefault(z.boolean(.{}), true),
    .templates = z.withDefault(templatesMod.ConfigSchema, .{}),
    .templateDir = z.optional(z.string(.{ .min = 1 })),
}, .{});

fn hasExactlyOneSource(cfg: SiteConfigBase.Value) bool {
    return (cfg.filesystem == null) != (cfg.embedded == null);
}

/// Validation schema for `SiteConfig`.
pub const SiteConfigSchema = z.refine(SiteConfigBase, .{
    .check = hasExactlyOneSource,
    .message = "exactly one of filesystem or embedded must be set",
});
/// Validated static site configuration.
pub const SiteConfig = SiteConfigSchema.Value;

/// Nav entry record.
pub const NavEntry = struct {
    name: []const u8,
    url: []const u8,
};

const Target = struct {
    site: *Host,
    route: *const routesMod.FileRoute,
};

/// Static site host with indexed file routes.
pub const Host = struct {
    allocator: Allocator,
    io: std.Io,
    config: SiteConfig,
    base: []u8,
    embedded: bool,
    /// Host root directory (filesystem mode) or "" (embedded). The template
    /// engine created at mount time serves templates relative to it.
    root: []u8,
    table: routesMod.BuildResult,
    /// File route targets.
    targets: std.ArrayList(Target),
    /// Navigation metadata.
    nav: std.ArrayList(NavEntry),
    ssePath: []u8,
    mounted: bool = false,

    /// Discovers files from the configured source, registers embedded
    /// manifests and builds the route table. The template engine is created
    /// at `mount` time with the server allocator, so the server owns and
    /// destroys it. Exactly one of `.filesystem` / `.embedded` must be set.
    pub fn init(allocator: Allocator, io: std.Io, config: SiteConfig) !Host {
        var scratch: [4096]u8 = undefined;
        const issue = z.checkFirst(SiteConfigSchema, config, &scratch, .{}) catch
            return error.InvalidFilePath;
        if (issue != null) return error.InvalidFilePath;
        const embedded = config.embedded != null;

        var root: []u8 = undefined;
        if (config.filesystem) |r| {
            root = try allocator.dupe(u8, r);
        } else {
            root = try allocator.dupe(u8, "");
        }
        errdefer allocator.free(root);

        var files: std.ArrayList([]const u8) = .empty;
        defer {
            for (files.items) |f| allocator.free(f);
            files.deinit(allocator);
        }
        if (config.filesystem) |r| {
            try discoverFiles(allocator, io, r, &files);
        } else if (config.embedded) |manifest| {
            try assetsMod.registerEmbeddedDir(allocator, manifest);
            for (manifest) |f| try files.append(allocator, try allocator.dupe(u8, f.path));
        }
        if (config.templateDir) |td| {
            var kept: std.ArrayList([]const u8) = .empty;
            defer kept.deinit(allocator);
            for (files.items) |f| {
                if (isReservedPath(f, td)) {
                    allocator.free(f);
                } else {
                    try kept.append(allocator, f);
                }
            }
            files.clearRetainingCapacity();
            try files.appendSlice(allocator, kept.items);
        }

        var table = try routesMod.buildRoutes(allocator, files.items, .{
            .base = config.base,
            .urls = config.urls,
            .indexBase = config.indexBase,
        });
        errdefer table.deinit(allocator);

        var trimmedEnd = config.base.len;
        while (trimmedEnd > 1 and config.base[trimmedEnd - 1] == '/') trimmedEnd -= 1;

        var self = Host{
            .allocator = allocator,
            .io = io,
            .config = config,
            .base = try allocator.dupe(u8, config.base[0..trimmedEnd]),
            .embedded = embedded,
            .root = root,
            .table = table,
            .targets = .empty,
            .nav = .empty,
            .ssePath = try allocator.dupe(u8, "/__httpx_liveReload"),
        };
        errdefer {
            allocator.free(self.base);
            allocator.free(self.root);
            allocator.free(self.ssePath);
            self.targets.deinit(allocator);
            self.nav.deinit(allocator);
        }
        try self.buildNav();
        return self;
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *Host) void {
        self.targets.deinit(self.allocator);
        for (self.nav.items) |e| {
            self.allocator.free(e.name);
            self.allocator.free(e.url);
        }
        self.allocator.free(self.ssePath);
        self.allocator.free(self.root);
        self.nav.deinit(self.allocator);
        self.table.deinit(self.allocator);
        self.allocator.free(self.base);
    }

    /// Returns the file routes registered by the host.
    pub fn routes(self: *const Host) []const routesMod.FileRoute {
        return self.table.routes;
    }

    /// Returns route collisions detected while indexing routes.
    pub fn collisions(self: *const Host) []const routesMod.Collision {
        return self.table.collisions;
    }

    /// Registers file routes plus the static/SPA asset layer on `server`.
    /// Call after API routes, before `server.run()`. Creates the template
    /// engine with the server allocator, so the server owns and destroys
    /// it. A preconfigured server engine is adopted when its directory
    /// already equals the site root; otherwise mounting fails loudly
    /// instead of silently rendering from the wrong tree. Duplicate route
    /// shapes also fail loudly.
    pub fn mount(self: *Host, server: anytype) !void {
        // The loader validates its directory as non-empty. Embedded
        // templates resolve from the asset registry before filesystem
        // lookup, so use a harmless relative prefix in that mode.
        const templateRoot = if (self.embedded) "." else self.root;
        // Server.init already wires router.templateEngine when it creates
        // the engine itself; a Host-created engine is unwound below.
        var created: ?*templatesMod.Engine = null;
        errdefer if (created) |e| {
            server.templateEngine = null;
            server.router.templateEngine = null;
            e.deinit();
            server.allocator.destroy(e);
        };
        if (server.templateEngine) |existing| {
            if (!std.mem.eql(u8, existing.config.directory, templateRoot)) return error.TemplateEngineAlreadyConfigured;
        } else {
            var engineCfg = self.config.templates;
            engineCfg.directory = templateRoot;
            const engine = try server.allocator.create(templatesMod.Engine);
            errdefer server.allocator.destroy(engine);
            // Engine.init either fully succeeds or leaves nothing to deinit.
            engine.* = try templatesMod.Engine.init(server.allocator, server.io, engineCfg);
            server.templateEngine = engine;
            server.router.templateEngine = engine;
            created = engine;
        }

        // Sync the reload endpoint path before any handler can capture it.
        self.allocator.free(self.ssePath);
        self.ssePath = try self.allocator.dupe(u8, server.cfg.liveReload.path);

        // Atomicity: pre-check every pattern (file routes plus the asset
        // layer's two patterns) before registering anything.
        const assetP1 = try staticMountPattern(self.allocator, self.base, false);
        defer self.allocator.free(assetP1);
        const assetP2 = try staticMountPattern(self.allocator, self.base, true);
        defer self.allocator.free(assetP2);
        try self.checkPattern(server, assetP1);
        try self.checkPattern(server, assetP2);
        for (self.table.routes) |*r| {
            try self.checkPattern(server, r.route);
            if (r.extRoute) |e| try self.checkPattern(server, e);
            for (r.aliases) |a| try self.checkPattern(server, a);
        }

        var registered: std.ArrayList([]const u8) = .empty;
        defer registered.deinit(self.allocator);
        errdefer {
            // Best-effort unwind so a failed mount leaves no partial routes.
            for (registered.items) |p| _ = server.router.remove(.GET, p);
            self.targets.clearRetainingCapacity();
        }

        const embeddedOnly = self.embedded;
        // The asset layer always needs a non-empty root string; in embedded
        // mode it is only a lookup prefix since `filesystem = false`.
        // A site root page replaces the asset layer's bare mount route so
        // `/` renders through templates; the wildcard and SPA fallback stay
        // for everything else.
        var hasRoot = false;
        for (self.table.routes) |r| {
            if (std.mem.eql(u8, r.route, self.base)) {
                hasRoot = true;
                break;
            }
        }
        const assetRoot = if (self.rootDir().len == 0) "." else self.rootDir();
        if (self.config.spaFallback) |fb| {
            try spa.register(&server.router, .{
                .root = assetRoot,
                .fallback = fb,
                .mount = self.base,
                .filesystem = !embeddedOnly,
            });
        } else {
            try staticFiles.register(&server.router, .{
                .root = assetRoot,
                .mount = self.base,
                .liveReload = self.config.reload and !embeddedOnly,
                .reloadSsePath = self.ssePath,
                .filesystem = !embeddedOnly,
            });
        }
        try registered.append(self.allocator, assetP1);
        try registered.append(self.allocator, assetP2);
        if (hasRoot) _ = server.router.remove(.GET, self.base);

        for (self.table.routes) |*r| {
            const target = try self.targets.addOne(self.allocator);
            target.* = .{ .site = self, .route = r };
            try server.router.get(r.route, servePage, .{ .userData = target });
            try registered.append(self.allocator, r.route);
            if (r.extRoute) |e| {
                try server.router.get(e, servePage, .{ .userData = target });
                try registered.append(self.allocator, e);
            }
            for (r.aliases) |a| {
                try server.router.get(a, servePage, .{ .userData = target });
                try registered.append(self.allocator, a);
            }
        }

        if (!embeddedOnly) {
            if (self.config.watch) {
                server.cfg.liveReload.watch = true;
                server.cfg.liveReload.watchDir = self.rootDir();
                server.sitePtr = self;
                server.siteReloadFn = SiteReloader(@TypeOf(server.*)).reload;
            }
            if (self.config.reload) server.cfg.liveReload.enabled = true;
        }
        self.mounted = true;
    }

    /// Refreshes filesystem routes dynamically during development.
    /// Safely builds a replacement route snapshot and updates the router.
    /// If file discovery or table building fails, existing routes remain untouched.
    pub fn refresh(self: *Host, server: anytype) !void {
        if (self.embedded) return;

        var files: std.ArrayList([]const u8) = .empty;
        defer {
            for (files.items) |f| self.allocator.free(f);
            files.deinit(self.allocator);
        }
        try discoverFiles(self.allocator, self.io, self.root, &files);

        if (self.config.templateDir) |td| {
            var kept: std.ArrayList([]const u8) = .empty;
            defer kept.deinit(self.allocator);
            for (files.items) |f| {
                if (isReservedPath(f, td)) {
                    self.allocator.free(f);
                } else {
                    try kept.append(self.allocator, f);
                }
            }
            files.clearRetainingCapacity();
            try files.appendSlice(self.allocator, kept.items);
        }

        var newTable = try routesMod.buildRoutes(self.allocator, files.items, .{
            .base = self.config.base,
            .urls = self.config.urls,
            .indexBase = self.config.indexBase,
        });
        errdefer newTable.deinit(self.allocator);

        // Pre-check new routes against server router (excluding old routes owned by this Host)
        for (newTable.routes) |*r| {
            var isOwnOld = false;
            for (self.table.routes) |oldR| {
                if (std.mem.eql(u8, oldR.route, r.route)) {
                    isOwnOld = true;
                    break;
                }
            }
            if (!isOwnOld and server.router.hasConflict(.GET, r.route)) {
                return error.DuplicateRoute;
            }
        }

        // Unregister old page routes from router
        for (self.table.routes) |r| {
            _ = server.router.remove(.GET, r.route);
            if (r.extRoute) |e| _ = server.router.remove(.GET, e);
            for (r.aliases) |a| _ = server.router.remove(.GET, a);
        }

        // Swap tables atomically
        self.table.deinit(self.allocator);
        self.table = newTable;

        // Rebuild targets and register new routes
        self.targets.clearRetainingCapacity();
        for (self.table.routes) |*r| {
            const target = try self.targets.addOne(self.allocator);
            target.* = .{ .site = self, .route = r };
            try server.router.get(r.route, servePage, .{ .userData = target });
            if (r.extRoute) |e| {
                try server.router.get(e, servePage, .{ .userData = target });
            }
            for (r.aliases) |a| {
                try server.router.get(a, servePage, .{ .userData = target });
            }
        }

        // Rebuild navigation model
        for (self.nav.items) |e| {
            self.allocator.free(e.name);
            self.allocator.free(e.url);
        }
        self.nav.clearRetainingCapacity();
        try self.buildNav();
    }

    /// Mirrors staticFiles mount pattern construction (`/` + `/*path`).
    fn staticMountPattern(allocator: Allocator, base: []const u8, wildcard: bool) ![]u8 {
        if (std.mem.eql(u8, base, "/")) {
            if (wildcard) return allocator.dupe(u8, "/*path");
            return allocator.dupe(u8, "/");
        }
        if (wildcard) return std.fmt.allocPrint(allocator, "{s}/*path", .{base});
        return allocator.dupe(u8, base);
    }

    fn checkPattern(self: *Host, server: anytype, pattern: []const u8) !void {
        _ = self;
        if (server.router.hasConflict(.GET, pattern)) return error.DuplicateRoute;
    }

    fn rootDir(self: *const Host) []const u8 {
        return self.root;
    }

    fn buildNav(self: *Host) !void {
        for (self.table.routes) |r| {
            const url = try self.canonicalUrl(r.route, r.isIndex);
            errdefer self.allocator.free(url);
            const name = try self.allocator.dupe(u8, r.name);
            errdefer self.allocator.free(name);
            try self.nav.append(self.allocator, .{ .name = name, .url = url });
        }
    }

    fn canonicalUrl(self: *Host, route: []const u8, isIndex: bool) ![]u8 {
        _ = isIndex;
        if (self.config.trailing == .redirectSlash and !std.mem.eql(u8, route, "/")) {
            return std.fmt.allocPrint(self.allocator, "{s}/", .{route});
        }
        return self.allocator.dupe(u8, route);
    }

    /// Resolves a named route, substituting `{param}`/` *rest` values and
    /// appending an optional query struct. Caller owns the result.
    pub fn urlFor(self: *Host, name: []const u8, params: anytype, query: anytype) ![]u8 {
        const entry = for (self.table.routes) |*r| {
            if (std.mem.eql(u8, r.name, name)) break r;
        } else return error.UnknownRoute;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        const pattern = entry.route;
        var i: usize = 0;
        while (i < pattern.len) {
            if (pattern[i] == '{') {
                const end = std.mem.indexOfScalarPos(u8, pattern, i, '}') orelse return error.MissingRouteParam;
                const pname = pattern[i + 1 .. end];
                const value = try paramValue(self.allocator, params, pname);
                defer self.allocator.free(value);
                try out.appendSlice(self.allocator, value);
                i = end + 1;
            } else if (pattern[i] == '*' and (i == 0 or pattern[i - 1] == '/')) {
                const pname = pattern[i + 1 ..];
                const value = try paramValue(self.allocator, params, pname);
                defer self.allocator.free(value);
                try out.appendSlice(self.allocator, value);
                i = pattern.len;
            } else {
                try out.append(self.allocator, pattern[i]);
                i += 1;
            }
        }
        try appendQuery(self.allocator, &out, query);
        return out.toOwnedSlice(self.allocator);
    }

    /// Base-prefixed URL for a static asset path. Caller owns the result.
    pub fn staticUrl(self: *Host, path: []const u8) ![]u8 {
        var p = path;
        while (p.len > 0 and p[0] == '/') p = p[1..];
        if (uri.hasPathTraversal(p)) return error.InvalidFilePath;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(self.allocator);
        if (!std.mem.eql(u8, self.base, "/")) try out.appendSlice(self.allocator, self.base);
        var it = std.mem.splitScalar(u8, p, '/');
        while (it.next()) |seg| {
            if (seg.len == 0) continue;
            try out.append(self.allocator, '/');
            var buf: [1024]u8 = undefined;
            if (seg.len * 3 <= buf.len) {
                try out.appendSlice(self.allocator, try uri.percentEncode(&buf, seg));
            } else {
                const big = try self.allocator.alloc(u8, seg.len * 3);
                defer self.allocator.free(big);
                try out.appendSlice(self.allocator, try uri.percentEncode(big, seg));
            }
        }
        if (out.items.len == 0) try out.append(self.allocator, '/');
        return out.toOwnedSlice(self.allocator);
    }
};

fn SiteReloader(comptime Server: type) type {
    return struct {
        fn reload(sitePtr: ?*anyopaque, s: *Server) anyerror!void {
            if (sitePtr) |sp| {
                const siteInstance: *Host = @ptrCast(@alignCast(sp));
                try siteInstance.refresh(s);
            }
        }
    };
}

fn paramValue(allocator: Allocator, params: anytype, name: []const u8) ![]u8 {
    const P = @TypeOf(params);
    if (@typeInfo(P) != .@"struct") return error.MissingRouteParam;
    const paramsInfo = @typeInfo(P).@"struct";
    inline for (paramsInfo.field_names) |fname| {
        if (std.mem.eql(u8, fname, name)) {
            return encodeParamValue(allocator, @field(params, fname));
        }
    }
    return error.MissingRouteParam;
}

/// Percent-encodes one parameter value (strings, string literals, integers,
/// floats, booleans, enums, and optionals thereof).
fn encodeParamValue(allocator: Allocator, v: anytype) ![]u8 {
    const T = @TypeOf(v);
    switch (@typeInfo(T)) {
        .pointer => |p| {
            switch (p.size) {
                .slice => {
                    if (p.child != u8) return error.MissingRouteParam;
                    return encodeOwned(allocator, v);
                },
                .one => {
                    const ai = @typeInfo(p.child);
                    if (ai != .array or ai.array.child != u8) return error.MissingRouteParam;
                    return encodeOwned(allocator, v.*[0..]);
                },
                else => return error.MissingRouteParam,
            }
        },
        .array => |a| {
            if (a.child != u8) return error.MissingRouteParam;
            return encodeOwned(allocator, &v);
        },
        .int, .comptime_int => {
            var buf: [32]u8 = undefined;
            return encodeOwned(allocator, try std.fmt.bufPrint(&buf, "{d}", .{v}));
        },
        .float, .comptime_float => {
            var buf: [64]u8 = undefined;
            return encodeOwned(allocator, try std.fmt.bufPrint(&buf, "{d}", .{v}));
        },
        .bool => return encodeOwned(allocator, if (v) "true" else "false"),
        .optional => {
            if (v) |inner| return encodeParamValue(allocator, inner);
            return error.MissingRouteParam;
        },
        .enum_literal => return encodeOwned(allocator, @tagName(v)),
        else => return error.MissingRouteParam,
    }
}

fn encodeOwned(allocator: Allocator, s: []const u8) ![]u8 {
    return parseMod.percentEncodeAlloc(allocator, s);
}

fn appendQuery(allocator: Allocator, out: *std.ArrayList(u8), query: anytype) !void {
    const Q = @TypeOf(query);
    if (Q == @TypeOf(null)) return;
    const info = @typeInfo(Q);
    if (info != .@"struct") return error.MissingRouteParam;
    var first = true;
    const queryInfo = info.@"struct";
    inline for (queryInfo.field_names) |fname| {
        const v = @field(query, fname);
        if (@TypeOf(v) == @TypeOf(null)) continue;
        const encK = try encodeOwned(allocator, fname);
        defer allocator.free(encK);
        const encV = try encodeParamValue(allocator, v);
        defer allocator.free(encV);
        try out.append(allocator, if (first) '?' else '&');
        first = false;
        try out.appendSlice(allocator, encK);
        try out.append(allocator, '=');
        try out.appendSlice(allocator, encV);
    }
}

/// Shared file-route handler: trailing-slash policy, then template render
/// with the site navigation model as page data.
fn servePage(ctx: *Context) anyerror!Response {
    const t: *Target = @ptrCast(@alignCast(ctx.userData.?));
    const site = t.site;
    const rawFull = ctx.path;
    const raw = if (std.mem.indexOfAny(u8, rawFull, "?#")) |end| rawFull[0..end] else rawFull;
    const query = if (ctx.query.len > 0) ctx.query else blk: {
        const q = std.mem.indexOfScalar(u8, rawFull, '?') orelse break :blk "";
        const rest = rawFull[q + 1 ..];
        break :blk if (std.mem.indexOfScalar(u8, rest, '#')) |end| rest[0..end] else rest;
    };
    const canonical = t.route.route;

    switch (site.config.trailing) {
        .serveBoth => {},
        .redirectSlash => {
            if (!std.mem.eql(u8, canonical, "/") and !std.mem.endsWith(u8, raw, "/")) {
                if (!safeRedirectPath(raw)) return .{ .status = 400, .body = @constCast("bad request") };
                const loc = if (query.len > 0)
                    try std.fmt.allocPrint(ctx.allocator, "{s}/?{s}", .{ raw, query })
                else
                    try std.fmt.allocPrint(ctx.allocator, "{s}/", .{raw});
                return ctx.redirect(loc, 301);
            }
        },
        .redirectNoSlash => {
            if (!std.mem.eql(u8, raw, "/") and std.mem.endsWith(u8, raw, "/")) {
                if (!safeRedirectPath(raw)) return .{ .status = 400, .body = @constCast("bad request") };
                const trimmedRaw = try allocatorTrimSlash(ctx.allocator, raw);
                const loc = if (query.len > 0)
                    try std.fmt.allocPrint(ctx.allocator, "{s}?{s}", .{ trimmedRaw, query })
                else
                    trimmedRaw;
                return ctx.redirect(loc, 301);
            }
        },
        .strict => {
            if (!std.mem.eql(u8, raw, canonical) and
                !(std.mem.eql(u8, canonical, "/") and std.mem.eql(u8, raw, "/")))
            {
                return .{ .status = 404, .body = @constCast("not found") };
            }
        },
    }

    // Render through the server template engine wired at mount time, so
    // file pages, engine cache, and invalidation stay canonical.
    var resp = try ctx.render(t.route.file, .{
        .site = .{ .pages = site.nav.items },
    });
    if (ctx.method == .HEAD) resp.body = @constCast("");
    if (site.config.reload and ctx.method != .HEAD) {
        resp.body = try reload.inject(ctx.allocator, resp.body, site.ssePath);
    }
    return resp;
}

fn safeRedirectPath(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    if (path.len > 1 and path[1] == '/') return false;
    for (path) |c| {
        if (c == '\\' or c < 0x20 or c == 0x7f) return false;
    }
    return true;
}

fn allocatorTrimSlash(allocator: Allocator, raw: []const u8) ![]u8 {
    var end = raw.len;
    while (end > 1 and raw[end - 1] == '/') end -= 1;
    return allocator.dupe(u8, raw[0..end]);
}

/// True when a logical path lives under the reserved template subtree.
fn isReservedPath(path: []const u8, templateDir: ?[]const u8) bool {
    const td = templateDir orelse return false;
    if (std.mem.eql(u8, path, td)) return true;
    if (path.len > td.len and std.mem.startsWith(u8, path, td) and path[td.len] == '/') return true;
    return false;
}

/// Recursively discovers regular files under `root`, returning sorted
/// `/`-separated paths relative to it. Caller owns every string.
fn discoverFiles(allocator: Allocator, io: std.Io, root: []const u8, out: *std.ArrayList([]const u8)) !void {
    const cwd: std.Io.Dir = .cwd();
    var dir = cwd.openDir(io, root, .{ .iterate = true }) catch return error.FileNotFound;
    defer dir.close(io);
    var walker = try dir.walk(allocator);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        var p = try allocator.dupe(u8, entry.path);
        errdefer allocator.free(p);
        for (p, 0..) |_, i| {
            if (p[i] == '\\') p[i] = '/';
        }
        try out.append(allocator, p);
    }
    std.mem.sort([]const u8, out.items, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);
}

test "site: navigation url building with encoding" {
    // page_allocator: the embedded manifest registers into the process
    // global registry, which outlives any single test on purpose.
    const allocator = std.heap.page_allocator;
    var site = try Host.init(allocator, std.Io.Threaded.global_single_threaded.io(), .{
        .embedded = &.{
            .{ .path = "index.html", .content = "<h1>home</h1>" },
            .{ .path = "users/[id].html", .content = "<h1>user</h1>" },
            .{ .path = "blog/[...path].html", .content = "<h1>post</h1>" },
        },
        .base = "/navtest",
        .urls = .clean,
    });
    defer site.deinit();

    const home = try site.urlFor("home", .{}, null);
    defer allocator.free(home);
    try std.testing.expectEqualStrings("/navtest", home);

    const user = try site.urlFor("users.{id}", .{ .id = "a b/c?" }, null);
    defer allocator.free(user);
    try std.testing.expectEqualStrings("/navtest/users/a%20b%2Fc%3F", user);

    const post = try site.urlFor("blog.*path", .{ .path = "a/b" }, .{ .page = 2, .tag = "a&b" });
    defer allocator.free(post);
    try std.testing.expectEqualStrings("/navtest/blog/a%2Fb?page=2&tag=a%26b", post);

    try std.testing.expectError(error.UnknownRoute, site.urlFor("nope", .{}, null));
    try std.testing.expectError(error.MissingRouteParam, site.urlFor("users.{id}", .{}, null));

    const css = try site.staticUrl("assets/app.css");
    defer allocator.free(css);
    try std.testing.expectEqualStrings("/navtest/assets/app.css", css);
    try std.testing.expectError(error.InvalidFilePath, site.staticUrl("../secret"));
}

// File-based route table (asset tree paths -> router patterns).
