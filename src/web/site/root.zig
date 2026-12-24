//! Site and content-serving layer: file-based site hosts, route discovery,
//! static files, SPA fallback, documentation UIs, templates, and assets.

/// File-based site host and route discovery.
pub const host = @import("host.zig");
/// Site filesystem and URL-style route discovery.
pub const routes = @import("routes.zig");
/// Static file serving with range, ETag, and content negotiation.
pub const static = @import("static.zig");
/// Single-page application fallback serving.
pub const spa = @import("spa.zig");
/// Built-in offline API documentation UIs.
pub const docs = @import("docs.zig");
/// Native template engine, parser, renderer, loader, and cache.
pub const templates = @import("templates/root.zig");
/// Embedded asset store and vendored documentation-UI assets.
pub const assets = @import("assets.zig");

/// File-based site host.
pub const Host = host.Host;
/// Configuration for a file-based site host.
pub const SiteConfig = host.SiteConfig;
/// Schema describing a site host configuration.
pub const SiteConfigSchema = host.SiteConfigSchema;
/// Trailing slash handling policy for site routes.
pub const TrailingSlash = host.TrailingSlash;
/// Builds site routes from a discovered file list.
pub const buildRoutes = routes.buildRoutes;
/// URL style generated for discovered files.
pub const UrlStyle = routes.UrlStyle;

test {
    _ = host;
    _ = routes;
    _ = static;
    _ = spa;
    _ = docs;
    _ = templates;
    _ = assets;
}
