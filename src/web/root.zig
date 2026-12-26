//! Web application framework organized into three layers:
//!
//! - `http`: routing, authentication, middleware, multipart, and SSE.
//! - `api`: REST controllers, OpenAPI generation, and GraphQL.
//! - `site`: static/SPA serving, docs UIs, templates, assets, and site hosts.
//!
//! Cross-layer callers use this entry point. Each layer has its own `root.zig`
//! and may be imported directly. Web modules depend on lower layers
//! (`common`, `sockets`, `net`, `protocols`, `observability`, `watcher`) and
//! never on `client` or `server`.

/// HTTP application layer.
pub const http = @import("http/root.zig");
/// API development layer.
pub const api = @import("api/root.zig");
/// Site and content-serving layer.
pub const site = @import("site/root.zig");

/// Application router.
pub const Router = http.Router;
/// Request context passed to handlers.
pub const Context = http.Context;
/// Server-side response returned by handlers.
pub const Response = http.Response;

test {
    _ = http;
    _ = api;
    _ = site;
}
