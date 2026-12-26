//! HTTP application layer: routing, authentication, middleware, multipart,
//! and Server-Sent Events.
//!
//! These modules build directly on the shared HTTP primitives in
//! `common/http` and the HTTP/1, HTTP/2, and HTTP/3 protocol engines. They
//! do not depend on the API or site layers.

/// HTTP authentication helpers: Basic, Bearer, and Digest schemes.
pub const auth = @import("auth/root.zig");
/// Built-in request middleware: CORS, security headers, recovery, logging,
/// CSRF protection, and rate limiting.
pub const middleware = @import("middleware/root.zig");
/// Multipart encoding, parsing, streaming, and file-save helpers.
pub const multipart = @import("multipart/root.zig");
/// Route table, patterns, metadata, and typed route registration.
pub const router = @import("router/root.zig");
/// Server-Sent Events parsing and event writing.
pub const sse = @import("sse/root.zig");

/// Application router that dispatches requests to registered handlers.
pub const Router = router.Router;
/// Mutable request context passed to middleware and route handlers.
pub const Context = router.Context;
/// Server-side HTTP response returned by handlers.
pub const Response = router.Response;

test {
    _ = auth;
    _ = middleware;
    _ = multipart;
    _ = router;
    _ = sse;
}
