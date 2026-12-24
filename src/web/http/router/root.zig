//! HTTP router subsystem: route table, patterns, metadata, and typed REST
//! declaration validation.

/// Route table, dispatch, groups, mounts, and middleware chaining.
pub const router = @import("core.zig");
/// Route pattern compilation and parameter matching.
pub const routePattern = @import("pattern.zig");
/// Route metadata used for OpenAPI and REST discovery.
pub const routeMetadata = @import("metadata.zig");

/// Application router that dispatches HTTP requests to registered handlers.
pub const Router = router.Router;
/// Mutable request context passed through middleware and handlers.
pub const Context = router.Context;
/// Server-side HTTP response returned by handlers.
pub const Response = router.Response;
/// Handler return value: a response or a typed response body.
pub const Result = router.Result;
/// Single response header name/value pair.
pub const Header = router.Header;
/// Request handler function signature.
pub const HandlerFn = router.HandlerFn;
/// Middleware continuation function signature.
pub const NextFn = router.NextFn;
/// Middleware function signature.
pub const MiddlewareFn = router.MiddlewareFn;
/// Transport abstraction passed to connection takeover handlers.
pub const UpgradeTransport = router.UpgradeTransport;
/// Handler invoked for a protocol upgrade request.
pub const UpgradeHandler = router.UpgradeHandler;
/// Registered upgrade target for a route.
pub const Upgrade = router.Upgrade;
/// Per-route registration options.
pub const RouteOptions = router.RouteOptions;
/// Error type returned by route registration and dispatch helpers.
pub const RouteError = router.RouteError;
/// Declarative route description used by REST and OpenAPI helpers.
pub const RouteDecl = router.RouteDecl;
/// Trailing slash handling policy for route matching.
pub const TrailingSlash = router.TrailingSlash;
/// Error handler function signature.
pub const ErrorHandlerFn = router.ErrorHandlerFn;
/// Options applied when creating a route group.
pub const GroupOptions = router.GroupOptions;
/// Options applied when mounting a sub-router.
pub const MountOptions = router.MountOptions;
/// Router configuration applied at initialization.
pub const RouterConfig = router.RouterConfig;
/// Scoped group of routes sharing a prefix and middleware.
pub const Group = router.Group;

test {
    _ = router;
    _ = routePattern;
    _ = routeMetadata;
}
