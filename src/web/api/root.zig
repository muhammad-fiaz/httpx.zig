//! API development layer: typed REST controllers, OpenAPI document
//! generation, and the GraphQL parser, schema, and HTTP server.
//!
//! The API layer consumes the HTTP application router and shared HTTP
//! primitives; it is independent of the site and content-serving modules.

/// Typed REST routing and JSON APIs.
pub const rest = @import("rest.zig");
/// OpenAPI 3.1 document generation.
pub const openapi = @import("openapi.zig");
/// GraphQL AST, parser, schema, and HTTP execution server.
pub const graphql = @import("graphql/root.zig");

/// JSON schema type used by REST handlers.
pub const JsonSchema = rest.JsonSchema;

test {
    _ = rest;
    _ = openapi;
    _ = graphql;
}
