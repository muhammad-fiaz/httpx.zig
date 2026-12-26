//! Shared HTTP primitives used by every client, server, and protocol engine.
//!
//! Single authoritative implementations for methods, statuses, versions,
//! headers, URIs, body sources, and content negotiation. Higher layers import
//! this module (or `common/root.zig`) instead of re-implementing HTTP rules.

/// HTTP method parsing and canonical method names.
pub const method = @import("method.zig");
/// HTTP request method enumeration.
pub const Method = method.Method;

/// HTTP status code enumeration and classification helpers.
pub const status = @import("status.zig");
/// HTTP response status code.
pub const Status = status.Status;
/// Standard reason phrase for a status code.
pub const reasonPhrase = status.reasonPhrase;

/// HTTP protocol version types and capability queries.
pub const version = @import("version.zig");
/// HTTP protocol version (`HTTP/1.0`, `HTTP/1.1`, `HTTP/2`, or `HTTP/3`).
pub const HttpVersion = version.HttpVersion;
/// Feature set supported by an HTTP version.
pub const Capabilities = version.Capabilities;
/// Reports whether a version supports a given capability.
pub const supports = version.supports;
/// Returns the highest supported HTTP version for a peer offer.
pub const bestAvailable = version.bestAvailable;
/// Selects an HTTP version from client and server preferences.
pub const negotiate = version.negotiate;

/// HTTP header names, parsing, and mutable header collections.
pub const headers = @import("headers.zig");
/// Canonical well-known header names.
pub const names = headers.names;
/// Schema describing a single header name/value pair.
pub const HeaderSchema = headers.HeaderSchema;
/// A single owned or borrowed header name/value pair.
pub const Header = headers.Header;
/// Ordered collection of HTTP headers.
pub const Headers = headers.Headers;
/// Finds the first value for a header name, ignoring case.
pub const findValue = headers.findValue;

/// URI parsing, query handling, and percent encoding.
pub const uri = @import("uri.zig");
/// Parsed URI with borrowed component slices.
pub const Uri = uri.Uri;
/// Iterator over `key=value` query string pairs.
pub const QueryIterator = uri.QueryIterator;
/// Parses a URI into its components.
pub const parseUri = uri.parse;
/// Looks up the first value for a query key.
pub const lookupQuery = uri.lookupQuery;
/// Decodes percent-encoded bytes.
pub const percentDecode = uri.percentDecode;
/// Percent-encodes bytes for use in a URI component.
pub const percentEncode = uri.percentEncode;
/// Reports whether a path contains traversal segments.
pub const hasPathTraversal = uri.hasPathTraversal;

/// Streaming request and response body sources.
pub const bodySource = @import("body.zig");
/// Type-erased streaming body source.
pub const BodySource = bodySource.BodySource;
/// Body source backed by a contiguous byte slice.
pub const SliceReader = bodySource.SliceReader;
/// Body source backed by a callback that fills caller buffers.
pub const CallbackReader = bodySource.CallbackReader;

/// `Accept` header parsing and content negotiation.
pub const contentNegotiation = @import("negotiate.zig");
/// Tests whether an `Accept` header accepts a media type.
pub const accepts = contentNegotiation.accepts;

test {
    _ = method;
    _ = status;
    _ = version;
    _ = headers;
    _ = uri;
    _ = bodySource;
    _ = contentNegotiation;
}
