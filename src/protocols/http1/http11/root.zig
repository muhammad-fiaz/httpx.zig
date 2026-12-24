//! HTTP/1.1 protocol module (RFC 9110/9112).
//!
//! Implements HTTP/1.1 policy on top of the shared HTTP/1 engine: mandatory
//! Host, chunked transfer coding, and persistent-by-default connections.
//! Consumers needing both versions use `../root.zig`.

/// HTTP/1.1 head parser enforcing HTTP/1.1 policy.
pub const parser = @import("parser.zig");
/// HTTP/1.1 request and response serializer.
pub const writer = @import("writer.zig");

/// Errors reported while parsing HTTP/1.1 messages.
pub const ParseError = parser.ParseError;
/// Parser limits and validation options.
pub const Options = parser.Options;
/// Parsed HTTP/1.1 request or response head.
pub const HeadResult = parser.HeadResult;
/// Result of an HTTP/1.1 body framing decision.
pub const FramingDecision = parser.FramingDecision;
/// Errors reported while serializing HTTP/1.1 messages.
pub const Error = writer.Error;
/// Options for serializing an HTTP/1.1 request.
pub const RequestOptions = writer.RequestOptions;
/// Options for serializing an HTTP/1.1 response.
pub const ResponseOptions = writer.ResponseOptions;

/// HTTP/1.1 requires a Host header on requests.
pub const requiresHost = parser.requiresHost;
/// HTTP/1.1 supports chunked transfer coding.
pub const allowsChunked = parser.allowsChunked;
/// HTTP/1.1 connections are persistent by default.
pub const defaultKeepAlive = parser.defaultKeepAlive;

/// Parses an HTTP/1.1 request head.
pub const parseRequestHead = parser.parseRequestHead;
/// Parses an HTTP/1.1 response head.
pub const parseResponseHead = parser.parseResponseHead;
/// Validates an HTTP/1.1 request head.
pub const validateRequest = parser.validateRequest;
/// Decides HTTP/1.1 message body framing.
pub const decideFraming = parser.decideFraming;
/// Reports whether an HTTP/1.1 connection should stay open.
pub const shouldKeepAlive = parser.shouldKeepAlive;
/// Serializes an HTTP/1.1 request.
pub const buildRequest = writer.buildRequest;
/// Serializes an HTTP/1.1 response.
pub const buildResponse = writer.buildResponse;

test {
    _ = parser;
    _ = writer;
}
