//! HTTP/1.0 protocol module (RFC 1945 / RFC 9112 §2.3).
//!
//! Implements the HTTP/1.0 version policy on top of the shared HTTP/1 engine:
//! no mandatory Host, non-persistent default connections, and no chunked
//! transfer coding. Consumers needing both versions use `../root.zig`.

/// HTTP/1.0 head parser enforcing HTTP/1.0 policy.
pub const parser = @import("parser.zig");
/// HTTP/1.0 request and response serializer.
pub const writer = @import("writer.zig");

/// Errors reported while parsing HTTP/1.0 messages.
pub const ParseError = parser.ParseError;
/// Parser limits and validation options.
pub const Options = parser.Options;
/// Parsed HTTP/1.0 request or response head.
pub const HeadResult = parser.HeadResult;
/// Result of an HTTP/1.0 body framing decision.
pub const FramingDecision = parser.FramingDecision;
/// Errors reported while serializing HTTP/1.0 messages.
pub const Error = writer.Error;
/// Options for serializing an HTTP/1.0 request.
pub const RequestOptions = writer.RequestOptions;
/// Options for serializing an HTTP/1.0 response.
pub const ResponseOptions = writer.ResponseOptions;

/// HTTP/1.0 does not require a Host header.
pub const requiresHost = parser.requiresHost;
/// HTTP/1.0 does not define chunked transfer coding.
pub const allowsChunked = parser.allowsChunked;
/// HTTP/1.0 connections are non-persistent unless requested.
pub const defaultKeepAlive = parser.defaultKeepAlive;

/// Parses an HTTP/1.0 request head.
pub const parseRequestHead = parser.parseRequestHead;
/// Parses an HTTP/1.0 response head.
pub const parseResponseHead = parser.parseResponseHead;
/// Validates an HTTP/1.0 request head.
pub const validateRequest = parser.validateRequest;
/// Decides HTTP/1.0 message body framing.
pub const decideFraming = parser.decideFraming;
/// Reports whether an HTTP/1.0 connection should stay open.
pub const shouldKeepAlive = parser.shouldKeepAlive;
/// Serializes an HTTP/1.0 request.
pub const buildRequest = writer.buildRequest;
/// Serializes an HTTP/1.0 response.
pub const buildResponse = writer.buildResponse;

test {
    _ = parser;
    _ = writer;
}
