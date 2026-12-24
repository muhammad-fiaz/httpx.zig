//! Shared HTTP/1.0 and HTTP/1.1 machinery (RFC 9110/9112).
//!
//! This module owns parsing primitives, serialization, framing, and shared
//! semantics. Version-specific policy (HTTP/1.0 vs HTTP/1.1 persistence,
//! Host requirement, chunked restrictions) lives in `../http10` and
//! `../http11`, which build on these exports.

/// HTTP/1 head parsing, framing decisions, and chunked decoding.
pub const parser = @import("parser.zig");
/// Errors reported while parsing HTTP/1 messages.
pub const ParseError = parser.ParseError;
/// Parser limits and validation options.
pub const Options = parser.Options;
/// Parsed request or response head.
pub const HeadResult = parser.HeadResult;
/// Single parsed header field.
pub const Field = parser.Field;
/// Body framing mode for an HTTP/1 message.
pub const Framing = parser.Framing;
/// Result of a message body framing decision.
pub const FramingDecision = parser.FramingDecision;
/// Inputs used to decide message framing.
pub const FramingContext = parser.FramingContext;
/// Incremental decoder for chunked transfer coding.
pub const ChunkedDecoder = parser.ChunkedDecoder;
/// Options for `ChunkedDecoder`.
pub const ChunkedDecoderOptions = parser.ChunkedDecoderOptions;
/// Default maximum size of an HTTP/1 message head in bytes.
pub const DEFAULT_MAX_HEADER_BYTES = parser.DEFAULT_MAX_HEADER_BYTES;
/// Default maximum decoded body size in bytes.
pub const DEFAULT_MAX_BODY_BYTES = parser.DEFAULT_MAX_BODY_BYTES;
/// Default maximum number of header fields per message.
pub const DEFAULT_MAX_HEADERS = parser.DEFAULT_MAX_HEADERS;

/// HTTP/1 request and response serialization.
pub const writer = @import("writer.zig");
/// Errors reported while serializing HTTP/1 messages.
pub const WriteError = writer.Error;
/// Single header name/value pair for serialization.
pub const Header = writer.Header;
/// Trailers written after a chunked body.
pub const TrailerField = writer.TrailerField;
/// Options for serializing an HTTP/1 request.
pub const RequestOptions = writer.RequestOptions;
/// Options for serializing an HTTP/1 response.
pub const ResponseOptions = writer.ResponseOptions;

/// Cross-version HTTP/1 semantics and protocol limits.
pub const semantics = @import("semantics.zig");
/// HTTP/1 version policy enumeration.
pub const Version = semantics.Version;
/// Shared HTTP/1 size and header limits.
pub const Limits = semantics.Limits;
/// Form of the request target in an HTTP/1 request line.
pub const TargetForm = semantics.TargetForm;

test {
    _ = parser;
    _ = writer;
    _ = semantics;
}
