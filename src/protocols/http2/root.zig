//! HTTP/2 protocol module (RFC 9113): framing, HPACK, streams, connections.
//!
//! Independent of HTTP/1 and HTTP/3. `transport.zig` is the client transport;
//! `connection.zig` owns the session state machine.

/// Frame types, header codec and frame serialization (RFC 9113 section 4).
pub const frame = @import("frame.zig");
/// HPACK header compression (RFC 7541): static/dynamic tables and codecs.
pub const hpack = @import("hpack.zig");
/// Per-stream state, flow-control windows and stream error codes.
pub const stream = @import("stream.zig");
/// Connection state machine: settings, streams, flow control and frame I/O.
pub const connection = @import("connection.zig");
/// Blocking client transport built on the HTTP/2 connection state machine.
pub const transport = @import("transport.zig");

/// Client-side HTTP/2 session (`connection.Session`).
pub const Session = connection.Session;
/// A single HTTP/2 stream (`stream.Stream`).
pub const Stream = stream.Stream;
/// HTTP/2 error code carried in RST_STREAM and GOAWAY frames.
pub const ErrorCode = stream.ErrorCode;
/// A decoded HTTP/2 frame with its type-specific payload.
pub const Frame = frame.Frame;
/// The fixed 9-byte HTTP/2 frame header.
pub const FrameHeader = frame.FrameHeader;
/// Blocking HTTP/2 client (`transport.Client`).
pub const Client = transport.Client;

test {
    _ = frame;
    _ = hpack;
    _ = stream;
    _ = connection;
    _ = transport;
}
