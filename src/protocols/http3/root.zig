//! HTTP/3 protocol module (RFC 9114): frames, QPACK, streams, connections.
//!
//! Independent of HTTP/2 and HTTP/1; runs over QUIC. QPACK is its own header
//! codec (distinct from HPACK).

/// HTTP/3 frame types and payload encoding (RFC 9114 section 7).
pub const frame = @import("frame.zig");
/// QPACK header compression (RFC 9204): static/dynamic tables and codecs.
pub const qpack = @import("qpack.zig");
/// HTTP/3 stream-layer state and per-stream flow accounting.
pub const stream = @import("stream.zig");
/// Connection state machine: control/request streams, settings and frames.
pub const connection = @import("connection.zig");
/// Client transport that runs HTTP/3 over a QUIC endpoint.
pub const transport = @import("transport.zig");

/// The frame header: frame type and payload length as QUIC varints.
pub const FrameHeader = frame.FrameHeader;
/// A frame whose payload has been located within the receive buffer.
pub const ParsedFrame = frame.ParsedFrame;
/// HTTP/3 connection state machine (`connection.Connection`).
pub const Connection = connection.Connection;
/// State for one request stream, including its response metadata.
pub const RequestStream = connection.RequestStream;
/// HTTP/3 settings exchanged in a SETTINGS frame.
pub const Settings = connection.Settings;
/// HTTP/3 stream wrapper (`stream.Stream`).
pub const Stream = stream.Stream;
/// Blocking HTTP/3 client (`transport.Client`).
pub const Client = transport.Client;

test {
    _ = frame;
    _ = qpack;
    _ = stream;
    _ = connection;
    _ = transport;
}
