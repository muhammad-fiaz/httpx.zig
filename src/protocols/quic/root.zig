//! QUIC transport module (RFC 9000/9001/9002): packets, frames, crypto,
//! streams, recovery, connection and endpoint transport.
//!
//! QUIC is independent of HTTP; HTTP/3 layers on top of it. Internal modules
//! are exposed as namespaces for tests and higher layers.

/// ACK range tracking across packet number spaces.
pub const ackTracker = @import("ack.zig");
/// QUIC congestion control (NewReno and CUBIC).
pub const congestion = @import("congestion.zig");
/// QUIC connection state, streams, and packet processing.
pub const connection = @import("connection.zig");
/// Connection ID generation, parsing, and sequence tracking.
pub const connectionId = @import("connid.zig");
/// QUIC key derivation, packet keys, and nonce construction.
pub const crypto = @import("crypto.zig");
/// QUIC frame codec and typed frame definitions.
pub const frames = @import("frames.zig");
/// Client and server TLS 1.3 handshake driver for QUIC.
pub const handshake = @import("handshake.zig");
/// Loss detection, PTO computation, and retransmission tracking.
pub const lossRecovery = @import("loss.zig");
/// QUIC packet header parsing and serialization.
pub const packet = @import("packet.zig");
/// AEAD packet protection and header protection.
pub const packetProtection = @import("protection.zig");
/// Network path validation and migration state.
pub const path = @import("path.zig");
/// QUIC stream state machine and flow control.
pub const stream = @import("stream.zig");
/// UDP endpoint transport, event pump, and datagram routing.
pub const transport = @import("transport.zig");
/// Transport parameter encoding and decoding.
pub const transportParameters = @import("params.zig");
/// QUIC variable-length integer codec.
pub const varint = @import("varint.zig");

/// Complete QUIC connection state machine.
pub const Connection = connection.Connection;
/// UDP endpoint that owns QUIC connections.
pub const Endpoint = transport.Endpoint;
/// Event pump driving endpoint I/O and timers.
pub const Pump = transport.Pump;
/// TLS 1.3 handshake driver used by QUIC connections.
pub const Handshake = handshake.Handshake;
/// QUIC stream state and buffering.
pub const Stream = stream.Stream;

test {
    _ = ackTracker;
    _ = congestion;
    _ = connection;
    _ = connectionId;
    _ = crypto;
    _ = frames;
    _ = handshake;
    _ = lossRecovery;
    _ = packet;
    _ = packetProtection;
    _ = path;
    _ = stream;
    _ = transport;
    _ = transportParameters;
    _ = varint;
}
