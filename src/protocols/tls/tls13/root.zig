//! Native TLS 1.3 (RFC 8446) implementation: handshake, record layer, engine,
//! session tickets/resumption, client, and server.

pub const client = @import("client.zig");
pub const engine = @import("engine.zig");
pub const handshake = @import("handshake.zig");
pub const record = @import("record.zig");
pub const server = @import("server.zig");
pub const session = @import("session.zig");

/// Wire protocol version constant for TLS 1.3.
pub const wireVersion: u16 = 0x0304;

/// Whether this module provides a complete native TLS 1.3 implementation.
pub const isNativeSupported: bool = true;

test {
    _ = client;
    _ = server;
    _ = session;
}
