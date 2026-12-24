//! RFC 6455 WebSocket subsystem: handshake, framing, permessage-deflate,
//! client, server, sessions, and authentication helpers.

pub const auth = @import("auth.zig");
pub const client = @import("client.zig");
pub const deflate = @import("deflate.zig");
pub const frame = @import("frame.zig");
pub const handshake = @import("handshake.zig");
pub const reconnect = @import("reconnect.zig");
pub const server = @import("server.zig");
pub const session = @import("session.zig");

pub const Client = client.Client;
pub const ReconnectingClient = reconnect.ReconnectingClient;
pub const ReconnectConfig = reconnect.ReconnectConfig;
pub const Session = session.Session;
pub const Message = session.Message;
pub const CloseInfo = session.CloseInfo;
pub const Opcode = session.Opcode;
pub const connect = client.connect;
pub const accept = server.accept;
pub const computeAccept = handshake.computeAccept;

test {
    _ = auth;
    _ = client;
    _ = deflate;
    _ = frame;
    _ = handshake;
    _ = reconnect;
    _ = server;
    _ = session;
}
