//! HTTP server public API: server engine, configuration entry points, and
//! public server types.

const serverImpl = @import("core.zig");
const encodingImpl = @import("encoding.zig");

/// HTTP server type.
pub const Server = serverImpl.Server;
/// HTTP server configuration.
pub const Config = serverImpl.Config;
/// Initializes an HTTP server.
pub const init = serverImpl.init;
/// Process signal manager used by the HTTP server.
pub const signals = serverImpl.signals;
/// Signal event kind.
pub const SignalEvent = serverImpl.SignalEvent;
/// Signal callback type.
pub const SignalCallback = serverImpl.SignalCallback;
/// HTTP protocol version served by the server.
pub const HttpVersion = serverImpl.HttpVersion;
/// Strategy for obtaining a listening port.
pub const PortStrategy = serverImpl.PortStrategy;
/// Request observer callback type.
pub const RequestObserver = serverImpl.RequestObserver;
/// Stream connection type passed to takeover handlers.
pub const StreamConn = serverImpl.StreamConn;
/// Maximum bytes buffered for an HTTP request head.
pub const maxHeadBytes = serverImpl.maxHeadBytes;

test {
    _ = serverImpl;
    _ = encodingImpl;
}
