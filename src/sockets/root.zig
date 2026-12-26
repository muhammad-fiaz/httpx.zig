//! Low-level operating-system socket integration (TCP, UDP, syscall layer).
//!
//! Higher-level networking and transport modules reuse these primitives
//! instead of calling Winsock/POSIX socket APIs directly.

pub const sys = @import("sys.zig");
pub const tcp = @import("tcp.zig");
pub const udp = @import("udp.zig");
pub const uds = @import("uds.zig");

pub const TcpConnection = tcp.Socket;
pub const TcpListener = tcp.Listener;
pub const UdpSocket = udp.Socket;
pub const UdsSocket = uds.Socket;
pub const UdsListener = uds.Listener;

test {
    _ = sys;
    _ = tcp;
    _ = udp;
    _ = uds;
}
