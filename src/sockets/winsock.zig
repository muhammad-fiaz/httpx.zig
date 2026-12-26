//! One-shot Winsock process startup (Windows only; no-op elsewhere).
//!
//! Winsock must be initialized once per process before any socket call.
//! This foundational primitive lives in `common/` so both `common.IoContext`
//! and the socket layer can initialize Winsock without importing each other.
//!
//! Scalar (non-networked) targets compile the no-op branch only.

const builtin = @import("builtin");
const sync = @import("../common/sync.zig");

const windowsImpl = if (builtin.os.tag == .windows) struct {
    const WSAData = extern struct {
        version: u16,
        highVersion: u16,
        description: [257]u8,
        systemStatus: [129]u8,
        /// Maximum sockets.
        maxSockets: u16,
        /// Maximum UDP dg.
        maxUdpDg: u16,
        vendorInfo: ?*anyopaque,
    };

    extern "ws2_32" fn WSAStartup(wVersionRequired: u16, lpWSAData: *WSAData) callconv(.winapi) i32;

    var once: sync.Once = .{};

    fn doStartup() void {
        var data: WSAData = undefined;
        _ = WSAStartup(0x0202, &data);
    }

    fn run() void {
        once.call(doStartup);
    }
} else struct {
    fn run() void {}
};

/// Initializes Winsock on Windows (no-op elsewhere). Safe to call repeatedly
/// and from racing threads: callers block until startup completes.
pub fn startup() void {
    windowsImpl.run();
}

test "winsock startup is idempotent" {
    startup();
    startup();
}
