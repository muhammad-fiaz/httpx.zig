//! SOCKS4/4a and SOCKS5 client tunneling.
//!
//! Both implementations are independent protocol codecs; they share only
//! address handling and socket I/O imported directly from their owners.

pub const socks4 = @import("v4.zig");
pub const socks5 = @import("v5.zig");

test {
    _ = socks4;
    _ = socks5;
}
