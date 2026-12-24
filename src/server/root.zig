//! Server-side subsystems: HTTP server engine and FTP server.
//!
//! Each feature is a direct namespace under `httpx.server`: `http` owns the
//! accept loop, protocol dispatch, routing, TLS/HTTP2/3 integration, and
//! lifecycle; `ftp` owns FTP/FTPS sessions.

/// HTTP server module.
pub const http = @import("http/root.zig");
/// FTP/FTPS server module.
pub const ftp = @import("ftp.zig");

test {
    _ = http;
    _ = ftp;
}
