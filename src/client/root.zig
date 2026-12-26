//! Client-side subsystems: HTTP, pooling, cookies, caching, downloads, FTP.
//!
//! Each client feature is a direct namespace under `httpx.client`:
//! `http`, `ftp`, `cache`, `cookies`, `downloads`, and `pool`.

/// HTTP client owner, request engine, and public request/response types.
pub const http = @import("http/root.zig");
/// FTP and FTPS client, plus the high-level FTP file downloader.
pub const ftp = @import("ftp.zig");
/// HTTP response cache implementing RFC 9111 semantics.
pub const cache = @import("cache.zig");
/// Cookie types and RFC 6265 cookie jar.
pub const cookies = @import("cookies.zig");
/// Generic streaming HTTP downloads, updates, and verification.
pub const downloads = @import("downloads.zig");
/// Outbound HTTP connection pool.
pub const pool = @import("pool.zig");

test {
    _ = http;
    _ = ftp;
    _ = cache;
    _ = cookies;
    _ = downloads;
    _ = pool;
}
