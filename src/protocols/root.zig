//! Wire protocols: HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3, QUIC, TLS.
//!
//! Each protocol family is an independent module with its own root. Shared
//! statistics/framing primitives live in `common`, and the HTTP/1 version
//! policies share one engine under `http1`.

pub const common = @import("common/root.zig");
pub const http1 = @import("http1/root.zig");
pub const http2 = @import("http2/root.zig");
pub const http3 = @import("http3/root.zig");
pub const quic = @import("quic/root.zig");
pub const tls = @import("tls/root.zig");
pub const websocket = @import("websocket/root.zig");

pub const http10 = http1.http10;
pub const http11 = http1.http11;

test {
    _ = common;
    _ = http1;
    _ = http2;
    _ = http3;
    _ = quic;
    _ = tls;
    _ = websocket;
}
