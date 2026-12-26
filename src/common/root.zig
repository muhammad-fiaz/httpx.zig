//! Foundational primitives shared internally across httpx.zig.
//!
//! Contains errors, version metadata, clocks, synchronization, I/O ownership,
//! streams, filesystem helpers, parsing, and shared HTTP primitives. Higher
//! layers never feed dependencies back into this module.

/// Library-wide error taxonomy and `Error` set.
pub const errors = @import("errors.zig");

/// The common error set returned by most httpx operations.
pub const Error = errors.Error;

/// Library identity metadata and defaults.
pub const version = @import("version.zig");

/// Default identity values used for generated docs and client headers.
pub const versionInfo = version.defaultInfo;

/// Wall-clock and monotonic time helpers.
pub const clock = @import("clock.zig");

/// Shared I/O context ownership.
pub const io = @import("io.zig");

/// Owns the `std.Io.Threaded` instance shared by a client or server.
pub const IoContext = io.IoContext;

/// Adapts a byte-oriented reader into a `Stream`.
pub const stream = @import("stream.zig");

/// Buffered stream abstraction used by protocol codecs.
pub const Stream = stream.Stream;

/// Synchronization primitives that work on every supported target.
pub const sync = @import("sync.zig");

/// Filesystem helpers built on `std.Io` and `std.fs`.
pub const fs = @import("fs.zig");

/// Zero-copy parsing helpers for HTTP framing and header values.
pub const parse = @import("parse.zig");

/// HTTP protocol types: methods, statuses, headers, URIs, bodies, and versions.
pub const http = @import("http/root.zig");

test {
    _ = errors;
    _ = version;
    _ = clock;
    _ = io;
    _ = stream;
    _ = sync;
    _ = fs;
    _ = parse;
    _ = http;
}
