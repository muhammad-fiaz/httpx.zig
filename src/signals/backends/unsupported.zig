//! Backend for targets without process signals.
//!
//! No fake handlers are installed. `init` fails explicitly so callers can
//! report an unsupported capability instead of silently doing nothing.

const std = @import("std");
const types = @import("types.zig");

pub const supported = false;

/// Always returns `error.SignalsUnsupported`.
pub fn init() !void {
    return error.SignalsUnsupported;
}

/// Releases resources owned by this instance.
pub fn deinit() void {}

/// Wakes a blocked signal-wait loop.
pub fn wake() void {}

/// Waits for the operation to complete.
pub fn wait() void {}

/// Takes the next pending signal event, if any.
pub fn take(_: types.Kind) u32 {
    return 0;
}

comptime {
    _ = std;
}
