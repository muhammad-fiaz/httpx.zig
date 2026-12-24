//! Platform signal backends, selected at compile time.
//!
//! Only the matching target backend is instantiated; unsupported targets use
//! the explicit no-op backend that fails `init` loudly.

const builtin = @import("builtin");

pub const types = @import("types.zig");
/// Windows console signal backend on Windows, or an empty struct elsewhere.
pub const windows = if (builtin.os.tag == .windows) @import("windows.zig") else struct {};
/// POSIX signal backend on supported targets, or an empty struct elsewhere.
pub const posix = switch (builtin.os.tag) {
    .linux, .macos, .freebsd, .netbsd, .openbsd, .dragonfly => @import("posix.zig"),
    else => struct {},
};
pub const unsupported = @import("unsupported.zig");

test {
    _ = unsupported;
}
