//! Central I/O ownership for httpx.
//!
//! One `std.Io.Threaded` instance lives for the lifetime of an owning client
//! or server and is shared by sockets, listeners, TLS, and protocol I/O.
//! Callers store `IoContext` in their top-level struct and pass `ctx.io` to
//! internal operations.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

/// Owns a `std.Io.Threaded` instance and the `std.Io` handle derived from it.
/// On WASM (single-threaded), threaded I/O is unavailable; consumers must
/// provide their own `std.Io`.
pub const IoContext = if (builtin.cpu.arch == .wasm32) struct {
    io: std.Io,
    allocator: Allocator,

    pub fn init(_: Allocator) !@This() {
        return error.Unsupported;
    }

    pub fn deinit(_: *@This()) void {}
} else struct {
    /// I/O handle passed to sockets, files, and protocols.
    io: std.Io,
    /// Heap-allocated threaded I/O driver.
    threaded: *std.Io.Threaded,
    /// Allocator owning the threaded driver.
    allocator: Allocator,

    /// Allocates and starts a threaded I/O context using `allocator`.
    pub fn init(allocator: Allocator) !IoContext {
        const threaded = try allocator.create(std.Io.Threaded);
        errdefer allocator.destroy(threaded);
        threaded.* = .init(allocator, .{});
        return .{ .io = threaded.io(), .threaded = threaded, .allocator = allocator };
    }

    /// Stops the threaded driver and frees its allocation.
    pub fn deinit(self: *IoContext) void {
        self.threaded.deinit();
        self.allocator.destroy(self.threaded);
    }
};

test "IoContext lifecycle" {
    if (builtin.cpu.arch == .wasm32) return;
    const a = std.testing.allocator;
    var ctx = try IoContext.init(a);
    defer ctx.deinit();
    _ = ctx.io;
}
