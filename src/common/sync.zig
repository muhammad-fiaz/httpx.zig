//! Shared synchronization primitives for Zig 0.17 thread and I/O code.
//!
//! Provides a spinlock, a counting semaphore that waits through the I/O
//! backend, and a one-shot initialization gate used by worker and
//! connection pools.

const std = @import("std");
const builtin = @import("builtin");

/// Blocking spinlock built on `std.atomic.Mutex` (tryLock/unlock).
pub const Spinlock = struct {
    /// Underlying atomic mutex; initialized to `.unlocked`.
    inner: std.atomic.Mutex = .unlocked,

    /// Returns an unlocked spinlock. The value may be copied but must then be
    /// treated as one logical lock: copy before first use only.
    pub fn init() Spinlock {
        return .{};
    }

    /// Acquires the lock, spinning with `std.atomic.spinLoopHint` until it is
    /// free. Busy-waits, so hold it only for short critical sections.
    pub fn lock(self: *Spinlock) void {
        while (!self.inner.tryLock()) {
            std.atomic.spinLoopHint();
        }
    }

    /// Releases a lock held by the calling thread.
    pub fn unlock(self: *Spinlock) void {
        self.inner.unlock();
    }
};

/// Counting semaphore backed by Zig 0.17's futex-capable `std.Io.Semaphore`.
/// Blocking waits suspend the kernel thread rather than polling. The I/O
/// context is borrowed and must outlive the semaphore's users.
/// On WASM (single-threaded), this is a no-op since there is no concurrency.
pub const Semaphore = if (builtin.cpu.arch == .wasm32) struct {
    io: std.Io,
    permits: u32,

    pub fn init(io: std.Io, initial: u32) @This() {
        return .{ .io = io, .permits = initial };
    }

    pub fn post(self: *@This()) void {
        self.permits += 1;
    }

    pub fn wait(self: *@This()) void {
        if (self.permits > 0) self.permits -= 1;
    }

    pub fn tryWait(self: *@This()) bool {
        if (self.permits == 0) return false;
        self.permits -= 1;
        return true;
    }
} else struct {
    /// Borrowed I/O context used for blocking waits and wakeups. Must outlive
    /// every user of this semaphore.
    io: std.Io,
    /// Standard-library semaphore state; `permits` holds the current count.
    inner: std.Io.Semaphore,

    /// Creates a semaphore with `initial` available permits. Never allocates
    /// and never fails; the value is usable immediately.
    pub fn init(io: std.Io, initial: u32) @This() {
        return .{ .io = io, .inner = .{ .permits = initial } };
    }

    /// Increments the permit count and wakes one waiting thread.
    pub fn post(self: *@This()) void {
        self.inner.post(self.io);
    }

    /// Blocks until a permit is available, then consumes it. Not cancellable;
    /// the caller cannot abort the wait.
    pub fn wait(self: *@This()) void {
        self.inner.waitUncancelable(self.io);
    }

    /// Consumes a permit without blocking. Returns `false` when the count is
    /// zero.
    pub fn tryWait(self: *@This()) bool {
        if (!self.inner.mutex.tryLock()) return false;
        defer self.inner.mutex.unlock(self.io);
        if (self.inner.permits == 0) return false;
        self.inner.permits -= 1;
        if (self.inner.permits > 0) self.inner.cond.signal(self.io);
        return true;
    }
};

/// One-shot initialization gate for running a void function exactly once.
///
/// Uses a spinlock plus a two-state atomic; the blocked path is only taken
/// in the cold one-shot case.
pub const Once = struct {
    /// Lifecycle state: `0` idle, `1` running, or `2` done.
    state: std.atomic.Value(u8) = .init(0),
    /// Serializes the first caller so the wrapped function runs once.
    mu: Spinlock = .{},

    /// Returns a gate that has not yet run its function.
    pub fn init() Once {
        return .{};
    }

    /// Runs `f` on the first call and does nothing on later calls.
    ///
    /// Concurrent callers block on an internal spinlock until the first
    /// runner finishes, then observe the done state.
    pub fn call(self: *Once, comptime f: fn () void) void {
        // Fast path: already done.
        if (self.state.load(.acquire) == 2) return;

        self.mu.lock();
        defer self.mu.unlock();
        switch (self.state.load(.monotonic)) {
            2 => return,
            1 => unreachable, // we hold the lock; cannot be another runner
            else => {},
        }
        self.state.store(1, .monotonic);
        f();
        self.state.store(2, .release);
    }

    /// Reports whether the wrapped function has completed.
    pub fn isDone(self: *const Once) bool {
        return self.state.load(.acquire) == 2;
    }
};

test "spinlock basic" {
    var s = Spinlock.init();
    s.lock();
    s.unlock();
    s.lock();
    s.unlock();
}

test "semaphore post/wait" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var s = Semaphore.init(io, 0);
    try std.testing.expect(!s.tryWait());
    s.post();
    try std.testing.expect(s.tryWait());
    try std.testing.expect(!s.tryWait());
}

test "semaphore initial count" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var s = Semaphore.init(io, 3);
    s.wait();
    s.wait();
    s.wait();
    // Drained; further wait would block — verify via tryWait instead.
    try std.testing.expect(!s.tryWait());
}

test "once runs exactly once" {
    const Counter = struct {
        var runs: std.atomic.Value(u32) = .init(0);
        fn bump() void {
            _ = runs.fetchAdd(1, .monotonic);
        }
    };
    var o = Once.init();
    o.call(Counter.bump);
    o.call(Counter.bump);
    o.call(Counter.bump);
    try std.testing.expectEqual(@as(u32, 1), Counter.runs.load(.monotonic));
    try std.testing.expect(o.isDone());
}
