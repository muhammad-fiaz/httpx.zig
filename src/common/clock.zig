//! Wall-clock and monotonic time utilities.
//!
//! Time sources come from `std.Io.Clock` and are used for timestamping,
//! timeout calculations, and connection-lifetime tracking.

const std = @import("std");
const builtin = @import("builtin");

/// Wall-clock milliseconds since the Unix epoch.
pub fn millisNow(io: std.Io) i64 {
    return std.Io.Clock.Timestamp.now(io, .real).raw.toMilliseconds();
}

/// Monotonic milliseconds from the `awake` clock for elapsed measurements.
pub fn monotonicMillis(io: std.Io) i64 {
    return std.Io.Clock.Timestamp.now(io, .awake).raw.toMilliseconds();
}

/// Monotonic nanoseconds from the `awake` clock for elapsed measurements.
pub fn monotonicNanos(io: std.Io) i64 {
    return @intCast(std.Io.Clock.Timestamp.now(io, .awake).raw.nanoseconds);
}

/// Sleeps for `ms` milliseconds; out-of-range durations are ignored.
///
/// Sleep errors are discarded because standard `Io` backends do not report
/// recoverable cancellation here.
pub fn sleepMillis(io: std.Io, ms: u64) void {
    const duration = std.Io.Duration.fromMilliseconds(std.math.cast(i64, ms) orelse return);
    std.Io.sleep(io, duration, .awake) catch {};
}

test "millisNow plausible" {
    if (builtin.cpu.arch == .wasm32) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    const now = millisNow(io);
    // Sometime after 2024-01-01 and before year 2100.
    try std.testing.expect(now > 1_704_067_200_000);
    try std.testing.expect(now < 4_102_444_800_000);
}

test "monotonicMillis is linked and never goes backwards" {
    // Exercise the monotonic clock from a test so the selected clock path
    // stays compiled on every target.
    if (builtin.cpu.arch == .wasm32) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    const first = monotonicMillis(io);
    try std.testing.expect(first > 0);
    sleepMillis(io, 2);
    const second = monotonicMillis(io);
    try std.testing.expect(second >= first);
}
