//! In-process metrics registry and immutable snapshots.

pub const registry = @import("registry.zig");
pub const snapshot = @import("snapshot.zig");

pub const MetricsSnapshot = snapshot.MetricsSnapshot;
pub const ServerSnapshot = snapshot.ServerSnapshot;
pub const ClientSnapshot = snapshot.ClientSnapshot;
pub const Registry = registry.Registry;
pub const Counter = registry.Counter;
pub const Gauge = registry.Gauge;
pub const Histogram = registry.Histogram;

test {
    _ = registry;
    _ = snapshot;
}
