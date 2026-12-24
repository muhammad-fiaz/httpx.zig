//! Native filesystem watcher: platform backends, coalescing events,
//! dependency graph, and browser reload script.

pub const backend = @import("backend.zig");
pub const dependency = @import("dependency.zig");
pub const events = @import("events.zig");
pub const linux = @import("backends/linux.zig");
pub const macos = @import("backends/macos.zig");
pub const reload = @import("reload.zig");
pub const windows = @import("backends/windows.zig");

pub const Watcher = backend.Watcher;
pub const ReloadStrategy = backend.ReloadStrategy;
pub const WatchEvent = backend.WatchEvent;
pub const WatchEventKind = backend.WatchEventKind;
pub const BackendMode = backend.BackendMode;
pub const BackendKind = backend.BackendKind;
pub const BackendCapabilities = backend.BackendCapabilities;
pub const WatcherStatus = backend.WatcherStatus;
pub const DependencyGraph = dependency.DependencyGraph;

test {
    _ = backend;
    _ = dependency;
    _ = events;
    _ = reload;
}
