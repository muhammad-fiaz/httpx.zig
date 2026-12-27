//! Observability: in-process metrics shared by clients, servers, and other
//! subsystems.

/// Metrics registry, counters, gauges, histograms, and snapshots.
pub const metrics = @import("metrics/root.zig");

/// Structured logging, log records, sinks, and server/client event types.
pub const logging = @import("logging.zig");

/// W3C Trace Context Level 1 (`traceparent`) parser and formatter.
pub const trace = @import("trace.zig");

/// Point-in-time server metrics snapshot.
pub const ServerSnapshot = metrics.ServerSnapshot;
/// Point-in-time client metrics snapshot.
pub const ClientSnapshot = metrics.ClientSnapshot;
/// Metrics registry type.
pub const Metrics = metrics.Registry;

test {
    _ = metrics;
    _ = logging;
    _ = trace;
}
