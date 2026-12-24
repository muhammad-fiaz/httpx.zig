//! Concurrency primitives: bounded queue and fixed worker pool.
//!
//! Higher layers (servers, clients, connection pools) reuse these owners
//! instead of spawning ad-hoc threads or implementing their own worker loops.

pub const queue = @import("queue.zig");
pub const workerPool = @import("worker.zig");

pub const BoundedQueue = queue.BoundedQueue;
pub const Pool = workerPool.Pool;
pub const TaskFn = workerPool.TaskFn;
pub const Stats = workerPool.Stats;
pub const SubmitError = workerPool.SubmitError;

test {
    _ = queue;
    _ = workerPool;
}
