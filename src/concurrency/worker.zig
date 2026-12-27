//! Production worker pool: fixed threads, bounded queue, graceful drain.
//!
//! Features:
//!   - Fixed or auto-scaled worker thread count.
//!   - Bounded task queue with backpressure (`submit`) and non-blocking submission (`trySubmit`).
//!   - Safe lifecycle state transitions: `init` -> `start` -> `submit` -> `drain` -> `shutdown` -> `join` -> `deinit`.
//!   - Cancellation support: queued cancellation (`cancelQueued`) and cooperative running task cancellation.
//!   - Comprehensive atomic statistics accounting (submitted, completed, failed, cancelled, rejected).
//!   - Thread-safe across multiple concurrent submitters and threads.

const std = @import("std");
const builtin = @import("builtin");
const BoundedQueue = @import("queue.zig").BoundedQueue;
const z = @import("zigantic");

/// Signature of a task function.
///
/// `ctx` is the caller-supplied context (may be `null`).
/// `cancel` is a pointer to a shared boolean that the task may set to
/// request cancellation of the job; it may be `null`, in which case a
/// no-op cancel flag is used.
/// The function returns an error union; a returned error counts as a
/// failed task.
pub const TaskFn = *const fn (ctx: ?*anyopaque, cancel: *std.atomic.Value(bool)) anyerror!void;

/// Zigantic schema for the pool configuration options.
///
/// Defaults: `workers = 0` (auto: CPU count clamped to 1..16),
/// `queueCapacity = 1024`, and `autoStart = true`.
const ConfigSchema = z.objectOf(.{
    .workers = z.withDefault(z.integer(u16, .{}), 0),
    .queueCapacity = z.withDefault(z.positiveInt(u32, .{}), 1024),
    .autoStart = z.withDefault(z.boolean(.{}), true),
}, .{});
/// Configuration for a `Pool`.
///
/// `workers = 0` selects the automatic thread count (CPU count is
/// clamped to 1..16); otherwise that many worker threads are used.
/// `queueCapacity` is the task queue capacity (must be positive).
/// `autoStart = true` (default) starts the pool on the first submit
/// if it has not been started.
pub const Config = ConfigSchema.Value;

/// Atomic per-pool counters, updated by submission and worker paths.
pub const Stats = struct {
    /// Total number of tasks accepted into the task queue.
    submitted: std.atomic.Value(usize) = .init(0),
    /// Total number of tasks whose function returned without error.
    completed: std.atomic.Value(usize) = .init(0),
    /// Total number of tasks whose function returned an error.
    failed: std.atomic.Value(usize) = .init(0),
    /// Total number of tasks cancelled via `cancelQueued` or by a
    /// cancelled queued job.
    cancelled: std.atomic.Value(usize) = .init(0),
    /// Total number of submission attempts rejected (queue full,
    /// queue busy, or task queue closed).
    rejected: std.atomic.Value(usize) = .init(0),

    /// Returns a copy of the current counters as a `Stats` whose atomic
    /// values hold the current counts.
    pub fn snapshot(self: *const Stats) Stats {
        return .{
            .submitted = .init(self.submitted.load(.monotonic)),
            .completed = .init(self.completed.load(.monotonic)),
            .failed = .init(self.failed.load(.monotonic)),
            .cancelled = .init(self.cancelled.load(.monotonic)),
            .rejected = .init(self.rejected.load(.monotonic)),
        };
    }
};

/// Errors returned by `submit` and `trySubmit`.
///
/// - `QueueFull`: the task queue is full (returned by `trySubmit`).
/// - `QueueBusy`: the task queue lock is held by another operation
///   (returned by `trySubmit`).
/// - `ShuttingDown`: the pool is shutting down or the task queue is
///   closed.
/// - `OutOfMemory`: auto-start failed to spawn worker threads.
pub const SubmitError = error{ QueueFull, QueueBusy, ShuttingDown, OutOfMemory };

/// A worker pool: fixed worker threads, a bounded task queue, and
/// lifecycle state transitions `init` -> `start` -> `submit` ->
/// `drain` -> `shutdown` -> `join` -> `deinit`.
pub const Pool = struct {
    /// Allocator used for the task queue buffer and the thread slice.
    allocator: std.mem.Allocator,
    /// I/O context used for blocking waits and wakeups. Borrowed;
    /// it must outlive the pool.
    io: std.Io,
    /// Bounded task queue holding submitted jobs.
    queue: BoundedQueue(Job),
    /// Worker thread handles; the slice length is the configured
    /// base worker count.
    threads: []std.Thread,
    /// On-demand worker threads spawned when `maxWorkers > threads.len` and
    /// all current workers are busy (for example, keep-alive connections).
    extraThreads: std.ArrayList(std.Thread) = .empty,
    /// Maximum total workers (0 disables growth beyond `threads.len`).
    maxWorkers: usize = 0,
    /// Number of workers currently executing a job.
    activeCount: std.atomic.Value(usize) = .init(0),
    /// Atomic counters for submitted, completed, failed, cancelled,
    /// and rejected tasks.
    stats: Stats = .{},
    /// Set by `shutdownDrain`; blocks new submissions with
    /// `error.ShuttingDown`.
    shuttingDown: std.atomic.Value(bool) = .init(false),
    /// Set by `shutdownDrain`; makes the drain one-shot.
    drainMode: std.atomic.Value(bool) = .init(false),
    /// Configuration values used at construction.
    cfg: Config,
    /// Lock guarding the start/join lifecycle state.
    lifecycleMutex: std.Io.Mutex = .init,
    /// Condition used to wake lifecycle waiters when start/join
    /// state changes.
    lifecycleChanged: std.Io.Condition = .init,
    /// True once worker threads have been started.
    started: bool = false,
    /// True while a start is in progress.
    starting: bool = false,
    /// True while a join is in progress.
    joining: bool = false,

    /// A single task submitted to the queue.
    const Job = struct {
        /// Task function invoked by a worker.
        run: TaskFn,
        /// Caller-supplied context, passed to the task function;
        /// may be `null`.
        ctx: ?*anyopaque,
        /// Optional shared cancel flag; when non-null and set, the
        /// worker skips the job.
        cancel: ?*std.atomic.Value(bool),
    };

    /// Initializes a pool with the given configuration.
    ///
    /// Validates `cfg` (returns `error.InvalidConfig` on invalid input),
    /// allocates the task queue with capacity `cfg.queueCapacity`, and
    /// allocates the worker thread slice for `cfg.workers` (`0` selects
    /// the automatic count: CPU count clamped to 1..16).
    /// The queue buffer and thread slice are owned by the pool;
    /// `io` is borrowed. Returns `error.OutOfMemory` when an
    /// allocation fails.
    pub fn init(allocator: std.mem.Allocator, io: std.Io, cfg: Config) !Pool {
        var scratch: [4096]u8 = undefined;
        const issue = z.checkFirst(ConfigSchema, cfg, &scratch, .{}) catch
            return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        const cap: usize = @as(usize, cfg.queueCapacity);
        var n: usize = cfg.workers;
        if (n == 0) {
            n = std.Thread.getCpuCount() catch 4;
            if (n > 16) n = 16;
            if (n < 1) n = 1;
        }
        var queue = try BoundedQueue(Job).init(allocator, io, cap);
        errdefer queue.deinit();
        return .{
            .allocator = allocator,
            .io = io,
            .queue = queue,
            .threads = try allocator.alloc(std.Thread, n),
            .cfg = cfg,
        };
    }

    /// Spawns the pool's worker threads.
    ///
    /// Idempotent: if the pool already started, this is a no-op.
    /// Concurrent calls block until the in-progress start (or join)
    /// finishes.
    /// Returns `error.ShuttingDown` if the pool is shutting down.
    /// If a thread fails to spawn, already-spawned threads are joined,
    /// the task queue is closed, and the spawn error is returned.
    pub fn start(self: *Pool) !void {
        self.lifecycleMutex.lockUncancelable(self.io);
        while (self.starting or self.joining) {
            self.lifecycleChanged.waitUncancelable(self.io, &self.lifecycleMutex);
        }
        if (self.started) {
            self.lifecycleMutex.unlock(self.io);
            return;
        }
        if (self.shuttingDown.load(.acquire)) {
            self.lifecycleMutex.unlock(self.io);
            return error.ShuttingDown;
        }
        self.starting = true;
        self.lifecycleMutex.unlock(self.io);

        for (self.threads, 0..) |*t, i| {
            t.* = std.Thread.spawn(.{}, workerMain, .{ self, @as(u32, @intCast(i)) }) catch |e| {
                // Roll back already-spawned workers cleanly.
                self.shuttingDown.store(true, .release);
                self.queue.close();
                for (self.threads[0..i]) |*prev| prev.join();
                self.lifecycleMutex.lockUncancelable(self.io);
                self.starting = false;
                self.lifecycleChanged.broadcast(self.io);
                self.lifecycleMutex.unlock(self.io);
                return e;
            };
        }

        self.lifecycleMutex.lockUncancelable(self.io);
        self.started = true;
        self.starting = false;
        self.lifecycleChanged.broadcast(self.io);
        self.lifecycleMutex.unlock(self.io);
    }

    /// Releases the pool: drains pending work, joins worker threads,
    /// releases the task queue, and frees the thread slice.
    pub fn deinit(self: *Pool) void {
        self.shutdownDrain();
        self.join();
        self.queue.deinit();
        self.extraThreads.deinit(self.allocator);
        self.allocator.free(self.threads);
    }

    /// Ensures the pool has enough worker threads for `needed` concurrent
    /// tasks, up to `maxWorkers`. Never exceeds `maxWorkers` or spawns after
    /// shutdown. Reserves list capacity before spawning so OOM cannot leak
    /// or panic.
    pub fn tryGrowFor(self: *Pool, needed: usize) void {
        if (comptime builtin.cpu.arch == .wasm32) return;
        if (self.maxWorkers == 0 or self.shuttingDown.load(.acquire)) return;
        self.lifecycleMutex.lockUncancelable(self.io);
        defer self.lifecycleMutex.unlock(self.io);
        if (!self.started or self.joining or self.shuttingDown.load(.acquire)) return;
        const target = @min(needed, self.maxWorkers);
        var current = self.threads.len + self.extraThreads.items.len;
        while (current < target) {
            self.extraThreads.ensureUnusedCapacity(self.allocator, 1) catch return;
            const th = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, workerMain, .{ self, @as(u32, @intCast(current)) }) catch return;
            self.extraThreads.appendAssumeCapacity(th);
            current += 1;
        }
    }

    /// Blocks until all running worker threads exit.
    pub fn join(self: *Pool) void {
        self.lifecycleMutex.lockUncancelable(self.io);
        while (self.starting or self.joining) {
            self.lifecycleChanged.waitUncancelable(self.io, &self.lifecycleMutex);
        }
        if (!self.started) {
            self.lifecycleMutex.unlock(self.io);
            return;
        }
        self.joining = true;
        self.started = false;
        self.lifecycleMutex.unlock(self.io);

        for (self.threads) |*t| t.join();
        for (self.extraThreads.items) |*t| t.join();
        self.extraThreads.clearRetainingCapacity();

        self.lifecycleMutex.lockUncancelable(self.io);
        self.joining = false;
        self.lifecycleChanged.broadcast(self.io);
        self.lifecycleMutex.unlock(self.io);
    }

    /// Submits a task for asynchronous execution. Blocks if the queue is full (applying backpressure).
    pub fn submit(self: *Pool, run: TaskFn, ctx: ?*anyopaque, cancel: ?*std.atomic.Value(bool)) SubmitError!void {
        if (self.shuttingDown.load(.acquire)) return error.ShuttingDown;
        if (self.cfg.autoStart and !self.isStarted()) {
            if (comptime builtin.cpu.arch == .wasm32) return error.OutOfMemory;
            self.start() catch |err| return switch (err) {
                error.ShuttingDown => error.ShuttingDown,
                else => error.OutOfMemory,
            };
        }

        self.queue.push(.{ .run = run, .ctx = ctx, .cancel = cancel }) catch {
            _ = self.stats.rejected.fetchAdd(1, .monotonic);
            return error.ShuttingDown;
        };
        _ = self.stats.submitted.fetchAdd(1, .monotonic);
    }

    /// Non-blocking task submission. Returns `error.QueueFull` immediately if full.
    pub fn trySubmit(self: *Pool, run: TaskFn, ctx: ?*anyopaque, cancel: ?*std.atomic.Value(bool)) SubmitError!void {
        if (self.shuttingDown.load(.acquire)) return error.ShuttingDown;
        if (self.cfg.autoStart and !self.isStarted()) {
            if (comptime builtin.cpu.arch == .wasm32) return error.OutOfMemory;
            self.start() catch |err| return switch (err) {
                error.ShuttingDown => error.ShuttingDown,
                else => error.OutOfMemory,
            };
        }

        self.queue.tryPush(.{ .run = run, .ctx = ctx, .cancel = cancel }) catch |err| switch (err) {
            error.Full => {
                _ = self.stats.rejected.fetchAdd(1, .monotonic);
                return error.QueueFull;
            },
            error.Busy => {
                _ = self.stats.rejected.fetchAdd(1, .monotonic);
                return error.QueueBusy;
            },
            error.Closed => {
                _ = self.stats.rejected.fetchAdd(1, .monotonic);
                return error.ShuttingDown;
            },
        };
        _ = self.stats.submitted.fetchAdd(1, .monotonic);
    }

    /// Stop accepting new work; finish processing everything already queued.
    pub fn shutdownDrain(self: *Pool) void {
        if (!self.drainMode.swap(true, .acq_rel)) {
            self.shuttingDown.store(true, .release);
            self.queue.close();
        }
    }

    /// Cooperative cancel signal for all queued-but-not-started jobs.
    pub fn cancelQueued(self: *Pool) void {
        _ = self.queue.drain(self, struct {
            fn cancel(pool: *Pool, job: Job) void {
                if (job.cancel) |flag| flag.store(true, .release);
                _ = pool.stats.cancelled.fetchAdd(1, .monotonic);
            }
        }.cancel);
    }

    /// Returns whether the pool's worker threads have been started.
    pub fn isStarted(self: *Pool) bool {
        self.lifecycleMutex.lockUncancelable(self.io);
        defer self.lifecycleMutex.unlock(self.io);
        return self.started;
    }

    fn workerMain(self: *Pool, _: u32) void {
        while (true) {
            const job = self.queue.pop() catch break; // closed and drained
            if (job.cancel) |flag| {
                if (flag.load(.acquire)) {
                    _ = self.stats.cancelled.fetchAdd(1, .monotonic);
                    continue;
                }
            }
            _ = self.activeCount.fetchAdd(1, .acq_rel);
            defer _ = self.activeCount.fetchSub(1, .acq_rel);
            // Per-job local flag when caller passes null so a task that writes
            // `cancel.store(true)` can never poison future jobs process-wide.
            var localCancel = std.atomic.Value(bool).init(false);
            job.run(job.ctx, job.cancel orelse &localCancel) catch {
                _ = self.stats.failed.fetchAdd(1, .monotonic);
                continue;
            };
            _ = self.stats.completed.fetchAdd(1, .monotonic);
        }
    }
};

test "pool executes submitted tasks" {
    if (builtin.single_threaded) return;
    const Ctx = struct {
        counter: std.atomic.Value(u32) = .init(0),
        fn run(ctx: ?*anyopaque, _: *std.atomic.Value(bool)) anyerror!void {
            const c: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = c.counter.fetchAdd(1, .monotonic);
        }
    };
    var ctx = Ctx{};
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = try Pool.init(std.testing.allocator, io, .{ .workers = 2, .queueCapacity = 8 });
    defer p.deinit();
    try p.start();
    var i: usize = 0;
    while (i < 10) : (i += 1) try p.submit(Ctx.run, &ctx, null);

    var spins: usize = 0;
    while (p.stats.completed.load(.monotonic) < 10 and spins < 100_000) : (spins += 1) {
        std.Thread.yield() catch {};
    }
    try std.testing.expectEqual(@as(u64, 10), p.stats.completed.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 10), ctx.counter.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), p.stats.failed.load(.monotonic));
}

test "pool counts task errors as failures rather than completions" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = try Pool.init(std.testing.allocator, io, .{ .workers = 1, .queueCapacity = 1 });
    defer p.deinit();
    try p.submit(failTask, null, null);
    p.shutdownDrain();
    p.join();
    try std.testing.expectEqual(@as(usize, 1), p.stats.submitted.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), p.stats.completed.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 1), p.stats.failed.load(.monotonic));
}

test "concurrent pool joins wait for the active join to finish" {
    if (builtin.single_threaded) return;
    const JoinCtx = struct {
        pool: *Pool,
        taskStarted: std.atomic.Value(bool) = .init(false),
        releaseTask: std.atomic.Value(bool) = .init(false),
        secondEntered: std.atomic.Value(bool) = .init(false),
        secondDone: std.atomic.Value(bool) = .init(false),

        fn blockingTask(raw: ?*anyopaque, _: *std.atomic.Value(bool)) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.taskStarted.store(true, .release);
            while (!self.releaseTask.load(.acquire)) std.Thread.yield() catch {};
        }

        fn firstJoin(raw: *@This()) void {
            raw.pool.join();
        }

        fn secondJoin(raw: *@This()) void {
            raw.secondEntered.store(true, .release);
            raw.pool.join();
            raw.secondDone.store(true, .release);
        }
    };

    const io = std.Io.Threaded.global_single_threaded.io();
    var pool = try Pool.init(std.testing.allocator, io, .{ .workers = 1 });
    defer pool.deinit();
    var ctx = JoinCtx{ .pool = &pool };
    defer ctx.releaseTask.store(true, .release);
    try pool.start();
    try pool.submit(JoinCtx.blockingTask, &ctx, null);

    var spins: usize = 0;
    while (!ctx.taskStarted.load(.acquire) and spins < 100_000) : (spins += 1) {
        std.Thread.yield() catch {};
    }
    try std.testing.expect(ctx.taskStarted.load(.acquire));
    pool.shutdownDrain();

    const first = try std.Thread.spawn(.{}, JoinCtx.firstJoin, .{&ctx});
    defer first.join();
    spins = 0;
    while (true) : (spins += 1) {
        pool.lifecycleMutex.lockUncancelable(io);
        const joining = pool.joining;
        pool.lifecycleMutex.unlock(io);
        if (joining) break;
        if (spins == 100_000) return error.TestTimeout;
        std.Thread.yield() catch {};
    }

    const second = try std.Thread.spawn(.{}, JoinCtx.secondJoin, .{&ctx});
    defer second.join();
    spins = 0;
    while (!ctx.secondEntered.load(.acquire) and spins < 100_000) : (spins += 1) {
        std.Thread.yield() catch {};
    }
    try std.testing.expect(ctx.secondEntered.load(.acquire));
    for (0..1000) |_| std.Thread.yield() catch {};
    try std.testing.expect(!ctx.secondDone.load(.acquire));

    ctx.releaseTask.store(true, .release);
    spins = 0;
    while (!ctx.secondDone.load(.acquire) and spins < 100_000) : (spins += 1) {
        std.Thread.yield() catch {};
    }
    try std.testing.expect(ctx.secondDone.load(.acquire));
    try std.testing.expect(!pool.isStarted());
}

test "pool rejects when shut down" {
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = try Pool.init(std.testing.allocator, io, .{ .workers = 1 });
    defer p.deinit();
    p.shutdownDrain();
    try std.testing.expectError(error.ShuttingDown, p.submit(dummy, null, null));
}

test "zero workers auto-configures" {
    if (builtin.single_threaded) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = try Pool.init(std.testing.allocator, io, .{});
    defer p.deinit();
    try p.start();
    try std.testing.expect(p.threads.len >= 1);
}

test "pool cancel queued tasks" {
    if (builtin.single_threaded) return;
    const io = std.Io.Threaded.global_single_threaded.io();
    var p = try Pool.init(std.testing.allocator, io, .{ .workers = 1, .queueCapacity = 16, .autoStart = false });
    defer p.deinit();

    var cancelFlags = [_]std.atomic.Value(bool){
        .init(false), .init(false), .init(false), .init(false),
    };
    for (&cancelFlags) |*flag| try p.submit(dummy, null, flag);
    p.cancelQueued();
    try std.testing.expectEqual(@as(usize, 4), p.stats.submitted.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 4), p.stats.cancelled.load(.monotonic));
    for (&cancelFlags) |*flag| try std.testing.expect(flag.load(.acquire));
    try p.start();
    p.shutdownDrain();
    p.join();
    try std.testing.expectEqual(@as(usize, 0), p.stats.completed.load(.monotonic));
}

/// Spawns an asynchronous concurrent task on `io` returning a `std.Io.Future`.
/// Callers await or cancel the returned future explicitly.
pub fn spawnFuture(
    io: std.Io,
    comptime func: anytype,
    args: std.meta.ArgsTuple(@TypeOf(func)),
) std.Io.ConcurrentError!std.Io.Future(@typeInfo(@TypeOf(func)).@"fn".return_type.?) {
    return io.concurrent(func, args);
}

test "spawnFuture executes async work and returns typed result" {
    if (builtin.single_threaded) return;
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const add = struct {
        fn run(a: u32, b: u32) u32 {
            return a + b;
        }
    }.run;
    var fut = try spawnFuture(io, add, .{ 19, 23 });
    try std.testing.expectEqual(@as(u32, 42), fut.await(io));
}

fn dummy(_: ?*anyopaque, _: *std.atomic.Value(bool)) anyerror!void {}

fn failTask(_: ?*anyopaque, _: *std.atomic.Value(bool)) anyerror!void {
    return error.TaskFailed;
}
