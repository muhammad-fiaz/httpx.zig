const std = @import("std");
const httpx = @import("httpx");

const Work = struct {
    completed: *std.atomic.Value(u32),

    fn run(ctx: ?*anyopaque, _: *std.atomic.Value(bool)) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        _ = self.completed.fetchAdd(1, .monotonic);
    }
};

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    const Queue = httpx.concurrency.Queue(u32);
    var queue = try Queue.init(allocator, io, 16);
    defer queue.deinit();
    try queue.push(42);
    const item = try queue.pop();
    queue.close();

    var completed = std.atomic.Value(u32).init(0);
    var work = Work{ .completed = &completed };
    var pool = try httpx.concurrency.Pool.init(allocator, io, .{
        .workers = 4,
        .autoStart = false,
    });
    defer pool.deinit();

    try pool.start();
    try pool.submit(Work.run, &work, null);
    pool.shutdownDrain();
    pool.join();

    std.debug.print("Queue item: {d}; completed tasks: {d}\n", .{ item, completed.load(.monotonic) });
}
