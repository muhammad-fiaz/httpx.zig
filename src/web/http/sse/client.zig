//! Reconnecting Server-Sent Events client and HTTP long-polling helper.
//!
//! `ReconnectingEventSource` wraps `httpx.Client.requestStream` and
//! `EventParser`, automatically propagating `Last-Event-ID` and server-supplied
//! `retry:` backoff intervals across reconnects.
//!
//! `LongPoller` executes bounded HTTP long-polling loops with explicit
//! per-poll timeouts, backoff intervals, and cooperative cancellation.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");
const clock = @import("../../../common/root.zig").clock;
const clientMod = @import("../../../client/http/core.zig");
const clientReqMod = @import("../../../client/http/request.zig");
const parserMod = @import("parser.zig");

/// Schema for `ReconnectingEventSource` configuration.
pub const EventSourceConfigSchema = z.objectOf(.{
    // Maximum reconnect attempts after EOF or transport error (0 = unlimited).
    .maxReconnects = z.withDefault(z.integer(u32, .{}), 5),
    // Default retry delay in milliseconds when the server omits a `retry:` field.
    .defaultRetryMs = z.withDefault(z.positiveInt(u64, .{}), 3_000),
    // Optional per-request read timeout in milliseconds.
    .timeoutMs = z.optional(z.positiveInt(u64, .{})),
}, .{});
/// Configuration for `ReconnectingEventSource`.
pub const EventSourceConfig = EventSourceConfigSchema.Value;

/// Callback invoked for each parsed SSE event. Return `false` to stop streaming cleanly.
pub const EventCallback = *const fn (ctx: ?*anyopaque, event: parserMod.Event) anyerror!bool;

/// Reconnecting SSE client that tracks `Last-Event-ID` and server `retry:` delays.
pub const ReconnectingEventSource = struct {
    allocator: Allocator,
    io: std.Io,
    client: *clientMod.Client,
    url: []u8,
    config: EventSourceConfig,
    lastEventId: ?[]u8 = null,
    retryMs: u64,
    reconnects: u32 = 0,

    /// Initializes a reconnecting SSE client for `url`.
    pub fn init(
        allocator: Allocator,
        io: std.Io,
        client: *clientMod.Client,
        url: []const u8,
        config: EventSourceConfig,
    ) !ReconnectingEventSource {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(EventSourceConfigSchema, config, &scratch, .{}) catch return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        return .{
            .allocator = allocator,
            .io = io,
            .client = client,
            .url = try allocator.dupe(u8, url),
            .config = config,
            .retryMs = config.defaultRetryMs,
        };
    }

    /// Releases owned URL and last-event-id strings.
    pub fn deinit(self: *ReconnectingEventSource) void {
        self.allocator.free(self.url);
        if (self.lastEventId) |id| self.allocator.free(id);
    }

    /// Updates `lastEventId` from an incoming SSE event.
    pub fn recordEventMetadata(self: *ReconnectingEventSource, ev: parserMod.Event) !void {
        if (ev.id) |id| {
            const copy = try self.allocator.dupe(u8, id);
            if (self.lastEventId) |old| self.allocator.free(old);
            self.lastEventId = copy;
        }
        if (ev.retryMs) |ms| {
            self.retryMs = ms;
        }
    }

    /// Connects and streams SSE events into `onEvent`, automatically reconnecting
    /// with `Last-Event-ID` and `retryMs` backoff until `onEvent` returns `false`
    /// or `maxReconnects` is exhausted.
    pub fn run(self: *ReconnectingEventSource, ctx: ?*anyopaque, onEvent: EventCallback) !void {
        var chunkBuf: [4096]u8 = undefined;
        var attempt: u32 = 0;
        while (true) {
            var hdrsBuf: [2]clientReqMod.Header = undefined;
            var hdrCount: usize = 0;
            hdrsBuf[hdrCount] = .{ .name = "Accept", .value = "text/event-stream" };
            hdrCount += 1;
            if (self.lastEventId) |id| {
                hdrsBuf[hdrCount] = .{ .name = "Last-Event-ID", .value = id };
                hdrCount += 1;
            }

            if (self.client.requestStream(self.url, .{
                .headers = hdrsBuf[0..hdrCount],
                .timeoutMs = self.config.timeoutMs,
            })) |streamVal| {
                var stream = streamVal;
                defer stream.deinit();
                var parser = parserMod.EventParser.init(self.allocator);
                defer parser.deinit();

                while (true) {
                    const n = stream.read(&chunkBuf) catch break;
                    if (n == 0) break;
                    var events = try parser.feed(self.allocator, chunkBuf[0..n]);
                    defer {
                        for (events.items) |*ev| ev.deinit(self.allocator);
                        events.deinit(self.allocator);
                    }
                    for (events.items) |ev| {
                        try self.recordEventMetadata(ev);
                        const keepGoing = try onEvent(ctx, ev);
                        if (!keepGoing) return;
                    }
                }
            } else |_| {}

            if (self.config.maxReconnects != 0 and attempt >= self.config.maxReconnects) return;
            attempt += 1;
            self.reconnects += 1;
            clock.sleepMillis(self.io, self.retryMs);
        }
    }
};

/// Schema for `LongPoller` configuration.
pub const LongPollConfigSchema = z.objectOf(.{
    // Per-poll HTTP timeout in milliseconds. Defaults to `30_000`.
    .timeoutMs = z.withDefault(z.positiveInt(u64, .{}), 30_000),
    // Delay in milliseconds between consecutive polls. Defaults to `0`.
    .pollIntervalMs = z.withDefault(z.integer(u64, .{}), 0),
    // Maximum number of poll requests (0 = unlimited). Defaults to `0`.
    .maxPolls = z.withDefault(z.integer(u32, .{}), 0),
}, .{});
/// Configuration for `LongPoller`.
pub const LongPollConfig = LongPollConfigSchema.Value;

/// Callback invoked for each long-poll HTTP response. Return `false` to stop polling.
pub const LongPollCallback = *const fn (ctx: ?*anyopaque, resp: *const clientMod.Response) anyerror!bool;

/// HTTP long-polling client loop with timeouts, interval pacing, and cancellation.
pub const LongPoller = struct {
    client: *clientMod.Client,
    io: std.Io,
    config: LongPollConfig,

    /// Initializes a `LongPoller` with validated options.
    pub fn init(client: *clientMod.Client, io: std.Io, config: LongPollConfig) !LongPoller {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(LongPollConfigSchema, config, &scratch, .{}) catch return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        return .{ .client = client, .io = io, .config = config };
    }

    /// Executes long-polling GET requests against `url` until `cancel` is set,
    /// `onResponse` returns `false`, or `maxPolls` is reached.
    pub fn poll(
        self: *const LongPoller,
        url: []const u8,
        cancel: ?*const std.atomic.Value(bool),
        ctx: ?*anyopaque,
        onResponse: LongPollCallback,
    ) !u32 {
        var completed: u32 = 0;
        while (self.config.maxPolls == 0 or completed < self.config.maxPolls) {
            if (cancel) |flag| {
                if (flag.load(.acquire)) break;
            }
            var res = try self.client.get(url, .{
                .timeoutMs = self.config.timeoutMs,
                .cancel = cancel,
            });
            defer res.deinit();
            completed += 1;
            const keepGoing = try onResponse(ctx, &res);
            if (!keepGoing) break;
            if (self.config.pollIntervalMs > 0) {
                clock.sleepMillis(self.io, self.config.pollIntervalMs);
            }
        }
        return completed;
    }
};

test "ReconnectingEventSource tracks Last-Event-ID and retryMs, and LongPoller executes bounded polls" {
    const builtin = @import("builtin");
    if (builtin.single_threaded) return;
    const serverMod = @import("../../../server/http/core.zig");
    const routerMod = @import("../router/root.zig").router;
    const tcp = @import("../../../sockets/root.zig").tcp;
    const a = std.testing.allocator;
    var ioCtx = try tcp.IoContext.init(a);
    defer ioCtx.deinit();

    var srv = try serverMod.Server.init(a, ioCtx.io, .{ .host = "127.0.0.1", .port = 0, .keepAlive = true });
    defer srv.deinit();
    try srv.get("/poll", struct {
        fn handle(_: *routerMod.Context) anyerror!routerMod.Response {
            return .{ .status = 200, .body = "event-ready", .contentType = "text/plain" };
        }
    }.handle);
    const th = try std.Thread.spawn(.{}, serverMod.Server.serve, .{&srv});
    defer {
        srv.stop();
        th.join();
    }

    var client = clientMod.Client.init(a, ioCtx.io, .{});
    defer client.deinit();

    var es = try ReconnectingEventSource.init(a, ioCtx.io, &client, "http://127.0.0.1/events", .{});
    defer es.deinit();
    try es.recordEventMetadata(.{ .id = "42", .retryMs = 1500, .data = "hi" });
    try std.testing.expectEqualStrings("42", es.lastEventId.?);
    try std.testing.expectEqual(@as(u64, 1500), es.retryMs);

    var urlBuf: [64]u8 = undefined;
    const pollUrl = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/poll", .{srv.localPort()});
    const poller = try LongPoller.init(&client, ioCtx.io, .{ .maxPolls = 2, .timeoutMs = 2_000 });
    var count: usize = 0;
    const n = try poller.poll(pollUrl, null, &count, struct {
        fn cb(ptr: ?*anyopaque, resp: *const clientMod.Response) anyerror!bool {
            const c: *usize = @ptrCast(@alignCast(ptr.?));
            if (resp.status == 200 and std.mem.eql(u8, resp.body, "event-ready")) c.* += 1;
            return true;
        }
    }.cb);
    try std.testing.expectEqual(@as(u32, 2), n);
    try std.testing.expectEqual(@as(usize, 2), count);
}
