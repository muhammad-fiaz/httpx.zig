//! Automatic WebSocket reconnection with capped exponential backoff.
//!
//! Wraps `websocket.Client` so callers can maintain a resilient WebSocket
//! session that automatically re-establishes the connection on transport
//! errors or unexpected peer disconnects.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");
const clock = @import("../../common/root.zig").clock;
const clientMod = @import("client.zig");
const sessionMod = @import("session.zig");

/// Schema for automatic WebSocket reconnection policy.
pub const ReconnectConfigSchema = z.objectOf(.{
    // Maximum consecutive reconnect attempts (0 = unlimited). Defaults to `5`.
    .maxAttempts = z.withDefault(z.integer(u32, .{}), 5),
    // Initial backoff delay in milliseconds before the first retry. Defaults to `250`.
    .initialDelayMs = z.withDefault(z.positiveInt(u64, .{}), 250),
    // Maximum backoff delay cap in milliseconds. Defaults to `30_000`.
    .maxDelayMs = z.withDefault(z.positiveInt(u64, .{}), 30_000),
    // Exponential backoff multiplier (>= 1). Defaults to `2`.
    .backoffMultiplier = z.withDefault(z.positiveInt(u32, .{}), 2),
}, .{});
/// Configuration for `ReconnectingClient`.
pub const ReconnectConfig = ReconnectConfigSchema.Value;

/// Computes the backoff delay in milliseconds for 0-based `attempt`, capped at `maxDelayMs`.
pub fn computeBackoffMs(cfg: ReconnectConfig, attempt: u32) u64 {
    var delay: u64 = @min(cfg.initialDelayMs, cfg.maxDelayMs);
    var i: u32 = 0;
    while (i < attempt) : (i += 1) {
        delay = std.math.mul(u64, delay, cfg.backoffMultiplier) catch return cfg.maxDelayMs;
        if (delay >= cfg.maxDelayMs) return cfg.maxDelayMs;
    }
    return delay;
}

/// Resilient WebSocket client that automatically reconnects on connection loss.
pub const ReconnectingClient = struct {
    allocator: Allocator,
    io: std.Io,
    url: []u8,
    connectOpts: clientMod.Config,
    config: ReconnectConfig,
    active: ?sessionMod.Session = null,
    reconnectCount: u64 = 0,

    /// Initializes a reconnecting WebSocket handle for `url`. Call `connect` to open.
    pub fn init(
        allocator: Allocator,
        io: std.Io,
        url: []const u8,
        connectOpts: clientMod.Config,
        config: ReconnectConfig,
    ) !ReconnectingClient {
        var scratch: [1024]u8 = undefined;
        const issue = z.checkFirst(ReconnectConfigSchema, config, &scratch, .{}) catch return error.InvalidConfig;
        if (issue != null) return error.InvalidConfig;
        return .{
            .allocator = allocator,
            .io = io,
            .url = try allocator.dupe(u8, url),
            .connectOpts = connectOpts,
            .config = config,
        };
    }

    /// Closes any active WebSocket session and frees owned state.
    pub fn deinit(self: *ReconnectingClient) void {
        if (self.active) |*c| c.deinit();
        self.active = null;
        self.allocator.free(self.url);
    }

    /// Establishes the initial WebSocket connection.
    pub fn connect(self: *ReconnectingClient) !void {
        if (self.active) |*c| {
            c.deinit();
            self.active = null;
        }
        self.active = try clientMod.connect(self.allocator, self.io, self.url, self.connectOpts);
    }

    /// Tears down the current connection and reconnects with exponential backoff.
    pub fn reconnect(self: *ReconnectingClient) !void {
        if (self.active) |*c| {
            c.deinit();
            self.active = null;
        }
        var attempt: u32 = 0;
        var lastErr: anyerror = error.ConnectFailed;
        while (self.config.maxAttempts == 0 or attempt < self.config.maxAttempts) : (attempt += 1) {
            if (attempt > 0) {
                clock.sleepMillis(self.io, computeBackoffMs(self.config, attempt - 1));
            }
            if (clientMod.connect(self.allocator, self.io, self.url, self.connectOpts)) |newClient| {
                self.active = newClient;
                self.reconnectCount += 1;
                return;
            } else |err| {
                lastErr = err;
            }
        }
        return lastErr;
    }

    /// Sends a text message, reconnecting once automatically if the connection dropped.
    pub fn sendText(self: *ReconnectingClient, text: []const u8) !void {
        if (self.active == null) try self.connect();
        self.active.?.sendText(text) catch {
            try self.reconnect();
            try self.active.?.sendText(text);
        };
    }

    /// Sends a binary message, reconnecting once automatically if the connection dropped.
    pub fn sendBinary(self: *ReconnectingClient, data: []const u8) !void {
        if (self.active == null) try self.connect();
        self.active.?.sendBinary(data) catch {
            try self.reconnect();
            try self.active.?.sendBinary(data);
        };
    }

    /// Receives the next message, reconnecting automatically if the transport fails.
    /// Returns `null` after a completed close handshake.
    pub fn recv(self: *ReconnectingClient) !?sessionMod.Message {
        if (self.active == null) try self.connect();
        return self.active.?.receive() catch {
            try self.reconnect();
            return self.active.?.receive();
        };
    }
};

test "computeBackoffMs applies exponential backoff and respects maxDelayMs cap" {
    const cfg = ReconnectConfig{
        .maxAttempts = 5,
        .initialDelayMs = 100,
        .maxDelayMs = 500,
        .backoffMultiplier = 2,
    };
    try std.testing.expectEqual(@as(u64, 100), computeBackoffMs(cfg, 0));
    try std.testing.expectEqual(@as(u64, 200), computeBackoffMs(cfg, 1));
    try std.testing.expectEqual(@as(u64, 400), computeBackoffMs(cfg, 2));
    try std.testing.expectEqual(@as(u64, 500), computeBackoffMs(cfg, 3));
    try std.testing.expectEqual(@as(u64, 500), computeBackoffMs(cfg, 20));
}

test "ReconnectingClient validates zigantic config and owns URL cleanly" {
    const a = std.testing.allocator;
    const io = std.Io.Threaded.global_single_threaded.io();
    var rc = try ReconnectingClient.init(a, io, "ws://127.0.0.1:1/ws", .{}, .{ .maxAttempts = 1, .initialDelayMs = 1 });
    defer rc.deinit();
    try std.testing.expectEqual(@as(u64, 0), rc.reconnectCount);
    try std.testing.expectError(error.InvalidConfig, ReconnectingClient.init(a, io, "ws://127.0.0.1:1/ws", .{}, .{ .initialDelayMs = 0 }));
    // Reference recv so it is always type-checked against Session.receive().
    const recvFn: *const fn (*ReconnectingClient) anyerror!?sessionMod.Message = &ReconnectingClient.recv;
    try std.testing.expect(@intFromPtr(recvFn) != 0);
}
