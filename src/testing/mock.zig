//! In-memory HTTP request recorder, sequential replay queue, and mock transport
//! for deterministic client testing without opening sockets.
//!
//! Uses caller-owned allocator only (no `std.Io` or global state required).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Method = @import("../common/http/root.zig").method.Method;

/// One recorded HTTP exchange.
pub const Entry = struct {
    method: Method,
    url: []u8,
    requestBody: []u8,
    status: u16,
    responseBody: []u8,

    pub fn deinit(self: *Entry, allocator: Allocator) void {
        allocator.free(self.url);
        allocator.free(self.requestBody);
        allocator.free(self.responseBody);
    }
};

/// Owned stub response returned by `MockTransport`.
pub const Stub = struct {
    method: Method,
    url: []u8,
    status: u16 = 200,
    body: []u8,
    contentType: []u8,

    pub fn deinit(self: *Stub, allocator: Allocator) void {
        allocator.free(self.url);
        allocator.free(self.body);
        allocator.free(self.contentType);
    }
};

/// Borrowed view returned by `MockTransport.dispatch`.
pub const Reply = struct {
    status: u16,
    body: []const u8,
    contentType: []const u8,
};

/// Records HTTP exchanges for inspection and replay.
pub const Recorder = struct {
    allocator: Allocator,
    items: std.ArrayList(Entry) = .empty,

    pub fn init(allocator: Allocator) Recorder {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Recorder) void {
        self.clear();
        self.items.deinit(self.allocator);
    }

    pub fn record(
        self: *Recorder,
        method: Method,
        url: []const u8,
        requestBody: []const u8,
        status: u16,
        responseBody: []const u8,
    ) !void {
        const u = try self.allocator.dupe(u8, url);
        errdefer self.allocator.free(u);
        const rb = try self.allocator.dupe(u8, requestBody);
        errdefer self.allocator.free(rb);
        const resp = try self.allocator.dupe(u8, responseBody);
        errdefer self.allocator.free(resp);
        try self.items.append(self.allocator, .{
            .method = method,
            .url = u,
            .requestBody = rb,
            .status = status,
            .responseBody = resp,
        });
    }

    pub fn entries(self: *const Recorder) []const Entry {
        return self.items.items;
    }

    pub fn count(self: *const Recorder) usize {
        return self.items.items.len;
    }

    pub fn clear(self: *Recorder) void {
        for (self.items.items) |*e| e.deinit(self.allocator);
        self.items.clearRetainingCapacity();
    }
};

/// In-memory mock transport with stub matching, sequential replay queue,
/// and automatic request recording.
pub const MockTransport = struct {
    allocator: Allocator,
    stubs: std.ArrayList(Stub) = .empty,
    replayQueue: std.ArrayList(Stub) = .empty,
    replayCursor: usize = 0,
    recorder: Recorder,

    pub fn init(allocator: Allocator) MockTransport {
        return .{
            .allocator = allocator,
            .recorder = Recorder.init(allocator),
        };
    }

    pub fn deinit(self: *MockTransport) void {
        for (self.stubs.items) |*s| s.deinit(self.allocator);
        self.stubs.deinit(self.allocator);
        for (self.replayQueue.items) |*s| s.deinit(self.allocator);
        self.replayQueue.deinit(self.allocator);
        self.recorder.deinit();
    }

    /// Registers a reusable stub matching exact `(method, url)`.
    pub fn stub(
        self: *MockTransport,
        method: Method,
        url: []const u8,
        status: u16,
        body: []const u8,
        contentType: []const u8,
    ) !void {
        const s = try makeStub(self.allocator, method, url, status, body, contentType);
        try self.stubs.append(self.allocator, s);
    }

    /// Enqueues a one-shot response to be replayed in FIFO order.
    pub fn enqueueReplay(
        self: *MockTransport,
        method: Method,
        url: []const u8,
        status: u16,
        body: []const u8,
        contentType: []const u8,
    ) !void {
        const s = try makeStub(self.allocator, method, url, status, body, contentType);
        try self.replayQueue.append(self.allocator, s);
    }

    /// Loads recorded entries into the FIFO replay queue.
    pub fn loadReplayFrom(self: *MockTransport, src: *const Recorder) !void {
        for (src.entries()) |e| {
            try self.enqueueReplay(e.method, e.url, e.status, e.responseBody, "application/octet-stream");
        }
    }

    /// Dispatches a simulated HTTP request against the replay queue first,
    /// then reusable stubs, recording the exchange in `recorder`.
    pub fn dispatch(self: *MockTransport, method: Method, url: []const u8, requestBody: []const u8) !Reply {
        if (self.replayCursor < self.replayQueue.items.len) {
            const s = &self.replayQueue.items[self.replayCursor];
            self.replayCursor += 1;
            try self.recorder.record(method, url, requestBody, s.status, s.body);
            return .{ .status = s.status, .body = s.body, .contentType = s.contentType };
        }
        for (self.stubs.items) |*s| {
            if (s.method == method and std.mem.eql(u8, s.url, url)) {
                try self.recorder.record(method, url, requestBody, s.status, s.body);
                return .{ .status = s.status, .body = s.body, .contentType = s.contentType };
            }
        }
        try self.recorder.record(method, url, requestBody, 0, "");
        return error.UnmatchedRequest;
    }

    fn makeStub(
        allocator: Allocator,
        method: Method,
        url: []const u8,
        status: u16,
        body: []const u8,
        contentType: []const u8,
    ) !Stub {
        const u = try allocator.dupe(u8, url);
        errdefer allocator.free(u);
        const b = try allocator.dupe(u8, body);
        errdefer allocator.free(b);
        const ct = try allocator.dupe(u8, contentType);
        errdefer allocator.free(ct);
        return .{ .method = method, .url = u, .status = status, .body = b, .contentType = ct };
    }
};

test "mock transport stubs, records, replays, and rejects unmatched requests" {
    const a = std.testing.allocator;
    var mock = MockTransport.init(a);
    defer mock.deinit();

    try mock.stub(.GET, "https://example.test/ok", 200, "{\"ok\":true}", "application/json");
    const r1 = try mock.dispatch(.GET, "https://example.test/ok", "");
    try std.testing.expectEqual(@as(u16, 200), r1.status);
    try std.testing.expectEqualStrings("{\"ok\":true}", r1.body);
    try std.testing.expectEqual(@as(usize, 1), mock.recorder.count());

    try std.testing.expectError(error.UnmatchedRequest, mock.dispatch(.POST, "https://example.test/missing", "x"));
    try std.testing.expectEqual(@as(usize, 2), mock.recorder.count());

    // Record once, then replay sequentially in a second MockTransport.
    var rec = Recorder.init(a);
    defer rec.deinit();
    try rec.record(.GET, "https://example.test/r", "", 201, "first");
    try rec.record(.POST, "https://example.test/r", "hi", 202, "second");

    var replay = MockTransport.init(a);
    defer replay.deinit();
    try replay.loadReplayFrom(&rec);
    const p1 = try replay.dispatch(.GET, "https://example.test/r", "");
    const p2 = try replay.dispatch(.POST, "https://example.test/r", "hi");
    try std.testing.expectEqual(@as(u16, 201), p1.status);
    try std.testing.expectEqualStrings("first", p1.body);
    try std.testing.expectEqual(@as(u16, 202), p2.status);
    try std.testing.expectEqualStrings("second", p2.body);
}
