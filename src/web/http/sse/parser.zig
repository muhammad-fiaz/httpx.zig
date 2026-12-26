//! Server-Sent Events (SSE) stream parser (WHATWG HTML Section 9.2).
//!
//! Parses `text/event-stream` chunks into structured events.
//! Supports:
//!   - `event: <name>` field (default: "message")
//!   - `data: <content>` with multiline newline concatenation
//!   - `id: <value>` persistence across events
//!   - `retry: <ms>` reconnection interval updates
//!   - `:comment` lines (keep-alive heartbeats; ignored for dispatch)
//!   - CRLF, LF, and CR line terminations
//!   - Empty-line event dispatch
//!
//! References:
//!   - WHATWG HTML Spec Section 9.2 — Server-Sent Events

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

/// Malformed or oversized SSE input.
pub const ParseError = error{
    OutOfMemory,
    InvalidRetryValue,
    LineTooLong,
    EventTooLarge,
};

/// Default cap on one SSE line (including buffered partial chunks).
pub const defaultMaxLineBytes: usize = 64 * 1024;
/// Default cap on the accumulated data payload of one event.
pub const defaultMaxEventBytes: usize = 1024 * 1024;

/// Validation schema for `Event`.
const EventSchema = z.objectOf(.{
    // Event name from `event: ...`. Default is "message".
    .eventType = z.withDefault(z.string(.{ .min = 1 }), "message"),
    // Payload from `data: ...` lines. Multiple data lines are joined by `\n`.
    .data = z.withDefault(z.string(.{}), ""),
    // Event ID from `id: ...`, or null if not set.
    .id = z.optional(z.string(.{})),
    // Reconnection time in milliseconds from `retry: ...`, or null.
    .retryMs = z.optional(z.integer(u32, .{})),
}, .{});
/// A parsed Server-Sent Event.
pub const Event = EventSchema.Value;

pub const EventWriter = @import("writer.zig").EventWriter;
/// Incremental Server-Sent Events parser.
pub const EventParser = struct {
    allocator: Allocator,
    /// Buffered event data payload.
    dataBuf: std.ArrayList(u8),
    /// Buffered event type name.
    eventTypeBuf: std.ArrayList(u8),
    /// Last event identifier seen.
    lastIdBuf: std.ArrayList(u8),
    /// Whether identifier is present. Defaults to `false`.
    hasId: bool = false,
    /// Optional retry in milliseconds. Defaults to `null`.
    retryMs: ?u32 = null,
    /// Incomplete input line buffer.
    lineBuf: std.ArrayList(u8),
    /// A CR ended a line at the very end of the previous chunk: the next
    /// byte may be the LF of a CRLF pair and must not dispatch an event.
    pendingCr: bool = false,
    /// Maximum accepted length of a single line (configurable per parser).
    maxLineBytes: usize = defaultMaxLineBytes,
    /// Maximum accepted accumulated `data` size for one event.
    maxEventBytes: usize = defaultMaxEventBytes,

    /// Creates a new `EventParser`.
    pub fn init(allocator: Allocator) EventParser {
        return .{
            .allocator = allocator,
            .dataBuf = std.ArrayList(u8).empty,
            .eventTypeBuf = std.ArrayList(u8).empty,
            .lastIdBuf = std.ArrayList(u8).empty,
            .lineBuf = std.ArrayList(u8).empty,
        };
    }

    /// Releases resources owned by this instance.
    pub fn deinit(self: *EventParser) void {
        self.dataBuf.deinit(self.allocator);
        self.eventTypeBuf.deinit(self.allocator);
        self.lastIdBuf.deinit(self.allocator);
        self.lineBuf.deinit(self.allocator);
    }

    /// Resets per-event data while keeping stream-level state (lastId and retryMs).
    pub fn resetEventData(self: *EventParser) void {
        self.dataBuf.clearRetainingCapacity();
        self.eventTypeBuf.clearRetainingCapacity();
    }

    /// Processes a stream line according to the WHATWG specification.
    /// If the line terminates an event (empty line with buffered data), returns the parsed Event.
    /// The returned Event's slices are valid until the next call to `processLine` or `deinit`.
    pub fn processLine(self: *EventParser, rawLine: []const u8) ParseError!?Event {
        // Strip trailing \r if present (handles CRLF when split on LF)
        const line = if (rawLine.len > 0 and rawLine[rawLine.len - 1] == '\r')
            rawLine[0 .. rawLine.len - 1]
        else
            rawLine;
        if (line.len > self.maxLineBytes) return error.LineTooLong;

        // Empty line: dispatch event if data was accumulated
        if (line.len == 0) {
            if (self.dataBuf.items.len > 0) {
                const evType = if (self.eventTypeBuf.items.len > 0)
                    self.eventTypeBuf.items
                else
                    "message";

                const evId: ?[]const u8 = if (self.hasId)
                    self.lastIdBuf.items
                else
                    null;

                const event = Event{
                    .eventType = evType,
                    .data = self.dataBuf.items,
                    .id = evId,
                    .retryMs = self.retryMs,
                };
                return event;
            }
            // Empty data: discard event type buffer per spec
            self.eventTypeBuf.clearRetainingCapacity();
            return null;
        }

        // Comment line: starts with ':' -> ignore
        if (line[0] == ':') {
            return null;
        }

        // Field parsing: field: value OR field (no colon)
        const colonIdx = std.mem.indexOfScalar(u8, line, ':');
        const fieldName = if (colonIdx) |idx| line[0..idx] else line;
        var fieldValue = if (colonIdx) |idx| line[idx + 1 ..] else "";

        // If value starts with a single space, remove it per WHATWG spec
        if (fieldValue.len > 0 and fieldValue[0] == ' ') {
            fieldValue = fieldValue[1..];
        }

        if (std.mem.eql(u8, fieldName, "event")) {
            if (fieldValue.len > self.maxEventBytes) return error.EventTooLarge;
            self.eventTypeBuf.clearRetainingCapacity();
            try self.eventTypeBuf.appendSlice(self.allocator, fieldValue);
        } else if (std.mem.eql(u8, fieldName, "data")) {
            const separator: usize = if (self.dataBuf.items.len > 0) 1 else 0;
            const needed = separator + fieldValue.len;
            if (self.dataBuf.items.len > self.maxEventBytes or
                needed > self.maxEventBytes - self.dataBuf.items.len)
            {
                return error.EventTooLarge;
            }
            if (separator == 1) try self.dataBuf.append(self.allocator, '\n');
            try self.dataBuf.appendSlice(self.allocator, fieldValue);
        } else if (std.mem.eql(u8, fieldName, "id")) {
            // Null characters inside ID are rejected / ignored per spec
            if (std.mem.indexOfScalar(u8, fieldValue, 0) == null) {
                if (fieldValue.len > self.maxEventBytes) return error.EventTooLarge;
                self.lastIdBuf.clearRetainingCapacity();
                try self.lastIdBuf.appendSlice(self.allocator, fieldValue);
                self.hasId = true;
            }
        } else if (std.mem.eql(u8, fieldName, "retry")) {
            if (std.fmt.parseInt(u32, fieldValue, 10)) |val| {
                self.retryMs = val;
            } else |_| {}
        }

        return null;
    }

    /// Feeds a chunk of incoming stream data and invokes `callback` for each complete event.
    pub fn feed(
        self: *EventParser,
        chunk: []const u8,
        context: anytype,
        comptime callback: fn (@TypeOf(context), event: Event) void,
    ) ParseError!void {
        var pos: usize = 0;
        // The LF half of a CRLF split across chunk boundaries belongs to the
        // previous line terminator, not to a new (possibly empty) line.
        if (self.pendingCr and chunk.len > 0) {
            self.pendingCr = false;
            if (chunk[0] == '\n') pos = 1;
        }
        while (pos < chunk.len) {
            const offset = std.mem.indexOfAny(u8, chunk[pos..], "\r\n") orelse {
                const tail = chunk[pos..];
                if (self.lineBuf.items.len > self.maxLineBytes or
                    tail.len > self.maxLineBytes - self.lineBuf.items.len)
                {
                    return error.LineTooLong;
                }
                try self.lineBuf.appendSlice(self.allocator, tail);
                return;
            };
            const end = pos + offset;
            const part = chunk[pos..end];
            if (self.lineBuf.items.len > 0) {
                if (self.lineBuf.items.len > self.maxLineBytes or
                    part.len > self.maxLineBytes - self.lineBuf.items.len)
                {
                    return error.LineTooLong;
                }
                try self.lineBuf.appendSlice(self.allocator, part);
                const line = self.lineBuf.items;
                if (try self.processLine(line)) |ev| {
                    callback(context, ev);
                    self.resetEventData();
                }
                self.lineBuf.clearRetainingCapacity();
            } else {
                if (try self.processLine(part)) |ev| {
                    callback(context, ev);
                    self.resetEventData();
                }
            }
            if (chunk[end] == '\r') {
                if (end + 1 < chunk.len) {
                    pos = if (chunk[end + 1] == '\n') end + 2 else end + 1;
                } else {
                    self.pendingCr = true;
                    pos = end + 1;
                }
            } else {
                pos = end + 1;
            }
        }
    }
};

/// Parses all events from an entire SSE stream in memory into an allocated slice.
pub fn parseAll(allocator: Allocator, stream: []const u8) ParseError![]Event {
    var parser = EventParser.init(allocator);
    defer parser.deinit();

    var events = std.ArrayList(Event).empty;
    errdefer {
        for (events.items) |ev| {
            allocator.free(ev.data);
            if (!std.mem.eql(u8, ev.eventType, "message")) allocator.free(ev.eventType);
            if (ev.id) |id| allocator.free(id);
        }
        events.deinit(allocator);
    }

    const Collector = struct {
        a: Allocator,
        list: *std.ArrayList(Event),
        err: ?ParseError = null,

        fn onEvent(ctx: *@This(), ev: Event) void {
            if (ctx.err != null) return;
            const ownedData = ctx.a.dupe(u8, ev.data) catch {
                ctx.err = error.OutOfMemory;
                return;
            };
            const ownedType = if (!std.mem.eql(u8, ev.eventType, "message"))
                ctx.a.dupe(u8, ev.eventType) catch {
                    ctx.a.free(ownedData);
                    ctx.err = error.OutOfMemory;
                    return;
                }
            else
                "message";
            const ownedId = if (ev.id) |id|
                ctx.a.dupe(u8, id) catch {
                    ctx.a.free(ownedData);
                    if (!std.mem.eql(u8, ownedType, "message")) ctx.a.free(ownedType);
                    ctx.err = error.OutOfMemory;
                    return;
                }
            else
                null;

            ctx.list.append(ctx.a, .{
                .eventType = ownedType,
                .data = ownedData,
                .id = ownedId,
                .retryMs = ev.retryMs,
            }) catch {
                ctx.a.free(ownedData);
                if (!std.mem.eql(u8, ownedType, "message")) ctx.a.free(ownedType);
                if (ownedId) |id| ctx.a.free(id);
                ctx.err = error.OutOfMemory;
            };
        }
    };

    var collector = Collector{ .a = allocator, .list = &events };
    try parser.feed(stream, &collector, Collector.onEvent);
    if (collector.err) |e| return e;

    return events.toOwnedSlice(allocator);
}

/// Frees an array of events produced by `parseAll`.
pub fn freeEvents(allocator: Allocator, events: []Event) void {
    for (events) |ev| {
        allocator.free(ev.data);
        if (!std.mem.eql(u8, ev.eventType, "message")) allocator.free(ev.eventType);
        if (ev.id) |id| allocator.free(id);
    }
    allocator.free(events);
}

// Tests

test "parse single simple sse event" {
    const a = std.testing.allocator;
    const input = "data: hello world\n\n";
    const events = try parseAll(a, input);
    defer freeEvents(a, events);

    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expectEqualStrings("message", events[0].eventType);
    try std.testing.expectEqualStrings("hello world", events[0].data);
    try std.testing.expect(events[0].id == null);
    try std.testing.expect(events[0].retryMs == null);
}

test "parse multiline data sse event" {
    const a = std.testing.allocator;
    const input =
        "data: first line\n" ++
        "data: second line\n" ++
        "data: third line\n\n";
    const events = try parseAll(a, input);
    defer freeEvents(a, events);

    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expectEqualStrings("first line\nsecond line\nthird line", events[0].data);
}

test "parse custom event type and id and retry" {
    const a = std.testing.allocator;
    const input =
        "event: user_join\n" ++
        "id: 42\n" ++
        "retry: 3000\n" ++
        "data: Alice joined\n\n";
    const events = try parseAll(a, input);
    defer freeEvents(a, events);

    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expectEqualStrings("user_join", events[0].eventType);
    try std.testing.expectEqualStrings("Alice joined", events[0].data);
    try std.testing.expectEqualStrings("42", events[0].id.?);
    try std.testing.expectEqual(@as(?u32, 3000), events[0].retryMs);
}

test "parse ignores comments and handles crlf" {
    const a = std.testing.allocator;
    const input =
        ":keep-alive heartbeat\r\n" ++
        "data: test message\r\n\r\n";
    const events = try parseAll(a, input);
    defer freeEvents(a, events);

    try std.testing.expectEqual(@as(usize, 1), events.len);
    try std.testing.expectEqualStrings("test message", events[0].data);
}

test "parse accepts CR-only line terminators" {
    // WHATWG HTML Section 9.2: a line ends with CRLF, LF, or CR.
    const a = std.testing.allocator;
    const events = try parseAll(a, "data: one\r\rdata: two\r\r");
    defer freeEvents(a, events);
    try std.testing.expectEqual(@as(usize, 2), events.len);
    try std.testing.expectEqualStrings("one", events[0].data);
    try std.testing.expectEqualStrings("two", events[1].data);
}

test "CRLF split across chunks dispatches exactly once" {
    const a = std.testing.allocator;
    var parser = EventParser.init(a);
    defer parser.deinit();

    const Ctx = struct {
        count: *usize,
        sawX: *bool,
        fn on(self: @This(), ev: Event) void {
            self.count.* += 1;
            if (!std.mem.eql(u8, ev.data, "x")) self.sawX.* = false;
        }
    };
    var count: usize = 0;
    var sawX = true;
    const ctx = Ctx{ .count = &count, .sawX = &sawX };

    try parser.feed("data: x\r", ctx, Ctx.on);
    try std.testing.expectEqual(@as(usize, 0), count);
    // The LF completes the previous CRLF; the trailing CR ends the event.
    try parser.feed("\n\r", ctx, Ctx.on);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expect(sawX);
}

test "parse consecutive events with id persistence" {
    const a = std.testing.allocator;
    const input =
        "id: 101\n" ++
        "data: msg1\n\n" ++
        "data: msg2\n\n";
    const events = try parseAll(a, input);
    defer freeEvents(a, events);

    try std.testing.expectEqual(@as(usize, 2), events.len);
    try std.testing.expectEqualStrings("msg1", events[0].data);
    try std.testing.expectEqualStrings("101", events[0].id.?);
    try std.testing.expectEqualStrings("msg2", events[1].data);
    try std.testing.expectEqualStrings("101", events[1].id.?);
}

test "parser enforces configurable line and event size limits" {
    const a = std.testing.allocator;
    const Counter = struct {
        count: usize = 0,
        fn onEvent(ctx: *@This(), _: Event) void {
            ctx.count += 1;
        }
    };

    // A never-terminated line cannot grow without bound.
    {
        var p = EventParser.init(a);
        defer p.deinit();
        p.maxLineBytes = 8;
        var c = Counter{};
        try std.testing.expectError(error.LineTooLong, p.feed("123456789", &c, Counter.onEvent));
        try std.testing.expect(p.lineBuf.items.len <= p.maxLineBytes);
        try std.testing.expectEqual(@as(usize, 0), c.count);
    }

    // Many data lines without a dispatch terminator are bounded by maxEventBytes.
    {
        var p = EventParser.init(a);
        defer p.deinit();
        p.maxEventBytes = 16;
        var c = Counter{};
        try std.testing.expectError(error.EventTooLarge, p.feed("data: 1234567890\ndata: 1234567890\n", &c, Counter.onEvent));
        try std.testing.expect(p.dataBuf.items.len <= p.maxEventBytes);
        try std.testing.expectEqual(@as(usize, 0), c.count);
        // The buffered first field remains dispatchable after the rejected line.
        try p.feed("\n", &c, Counter.onEvent);
        try std.testing.expectEqual(@as(usize, 1), c.count);
    }
}
