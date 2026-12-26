//! Incremental SAX-style streaming HTML/XML tokenizer.
//!
//! Feeds arbitrary byte chunks via `feed(chunk)` without building a full DOM
//! tree in memory, emitting typed events (`startTag`, `endTag`, `text`,
//! `comment`, `processingInstruction`) to a caller-supplied callback.

const std = @import("std");
const Allocator = std.mem.Allocator;
const z = @import("zigantic");

/// Schema for streaming HTML/XML parser options.
pub const OptionsSchema = z.objectOf(.{
    // Maximum buffered bytes for a single token (tag/comment/text). Defaults to 64 KiB.
    .maxTokenBytes = z.withDefault(z.positiveInt(usize, .{}), 64 * 1024),
}, .{});
/// Configuration options for `StreamParser`.
pub const Options = OptionsSchema.Value;

/// Event emitted by `StreamParser` for each parsed HTML/XML token.
pub const StreamEvent = union(enum) {
    startTag: struct {
        name: []const u8,
        rawAttrs: []const u8,
        selfClosing: bool,
    },
    endTag: []const u8,
    text: []const u8,
    comment: []const u8,
    processingInstruction: []const u8,
};

/// Callback invoked for each token emitted by `StreamParser`.
pub const EventHandler = *const fn (ctx: ?*anyopaque, event: StreamEvent) anyerror!void;

/// Errors returned by `StreamParser`.
pub const Error = error{
    TokenTooLarge,
    InvalidConfig,
    OutOfMemory,
};

/// Incremental chunked HTML/XML tokenizer with bounded token memory.
pub const StreamParser = struct {
    allocator: Allocator,
    options: Options,
    ctx: ?*anyopaque,
    handler: EventHandler,
    buf: std.ArrayList(u8) = .empty,

    /// Initializes a streaming HTML/XML parser.
    pub fn init(allocator: Allocator, options: Options, ctx: ?*anyopaque, handler: EventHandler) Error!StreamParser {
        var scratch: [512]u8 = undefined;
        const issue = z.checkFirst(OptionsSchema, options, &scratch, .{}) catch return Error.InvalidConfig;
        if (issue != null) return Error.InvalidConfig;
        return .{
            .allocator = allocator,
            .options = options,
            .ctx = ctx,
            .handler = handler,
        };
    }

    /// Releases the internal token buffer.
    pub fn deinit(self: *StreamParser) void {
        self.buf.deinit(self.allocator);
    }

    /// Feeds an arbitrary chunk of HTML/XML bytes and emits all complete tokens.
    pub fn feed(self: *StreamParser, chunk: []const u8) anyerror!void {
        if (chunk.len == 0) return;
        const limit = self.options.maxTokenBytes *| 2;
        if (chunk.len > limit -| self.buf.items.len) {
            return Error.TokenTooLarge;
        }
        try self.buf.appendSlice(self.allocator, chunk);
        try self.drain(false);
    }

    /// Flushes any trailing buffered text at end-of-stream.
    pub fn finish(self: *StreamParser) anyerror!void {
        try self.drain(true);
    }

    fn drain(self: *StreamParser, eof: bool) anyerror!void {
        var pos: usize = 0;
        const data = self.buf.items;

        while (pos < data.len) {
            if (data[pos] == '<') {
                // Comment: <!-- ... -->
                if (std.mem.startsWith(u8, data[pos..], "<!--")) {
                    if (std.mem.indexOf(u8, data[pos + 4 ..], "-->")) |relEnd| {
                        const body = data[pos + 4 .. pos + 4 + relEnd];
                        try self.handler(self.ctx, .{ .comment = body });
                        pos += 4 + relEnd + 3;
                        continue;
                    }
                    if (!eof) break;
                    try self.handler(self.ctx, .{ .text = data[pos..] });
                    pos = data.len;
                    break;
                }
                // Processing instruction: <? ... ?>
                if (std.mem.startsWith(u8, data[pos..], "<?")) {
                    if (std.mem.indexOf(u8, data[pos + 2 ..], "?>")) |relEnd| {
                        try self.handler(self.ctx, .{ .processingInstruction = data[pos + 2 .. pos + 2 + relEnd] });
                        pos += 2 + relEnd + 2;
                        continue;
                    }
                    if (!eof) break;
                    try self.handler(self.ctx, .{ .text = data[pos..] });
                    pos = data.len;
                    break;
                }
                // Wait if we might be at the start of "<!--" or "<?"
                if (!eof and data.len - pos < 4 and (std.mem.startsWith(u8, "<!--", data[pos..]) or std.mem.startsWith(u8, "<?", data[pos..]))) {
                    break;
                }
                // Regular start/end tag: scan to closing '>' outside quotes.
                const tagClose = findTagClose(data, pos + 1) orelse {
                    if (!eof) break;
                    try self.handler(self.ctx, .{ .text = data[pos..] });
                    pos = data.len;
                    break;
                };
                const inner = std.mem.trim(u8, data[pos + 1 .. tagClose], " \t\r\n");
                if (inner.len > 0) {
                    if (inner[0] == '/') {
                        const endName = std.mem.trim(u8, inner[1..], " \t\r\n");
                        try self.handler(self.ctx, .{ .endTag = endName });
                    } else if (inner[0] == '!') {
                        try self.handler(self.ctx, .{ .processingInstruction = inner });
                    } else {
                        const selfClosing = inner[inner.len - 1] == '/';
                        const trimmed = if (selfClosing) std.mem.trimEnd(u8, inner[0 .. inner.len - 1], " \t\r\n") else inner;
                        var nameEnd: usize = 0;
                        while (nameEnd < trimmed.len and !std.ascii.isWhitespace(trimmed[nameEnd])) : (nameEnd += 1) {}
                        const tagName = trimmed[0..nameEnd];
                        const rawAttrs = std.mem.trim(u8, trimmed[nameEnd..], " \t\r\n");
                        try self.handler(self.ctx, .{ .startTag = .{
                            .name = tagName,
                            .rawAttrs = rawAttrs,
                            .selfClosing = selfClosing,
                        } });
                    }
                }
                pos = tagClose + 1;
            } else {
                const nextLt = std.mem.indexOfScalarPos(u8, data, pos, '<') orelse data.len;
                const textSlice = data[pos..nextLt];
                if (textSlice.len > 0) {
                    try self.handler(self.ctx, .{ .text = textSlice });
                }
                pos = nextLt;
            }
        }

        if (pos > 0) {
            const rem = data.len - pos;
            if (rem > 0) std.mem.copyForwards(u8, self.buf.items[0..rem], self.buf.items[pos..]);
            self.buf.items.len = rem;
        }
        if (self.buf.items.len > self.options.maxTokenBytes) {
            return Error.TokenTooLarge;
        }
    }
};

fn findTagClose(data: []const u8, start: usize) ?usize {
    var quote: u8 = 0;
    var i = start;
    while (i < data.len) : (i += 1) {
        const c = data[i];
        if (quote != 0) {
            if (c == quote) quote = 0;
        } else if (c == '"' or c == '\'') {
            quote = c;
        } else if (c == '>') {
            return i;
        }
    }
    return null;
}

test "StreamParser handles 1-byte chunked HTML/XML with split tags, comments, and self-closing tags" {
    const a = std.testing.allocator;
    const Collector = struct {
        starts: usize = 0,
        ends: usize = 0,
        comments: usize = 0,
        pis: usize = 0,
        textBytes: usize = 0,
        sawSelfClosing: bool = false,

        fn onEvent(ctx: ?*anyopaque, ev: StreamEvent) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (ev) {
                .startTag => |t| {
                    self.starts += 1;
                    if (t.selfClosing and std.mem.eql(u8, t.name, "br")) self.sawSelfClosing = true;
                },
                .endTag => self.ends += 1,
                .comment => self.comments += 1,
                .processingInstruction => self.pis += 1,
                .text => |txt| self.textBytes += txt.len,
            }
        }
    };

    var col = Collector{};
    var parser = try StreamParser.init(a, .{}, &col, Collector.onEvent);
    defer parser.deinit();

    const doc = "<?xml version=\"1.0\"?><!-- note --><root id=\"1\">hi<br/>world</root>";
    // Feed 1 byte at a time to stress every chunk-boundary split.
    for (doc) |byte| {
        try parser.feed(&.{byte});
    }
    try parser.finish();

    try std.testing.expectEqual(@as(usize, 1), col.pis);
    try std.testing.expectEqual(@as(usize, 1), col.comments);
    try std.testing.expectEqual(@as(usize, 2), col.starts);
    try std.testing.expectEqual(@as(usize, 1), col.ends);
    try std.testing.expect(col.sawSelfClosing);
    try std.testing.expectEqual(@as(usize, 7), col.textBytes); // "hi" + "world"
}
