//! Streaming request and response body producer interface.
//!
//! Provides a pull-based, type-erased `BodySource` over slices, custom
//! callbacks, or arbitrary readers, with optional content length, trailers,
//! reset, and close callbacks.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Header = @import("headers.zig").Header;

/// Type-erased streaming body source shared by requests, responses, and multipart parsing.
pub const BodySource = struct {
    /// Opaque pointer passed to the virtual table callbacks.
    ptr: *anyopaque,
    /// Read callback for the body source.
    readFn: *const fn (ctx: *anyopaque, buf: []u8) anyerror!usize,
    /// Known body length in bytes, or null when unknown.
    contentLength: ?u64 = null,
    /// Optional callback returning trailers after the body completes.
    trailersFn: ?*const fn (ctx: *anyopaque, a: Allocator) anyerror!?[]const Header = null,
    /// Optional callback resetting the source.
    resetFn: ?*const fn (ctx: *anyopaque) anyerror!void = null,
    /// Optional callback releasing source resources.
    closeFn: ?*const fn (ctx: *anyopaque) void = null,

    /// Pulls up to `buf.len` bytes from the body producer, returning 0 at EOF.
    /// A zero-length buffer returns 0 without invoking the callback.
    pub fn read(self: BodySource, buf: []u8) anyerror!usize {
        if (buf.len == 0) return 0;
        return self.readFn(self.ptr, buf);
    }

    /// Returns trailing headers from the optional callback, or null when none is set.
    /// Callers should invoke this after `read` returns 0.
    pub fn getTrailers(self: BodySource, a: Allocator) anyerror!?[]const Header {
        if (self.trailersFn) |f| {
            return f(self.ptr, a);
        }
        return null;
    }

    /// Rewinds the source for replay, or fails with `error.CannotResetStream`.
    pub fn reset(self: BodySource) anyerror!void {
        if (self.resetFn) |f| {
            return f(self.ptr);
        }
        return error.CannotResetStream;
    }

    /// Reports whether this source can be rewound and replayed.
    pub fn canReset(self: BodySource) bool {
        return self.resetFn != null;
    }

    /// Invokes the optional close callback to release producer resources.
    pub fn close(self: BodySource) void {
        if (self.closeFn) |f| {
            f(self.ptr);
        }
    }

    /// Creates an empty, resettable source with content length 0.
    pub fn empty() BodySource {
        const Empty = struct {
            var dummy: u8 = 0;
            fn read(_: *anyopaque, _: []u8) anyerror!usize {
                return 0;
            }
            fn reset(_: *anyopaque) anyerror!void {}
        };
        return .{
            .ptr = &Empty.dummy,
            .readFn = Empty.read,
            .contentLength = 0,
            .trailersFn = null,
            .resetFn = Empty.reset,
            .closeFn = null,
        };
    }

    /// Wraps a pointer with a `read(buf: []u8) anyerror!usize` method.
    /// Borrows `readerPtr`; the resulting source has no reset or close callback.
    pub fn fromReader(readerPtr: anytype, contentLength: ?u64) BodySource {
        const PtrType = @TypeOf(readerPtr);
        const ChildType = switch (@typeInfo(PtrType)) {
            .pointer => |p| p.child,
            else => @compileError("readerPtr must be a pointer"),
        };
        const ReaderWrapper = struct {
            fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
                const self: *ChildType = @ptrCast(@alignCast(ctx));
                return self.read(buf);
            }
        };
        return .{
            .ptr = readerPtr,
            .readFn = ReaderWrapper.read,
            .contentLength = contentLength,
            .trailersFn = null,
            .resetFn = null,
            .closeFn = null,
        };
    }
};

/// Slice-backed body producer for streaming known-length byte buffers
/// incrementally without copying the buffer.
pub const SliceReader = struct {
    /// Backing slice for a `SliceReader`.
    data: []const u8,
    /// Current read offset within `data`.
    pos: usize = 0,

    /// Initializes a reader over `data` starting at offset zero.
    pub fn init(data: []const u8) SliceReader {
        return .{ .data = data, .pos = 0 };
    }

    /// Copies up to `buf.len` remaining bytes into `buf` and returns the byte count.
    pub fn read(ctx: *anyopaque, buf: []u8) anyerror!usize {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (self.pos >= self.data.len) return 0;
        const available = self.data.len - self.pos;
        const toCopy = @min(available, buf.len);
        @memcpy(buf[0..toCopy], self.data[self.pos .. self.pos + toCopy]);
        self.pos += toCopy;
        return toCopy;
    }

    /// Resets the slice reader to the start of its buffer.
    pub fn reset(ctx: *anyopaque) anyerror!void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.pos = 0;
    }

    /// Builds a `BodySource` borrowing this slice reader and exposing reset.
    pub fn source(self: *SliceReader) BodySource {
        return .{
            .ptr = self,
            .readFn = read,
            .contentLength = self.data.len,
            .trailersFn = null,
            .resetFn = reset,
            .closeFn = null,
        };
    }
};

/// Custom callback-backed body producer.
pub const CallbackReader = struct {
    /// Opaque context pointer passed to the read callback.
    ctx: *anyopaque,
    /// Callback reading body bytes.
    readCb: *const fn (ctx: *anyopaque, buf: []u8) anyerror!usize,
    /// Known body length in bytes, or null when unknown.
    contentLength: ?u64 = null,
    /// Optional callback returning stream trailers.
    trailersCb: ?*const fn (ctx: *anyopaque, a: Allocator) anyerror!?[]const Header = null,
    /// Optional callback resetting the source.
    resetCb: ?*const fn (ctx: *anyopaque) anyerror!void = null,
    /// Optional callback releasing source resources.
    closeCb: ?*const fn (ctx: *anyopaque) void = null,

    /// Builds a `BodySource` from the stored context and callbacks.
    pub fn source(self: *CallbackReader) BodySource {
        return .{
            .ptr = self.ctx,
            .readFn = self.readCb,
            .contentLength = self.contentLength,
            .trailersFn = self.trailersCb,
            .resetFn = self.resetCb,
            .closeFn = self.closeCb,
        };
    }
};

test "bodySource sliceReader incremental reading" {
    var sr = SliceReader.init("Hello, world! Streaming test.");
    const bs = sr.source();
    try std.testing.expectEqual(@as(?u64, 29), bs.contentLength);

    var buf: [8]u8 = undefined;
    const n1 = try bs.read(&buf);
    try std.testing.expectEqual(@as(usize, 8), n1);
    try std.testing.expectEqualStrings("Hello, w", buf[0..n1]);

    const n2 = try bs.read(&buf);
    try std.testing.expectEqual(@as(usize, 8), n2);
    try std.testing.expectEqualStrings("orld! St", buf[0..n2]);

    var rest: [64]u8 = undefined;
    const n3 = try bs.read(&rest);
    try std.testing.expectEqual(@as(usize, 13), n3);
    try std.testing.expectEqualStrings("reaming test.", rest[0..n3]);

    const n4 = try bs.read(&buf);
    try std.testing.expectEqual(@as(usize, 0), n4);

    // Test rewind & replay
    try std.testing.expect(bs.canReset());
    try bs.reset();
    const n5 = try bs.read(&buf);
    try std.testing.expectEqual(@as(usize, 8), n5);
    try std.testing.expectEqualStrings("Hello, w", buf[0..n5]);
}

test "bodySource empty" {
    const bs = BodySource.empty();
    try std.testing.expectEqual(@as(?u64, 0), bs.contentLength);
    var buf: [16]u8 = undefined;
    const n = try bs.read(&buf);
    try std.testing.expectEqual(@as(usize, 0), n);
    const trailers = try bs.getTrailers(std.testing.allocator);
    try std.testing.expect(trailers == null);
    try std.testing.expect(bs.canReset());
    try bs.reset();
}
