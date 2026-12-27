//! Shared DEFLATE-family engine built on `std.compress.flate`.
//!
//! `gzip.zig`, `zlib.zig`, and `deflate.zig` supply the container format while
//! this module owns buffer setup, window allocation, bounded decompression,
//! and error mapping.

const std = @import("std");
const Allocator = std.mem.Allocator;
const flate = std.compress.flate;
const common = @import("common.zig");
const Error = common.Error;
const Container = flate.Container;

/// Compresses `data` into a new buffer with the requested DEFLATE container.
pub fn compress(allocator: Allocator, container: Container, data: []const u8) Error![]u8 {
    const initialCapacity = std.math.add(usize, data.len, 64) catch return Error.OutOfMemory;
    var output = std.Io.Writer.Allocating.initCapacity(allocator, initialCapacity) catch
        return Error.OutOfMemory;
    defer output.deinit();
    const history = allocator.alloc(u8, flate.max_window_len * 2) catch return Error.OutOfMemory;
    defer allocator.free(history);

    var compressor = flate.Compress.init(&output.writer, history, container, .default) catch
        return Error.CorruptData;
    compressor.writer.writeAll(data) catch return Error.CorruptData;
    flate.Compress.finish(&compressor) catch return Error.CorruptData;
    return output.toOwnedSlice() catch Error.OutOfMemory;
}

const BoundedDirectWriter = struct {
    allocator: Allocator,
    writer: std.Io.Writer,
    maxSize: usize,
    tooLarge: bool = false,
    oom: bool = false,

    const vtable: std.Io.Writer.VTable = .{
        .drain = drain,
        .rebase = rebase,
    };

    fn init(allocator: Allocator, hint: usize, maxSize: usize) Error!BoundedDirectWriter {
        const buf: []u8 = if (hint == 0) &.{} else allocator.alloc(u8, hint) catch return Error.OutOfMemory;
        return .{
            .allocator = allocator,
            .writer = .{
                .vtable = &vtable,
                .buffer = buf,
                .end = 0,
            },
            .maxSize = maxSize,
        };
    }

    fn deinit(self: *BoundedDirectWriter) void {
        if (self.writer.buffer.len > 0) self.allocator.free(self.writer.buffer);
        self.writer.buffer = &.{};
        self.writer.end = 0;
    }

    fn grow(self: *BoundedDirectWriter, minCap: usize) std.Io.Writer.Error!void {
        if (self.writer.end > self.maxSize) {
            self.tooLarge = true;
            return error.WriteFailed;
        }
        const cur = self.writer.buffer.len;
        if (minCap <= cur) return;
        const doubled = std.math.mul(usize, @max(cur, 4096), 2) catch minCap;
        // `std.Io.Writer.writableSliceGreedyPreserve` asserts capacity covers
        // `history_len + minimum_len` even when `maxSize` is smaller.
        const hardCap = std.math.add(usize, self.maxSize, flate.history_len + 512) catch std.math.maxInt(usize);
        const target = @min(@max(doubled, minCap), @max(hardCap, minCap));
        const next = self.allocator.realloc(self.writer.buffer, target) catch {
            self.oom = true;
            return error.WriteFailed;
        };
        self.writer.buffer = next;
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *BoundedDirectWriter = @alignCast(@fieldParentPtr("writer", w));
        var total: usize = 0;
        for (data[0 .. data.len - 1]) |s| {
            total = std.math.add(usize, total, s.len) catch {
                self.tooLarge = true;
                return error.WriteFailed;
            };
        }
        const last = data[data.len - 1];
        const tailLen = std.math.mul(usize, last.len, splat) catch {
            self.tooLarge = true;
            return error.WriteFailed;
        };
        total = std.math.add(usize, total, tailLen) catch {
            self.tooLarge = true;
            return error.WriteFailed;
        };
        const need = std.math.add(usize, w.end, total) catch {
            self.tooLarge = true;
            return error.WriteFailed;
        };
        if (need > self.maxSize) {
            self.tooLarge = true;
            return error.WriteFailed;
        }
        try self.grow(need);
        for (data[0 .. data.len - 1]) |s| {
            @memcpy(w.buffer[w.end..][0..s.len], s);
            w.end += s.len;
        }
        for (0..splat) |_| {
            @memcpy(w.buffer[w.end..][0..last.len], last);
            w.end += last.len;
        }
        return total;
    }

    fn rebase(w: *std.Io.Writer, preserve: usize, minimum_len: usize) std.Io.Writer.Error!void {
        const self: *BoundedDirectWriter = @alignCast(@fieldParentPtr("writer", w));
        if (w.end > self.maxSize) {
            self.tooLarge = true;
            return error.WriteFailed;
        }
        const minForAssert = std.math.add(usize, preserve, minimum_len) catch return error.WriteFailed;
        const minForEnd = std.math.add(usize, w.end, minimum_len) catch return error.WriteFailed;
        try self.grow(@max(minForAssert, minForEnd));
    }

    fn toOwnedSlice(self: *BoundedDirectWriter) Error![]u8 {
        if (self.writer.end > self.maxSize) return Error.DecompressedTooLarge;
        const used = self.writer.end;
        const buf = self.writer.buffer;
        if (used == 0) {
            self.deinit();
            return &.{};
        }
        if (used == buf.len) {
            self.writer.buffer = &.{};
            self.writer.end = 0;
            return buf;
        }
        if (self.allocator.remap(buf, used)) |shrunk| {
            self.writer.buffer = &.{};
            self.writer.end = 0;
            return shrunk;
        }
        const exact = self.allocator.dupe(u8, buf[0..used]) catch return Error.OutOfMemory;
        self.allocator.free(buf);
        self.writer.buffer = &.{};
        self.writer.end = 0;
        return exact;
    }
};

/// Decompresses `data` under a hard output bound without materializing output
/// beyond `maxSize`.
///
/// Uses `flate.Decompress` in direct mode so it requires neither a 64 KiB
/// sliding-window stack/heap allocation nor an intermediate copy buffer.
pub fn decompressLimited(allocator: Allocator, container: Container, data: []const u8, maxSize: usize) Error![]u8 {
    if (data.len == 0) return Error.CorruptData;
    var inReader = std.Io.Reader.fixed(data);
    var decomp = flate.Decompress.init(&inReader, container, &.{});
    const est = @min(std.math.mul(usize, data.len, 4) catch 256 * 1024, 256 * 1024);
    const hint = @min(@max(est, 4096), maxSize +| 512);
    var out = try BoundedDirectWriter.init(allocator, hint, maxSize);
    errdefer out.deinit();
    while (true) {
        if (out.writer.end > maxSize) return Error.DecompressedTooLarge;
        const rem = (maxSize - out.writer.end) +| 1;
        const prevSeek = inReader.seek;
        const n = decomp.reader.stream(&out.writer, .limited(rem)) catch |err| switch (err) {
            error.EndOfStream => break,
            error.WriteFailed => {
                if (out.tooLarge) return Error.DecompressedTooLarge;
                if (out.oom) return Error.OutOfMemory;
                return Error.CorruptData;
            },
            error.ReadFailed => return Error.CorruptData,
        };
        if (n == 0 and inReader.seek == prevSeek) break;
    }
    return out.toOwnedSlice();
}

test "flate shared engine honors raw, zlib, and gzip containers" {
    const a = std.testing.allocator;
    const original = "shared flate engine data repeated repeated repeated";
    inline for (.{ Container.raw, Container.zlib, Container.gzip }) |container| {
        const coded = try compress(a, container, original);
        defer a.free(coded);
        const back = try decompressLimited(a, container, coded, original.len);
        defer a.free(back);
        try std.testing.expectEqualStrings(original, back);
        try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, container, coded, original.len - 1));
        try std.testing.expectError(Error.CorruptData, decompressLimited(a, container, coded[0 .. coded.len / 2], original.len));
    }
}

test "flate rejects bombs and handles nested decompression on a 512 KiB stack" {
    const a = std.testing.allocator;
    const zeros = try a.alloc(u8, 2 * 1024 * 1024);
    defer a.free(zeros);
    @memset(zeros, 0);
    const bomb = try compress(a, .gzip, zeros);
    defer a.free(bomb);
    try std.testing.expectError(Error.DecompressedTooLarge, decompressLimited(a, .gzip, bomb, 64 * 1024));

    const payload = try a.alloc(u8, 32 * 1024);
    defer a.free(payload);
    for (payload, 0..) |*b, i| b.* = @intCast((i * 7) & 0x3f);
    const coded = try compress(a, .gzip, payload);
    defer a.free(coded);

    const Runner = struct {
        fn recurse(alloc: Allocator, src: []const u8, expected: []const u8, depth: usize, failed: *std.atomic.Value(bool)) void {
            if (depth == 0) return;
            const out = decompressLimited(alloc, .gzip, src, expected.len) catch {
                failed.store(true, .release);
                return;
            };
            defer alloc.free(out);
            if (!std.mem.eql(u8, out, expected)) {
                failed.store(true, .release);
                return;
            }
            recurse(alloc, src, expected, depth - 1, failed);
        }
    };
    var failed: std.atomic.Value(bool) = .init(false);
    const th = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, Runner.recurse, .{ a, coded, payload, 4, &failed });
    th.join();
    try std.testing.expect(!failed.load(.acquire));
}
