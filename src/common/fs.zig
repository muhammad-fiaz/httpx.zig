//! Cross-platform filesystem utilities for HTTPX.
//!
//! Provides synchronous file reading, writing, deletion, and path
//! inspection using `std.Io.Dir` and `std.Io.File`. The helpers keep an
//! `Io`-free API because call sites such as TLS asset loading and watcher
//! probes do not thread an `Io` instance through the call chain; each call
//! creates a stack-local single-threaded `std.Io.Threaded`.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;

/// True when building for Windows.
pub const isWin = builtin.os.tag == .windows;

/// Metadata for a file or directory.
pub const Stat = struct {
    /// File size in bytes.
    size: u64,
    /// Last modification time in nanoseconds since the epoch.
    mtimeNs: i128,
    /// True when the path is a directory.
    isDir: bool,
};

/// Writes `content` to `path`, replacing existing contents; fails with `error.WriteFailed`.
pub fn writeFile(path: []const u8, content: []const u8) !void {
    if (comptime builtin.cpu.arch == .wasm32) return error.WriteFailed;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = content }) catch return error.WriteFailed;
}

/// Reads the entire file at `path` into a newly allocated buffer.
/// Rejects directories and files larger than `maxBytes`.
pub fn readFileLimited(allocator: Allocator, path: []const u8, maxBytes: usize) (Allocator.Error || error{ FileNotFound, IsDir, FileTooBig, ReadFailed, UnexpectedEof })![]u8 {
    const st = statPath(path) orelse return error.FileNotFound;
    if (st.isDir) return error.IsDir;
    if (st.size > maxBytes) return error.FileTooBig;

    if (comptime builtin.cpu.arch == .wasm32) return error.ReadFailed;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(maxBytes)) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.FileNotFound => error.FileNotFound,
        error.IsDir => error.IsDir,
        error.StreamTooLong => error.FileTooBig,
        else => error.ReadFailed,
    };
}

/// Reads the entire file at `path` into a newly allocated buffer.
/// Uses the default 256MB safety cap; see readFileLimited for custom caps.
pub fn readFileAlloc(allocator: Allocator, path: []const u8) ![]u8 {
    return readFileLimited(allocator, path, 256 * 1024 * 1024);
}

/// Returns stat metadata for `path`, or `null` when it cannot be queried.
pub fn statPath(path: []const u8) ?Stat {
    if (comptime builtin.cpu.arch == .wasm32) return null;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch return null;
    return Stat{
        .size = st.size,
        .mtimeNs = @intCast(st.mtime.nanoseconds),
        .isDir = st.kind == .directory,
    };
}

/// Returns true if a file or directory exists at `path`.
pub fn fileExists(path: []const u8) bool {
    return statPath(path) != null;
}

/// Deletes the file at `path`, returning `error.DeleteFailed` on failure.
pub fn deleteFile(path: []const u8) !void {
    if (comptime builtin.cpu.arch == .wasm32) return error.DeleteFailed;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    std.Io.Dir.cwd().deleteFile(io, path) catch return error.DeleteFailed;
}

/// Creates a single directory level at `path`, returning `error.CreateDirFailed` on failure.
pub fn createDir(path: []const u8) !void {
    if (comptime builtin.cpu.arch == .wasm32) return error.CreateDirFailed;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    std.Io.Dir.cwd().createDir(io, path, .default_dir) catch return error.CreateDirFailed;
}

/// Deletes the empty directory at `path`, returning `error.DeleteFailed` on failure.
pub fn deleteDir(path: []const u8) !void {
    if (comptime builtin.cpu.arch == .wasm32) return error.DeleteFailed;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    std.Io.Dir.cwd().deleteDir(io, path) catch return error.DeleteFailed;
}

/// Moves `oldPath` to `newPath`, replacing an existing target; fails with `error.RenameFailed`.
pub fn renameFile(oldPath: []const u8, newPath: []const u8) !void {
    if (comptime builtin.cpu.arch == .wasm32) return error.RenameFailed;
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();
    cwd.rename(oldPath, cwd, newPath, io) catch return error.RenameFailed;
}

test "fs write, read, stat, delete" {
    if (builtin.cpu.arch == .wasm32) return;
    const a = std.testing.allocator;
    const testPath = "test_canonical_fs.tmp";
    defer deleteFile(testPath) catch {};

    try writeFile(testPath, "Hello Canonical FS!");
    try std.testing.expect(fileExists(testPath));

    const st = statPath(testPath);
    try std.testing.expect(st != null);
    try std.testing.expectEqual(@as(u64, 19), st.?.size);
    try std.testing.expect(!st.?.isDir);

    const content = try readFileAlloc(a, testPath);
    defer a.free(content);
    try std.testing.expectEqualStrings("Hello Canonical FS!", content);

    try deleteFile(testPath);
    try std.testing.expect(!fileExists(testPath));
}

test "fs readFileLimited enforces size and directory boundaries" {
    if (builtin.cpu.arch == .wasm32) return;
    const a = std.testing.allocator;
    const testPath = "test_canonical_fs_limits.tmp";
    defer deleteFile(testPath) catch {};
    try writeFile(testPath, "0123456789");

    try std.testing.expectError(error.FileTooBig, readFileLimited(a, testPath, 9));
    try std.testing.expectError(error.FileNotFound, readFileLimited(a, "missing_canonical_fs.tmp", 16));
    try std.testing.expectError(error.IsDir, readFileLimited(a, ".", 16));

    // Allocation failure propagates as OutOfMemory.
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, readFileLimited(failing.allocator(), testPath, 16));
}

test "fs supports Unicode UTF-8 filenames, directories, and rename" {
    if (builtin.cpu.arch == .wasm32) return;
    const a = std.testing.allocator;
    const dirPath = "test_unicode_dir_\u{65E5}\u{672C}\u{8A9E}";
    const filePath = dirPath ++ "/r\u{00E9}sum\u{00E9}_\u{1F680}.txt";
    const renamedPath = dirPath ++ "/\u{0444}\u{0430}\u{0439}\u{043B}.txt";
    defer {
        deleteFile(filePath) catch {};
        deleteFile(renamedPath) catch {};
        deleteDir(dirPath) catch {};
    }

    try createDir(dirPath);
    const dirStat = statPath(dirPath);
    try std.testing.expect(dirStat != null);
    try std.testing.expect(dirStat.?.isDir);

    try writeFile(filePath, "Unicode payload");
    try std.testing.expect(fileExists(filePath));

    const st = statPath(filePath);
    try std.testing.expect(st != null);
    try std.testing.expectEqual(@as(u64, 15), st.?.size);
    try std.testing.expect(!st.?.isDir);

    const content = try readFileAlloc(a, filePath);
    defer a.free(content);
    try std.testing.expectEqualStrings("Unicode payload", content);

    try renameFile(filePath, renamedPath);
    try std.testing.expect(!fileExists(filePath));
    try std.testing.expect(fileExists(renamedPath));

    try deleteFile(renamedPath);
    try std.testing.expect(!fileExists(renamedPath));
    try deleteDir(dirPath);
    try std.testing.expect(!fileExists(dirPath));
}
