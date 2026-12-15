# Example: Download Custom Progress

Demonstrates downloadCustomProgress.zig using the canonical HTTPX API.

## Complete Example

```zig
const std = @import("std");
const httpx = @import("httpx");

const DownloadObserver = struct {
    taskId: u32,

    fn onProgress(info: httpx.client.download.Progress, userData: ?*const anyopaque) void {
        const self: *const @This() = @ptrCast(@alignCast(userData.?));
        const pct = if (info.percentage) |p| p else 0.0;
        const stateColor: []const u8 = switch (info.state) {
            .completed => "\x1b[32m",
            .downloading => "\x1b[36m",
            .verifying => "\x1b[35m",
            .failed => "\x1b[31m",
            .cancelled => "\x1b[33m",
            .starting => "\x1b[34m",
        };
        const reset = "\x1b[0m";

        var etaBuf: [24]u8 = undefined;
        const etaStr = if (info.etaSeconds) |s|
            std.fmt.bufPrint(&etaBuf, "{d}s", .{s}) catch "unknown"
        else
            "unknown";
        std.debug.print("[Observer Task {d}] State: {s}{s}{s} | Progress: {d:.1}% ({d} bytes) | Speed: {d:.2} KB/s | ETA: {s}\n", .{
            self.taskId,
            stateColor,
            @tagName(info.state),
            reset,
            pct,
            info.downloadedBytes,
            info.speedBps / 1024.0,
            etaStr,
        });
    }
};

fn bytesHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    const data = try ctx.allocator.alloc(u8, 90);
    @memset(data, 'X');
    return .{
        .status = 200,
        .body = data,
        .contentType = "application/octet-stream",
    };
}

fn notFoundHandler(_: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{ .status = 404, .body = "not found" };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
    });
    defer server.deinit();
    try server.router.add(.GET, "/bytes/90", bytesHandler, .{});
    try server.router.add(.GET, "/status/404", notFoundHandler, .{});
    const port = server.localPort();
    const thread = try server.start();

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    // 1. Successful download test
    var urlBuf: [64]u8 = undefined;
    const sampleUrl = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/bytes/90", .{port});

    // The observer must outlive the download call: `userData` is an
    // opaque pointer the progress callback casts back to this type.
    var observer = DownloadObserver{ .taskId = 101 };

    _ = client.download(
        sampleUrl,
        .{
            .path = "downloads/observed_download.bin",
            .progress = .custom,
            .onProgress = DownloadObserver.onProgress,
            .userData = &observer,
            .createDirs = true,
        },
    ) catch |err| {
        std.debug.print("Download error handled: {s}\n", .{@errorName(err)});
        server.requestShutdown();
        thread.join();
        return;
    };

    // 2. Error handling test: 404 Not Found
    const notFoundUrl = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/status/404", .{port});
    _ = client.download(
        notFoundUrl,
        .{
            .path = "downloads/not_found.bin",
            .progress = .quiet,
        },
    ) catch |err| {
        std.debug.print("Correctly caught error for 404: {s}\n", .{
            @errorName(err),
        });
    };

    // 3. Error handling test: Invalid URL
    _ = client.download(
        "http://invalid.nonexistent.domain.xyz12345/nonexistent",
        .{
            .path = "downloads/invalid.bin",
            .progress = .quiet,
            .maxRetries = 0,
        },
    ) catch |err| {
        std.debug.print("Correctly caught network/URL error: {s}\n", .{
            @errorName(err),
        });
    };

    server.requestShutdown();
    thread.join();
}
```

## Expected Output

```text
[Observer Task 101] State: starting | Progress: 0.0% (0 bytes) | Speed: 0.00 KB/s | ETA: unknown
[Observer Task 101] State: downloading | Progress: 100.0% (90 bytes) | Speed: <measured> KB/s | ETA: unknown
[Observer Task 101] State: completed | Progress: 100.0% (90 bytes) | Speed: 0.00 KB/s | ETA: 0s
Correctly caught error for 404: FileNotFound
Correctly caught network/URL error: ConnectionFailed
```

The example uses loopback handlers for the 90-byte success body and 404 case,
then tries an intentionally invalid host. Progress callbacks are emitted at
runtime; measured speed, ETA, and ANSI colors depend on the transfer and
terminal. The 404 and invalid-host error names can vary with platform/network
setup; the output above records one observed run (ANSI codes omitted).

## How to Run

```bash
zig build run-download-custom-progress
```

## Related

* [Getting Started](/guide/getting-started)
* [All Examples](/examples/)
