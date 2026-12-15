# Example: FTP Download

Attempts to download a file from an FTP server on `127.0.0.1:21`, with progress
reporting and minimum-size verification. Run a compatible FTP service with the
requested anonymous account and file to exercise the successful transfer path.

## Complete Example

```zig
const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var ftp = httpx.client.ftp.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 21,
        .user = "anonymous",
        .password = "anonymous@",
    }) catch |err| {
        std.debug.print("FTP connection (expected without local FTP server): {s}\n", .{@errorName(err)});
        return;
    };
    defer ftp.deinit();

    const res = ftp.download(.{
        .remotePath = "/pub/archive.tar.gz",
        .destinationPath = "downloads/archive.tar.gz",
        .progress = .auto,
        .verify = .{
            .minSize = 10,
        },
    }) catch |err| {
        std.debug.print("FTP download handled: {s}\n", .{@errorName(err)});
        return;
    };

    std.debug.print("FTP download finished: {s} ({d} bytes)\n", .{ httpx.client.download.destinationPath(&res), res.downloadedBytes });
}
```

The allocator and `std.Io` belong to `Client.init`; every later `download`
reuses them. The same client can download multiple files before `deinit`.

## Expected Output

```text
FTP connection (expected without local FTP server): ConnectionFailed
```

When a local FTP service accepts the connection, transfer output depends on its
credentials, remote file, and filesystem permissions. Without one, the example
prints the connection error shown above and exits successfully.

## How to Run

```bash
zig build run-ftp-download
```

## Related

* [Getting Started](/guide/getting-started)
* [All Examples](/examples/)
