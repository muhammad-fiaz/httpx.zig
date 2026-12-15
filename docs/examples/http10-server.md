# Example: HTTP/1.0 server

Demonstrates an HTTP/1.0-only loopback server and a client request through the
public HTTPX API. The client is configured for HTTP/1.1 by default; the request
overrides that default and verifies that the response uses HTTP/1.0.

## Complete Example

```zig
//! Minimal HTTP/1.0 server with a loopback client check.
//!
//! Run with: `zig build run-http10-server`

const std = @import("std");
const httpx = @import("httpx");

fn hello(_: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{
        .status = 200,
        .body = "served over HTTP/1.0",
        .contentType = "text/plain; charset=utf-8",
    };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .protocols = .{ .preferred = .http10 },
        .limits = .{ .maxConnections = 1 },
    });
    defer server.deinit();
    try server.router.get("/", hello, .{});

    const port = server.localPort();
    const thread = try server.start();
    var joined = false;
    defer if (!joined) {
        server.stop();
        thread.join();
    };

    var client = httpx.Client.init(allocator, io, .{ .httpVersion = .http11 });
    defer client.deinit();
    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/", .{port});

    var response = try client.get(url, .{ .httpVersion = .http10 });
    defer response.deinit();
    if (response.version != .http10) return error.UnexpectedHttpVersion;

    thread.join();
    joined = true;
    std.debug.print("HTTP/1.0 {d}: {s}\n", .{ response.status, response.body });
}
```

The port is selected by the operating system, so the example does not require
a fixed local port. The server handles one connection; HTTP/1.0 closes it after
the response unless keep-alive is explicitly requested.

## Expected Output

```text
HTTP/1.0 200: served over HTTP/1.0
```

The response body and status come from the local route. The program returns an
error instead of printing the success line if startup, the request, or the
HTTP-version check fails.

## How to Run

From the repository root:

```bash
zig build run-http10-server
```

No certificate, environment variable, or external service is needed. The
standalone source is `examples/http10Server.zig`.

## Related

- [Getting Started](/guide/getting-started)
- [HTTP/1.0 protocol guide](/protocols/http-1.0)
- [All Examples](/examples/)
