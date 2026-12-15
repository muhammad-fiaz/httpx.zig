# Example: Retry

Demonstrates retryDemo.zig using the canonical HTTPX API.

## Complete Example

```zig
const std = @import("std");
const httpx = @import("httpx");

fn getHandler(_: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{
        .status = 200,
        .body = "{\"status\":\"ok\"}",
        .contentType = "application/json",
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
        .limits = .{ .maxConnections = 1 },
    });
    defer server.deinit();
    try server.router.add(.GET, "/get", getHandler, .{});
    const port = server.localPort();
    const thread = try server.start();
    defer thread.join();

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/get", .{port});

    // Simple retry loop
    var attempts: u32 = 0;
    while (attempts < 3) : (attempts += 1) {
        var response = client.get(url, .{}) catch |err| {
            std.debug.print("Attempt {d} failed: {s}\n", .{ attempts + 1, @errorName(err) });
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(10), .awake) catch {};
            continue;
        };
        defer response.deinit();
        std.debug.print("GET /get (with retries) -> Status: {d}\n", .{response.status});
        return;
    }
    std.debug.print("All retries exhausted\n", .{});
}
```

## Expected Output

```text
GET /get (with retries) -> Status: 200
```

On transient failure the loop instead prints `Attempt 1 failed: <ErrorName>` lines (and sleeps 1000 ms between attempts), ending with `All retries exhausted` if all 3 attempts fail. Status codes and error names vary with network conditions.

## How to Run

```bash
zig build run-retry-demo
```

## Related

* [Getting Started](/guide/getting-started)
* [All Examples](/examples/)
