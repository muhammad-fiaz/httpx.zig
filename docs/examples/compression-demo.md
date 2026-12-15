# Example: Compression

Demonstrates compressionDemo.zig using the canonical HTTPX API.

## Complete Example

```zig
const std = @import("std");
const httpx = @import("httpx");

fn getHandler(_: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{
        .status = 200,
        .body = "{\"compressed\":false,\"message\":\"compression demo response payload\"}",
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

    // GET with compression (explicit header pairs).
    var response = client.get(url, .{
        .headers = &.{.{ .name = "Accept-Encoding", .value = "gzip, deflate, br" }},
    }) catch |err| {
        std.debug.print("Compression request failed: {s}\n", .{@errorName(err)});
        return;
    };
    defer response.deinit();

    std.debug.print("GET /gzip -> Status: {d}\n", .{response.status});
    std.debug.print("Body length: {d}\n", .{response.body.len});
}
```

## Expected Output

```text
GET /gzip -> Status: 200
Body length: 66
```

The status reflects the live endpoint and the body length varies with the decoded response payload.

## How to Run

```bash
zig build run-compression-demo
```

## Related

* [Getting Started](/guide/getting-started)
* [All Examples](/examples/)
