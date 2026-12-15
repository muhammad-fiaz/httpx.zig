# Custom Headers

Send requests with explicit authentication and tracing headers.

## Example

```zig
const std = @import("std");
const httpx = @import("httpx");

fn headersHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(ctx.allocator);
    try out.appendSlice(ctx.allocator, "{\"headers\":{");
    for (ctx.headers, 0..) |h, i| {
        if (i > 0) try out.appendSlice(ctx.allocator, ",");
        try out.print(ctx.allocator, "\"{s}\":\"{s}\"", .{ h.name, h.value });
    }
    try out.appendSlice(ctx.allocator, "}}");
    return .{
        .status = 200,
        .body = try ctx.allocator.dupe(u8, out.items),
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
    try server.router.add(.GET, "/headers", headersHandler, .{});
    const port = server.localPort();
    const thread = try server.start();
    defer thread.join();

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/headers", .{port});

    // Custom headers
    var response = try client.get(url, .{
        .headers = .{
            .authorization = "Bearer my-token",
            .xCustom = "my-value",
        },
    });
    defer response.deinit();

    std.debug.print("GET /headers -> Status: {d}\n", .{response.status});
    std.debug.print("Body: {s}\n", .{response.body});
}
```

## Expected Output

```text
GET /headers -> Status: 200
Body: {"headers":{"Host":"127.0.0.1:<ephemeral-port>","Authorization":"Bearer my-token","xCustom":"my-value","User-Agent":"httpx/0.2.6","Accept-Encoding":"zstd, br, gzip, deflate"}}
```

`<ephemeral-port>` stands for the operating-system-selected local port.

The status reflects the live endpoint and the echoed body varies with the server's response shape.

## Run

```bash
zig build run-custom-headers
```
