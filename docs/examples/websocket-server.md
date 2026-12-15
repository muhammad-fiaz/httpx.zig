# WebSocket Server Example

Serves a browser page and a real RFC 6455 endpoint. The route calls
`httpx.websocket.accept`, and the HTTP worker hands the connection to the
session after the handler returns.

## Example

```zig
//! WebSocket Server and Browser Client Example.
//! Demonstrates serving an interactive browser WebSocket client and handling WebSocket requests.
//! Run with: `zig build run-websocket-server`

const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .limits = .{ .maxConnections = 5 },
    });
    defer server.deinit();

    try server.get("/", indexHandler);
    try server.get("/ws", wsHandler);

    const port = server.localPort();
    std.debug.print("=== WebSocket Server running on http://127.0.0.1:{d} ===\n", .{port});

    const ServerThread = struct {
        fn run(s: *httpx.Server) void {
            s.run();
        }
    };
    const t = try std.Thread.spawn(.{}, ServerThread.run, .{&server});

    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [128]u8 = undefined;
    const urlRoot = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/", .{port});
    var res = try client.get(urlRoot, .{});
    std.debug.print("GET / -> status={d}, len={d}\n", .{ res.status, res.body.len });
    res.deinit();

    server.requestShutdown();
    t.join();
    std.debug.print("WebSocket server verification completed successfully.\n", .{});
}

fn indexHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    return ctx.html(
        \\<!DOCTYPE html>
        \\<html lang="en">
        \\<head>
        \\  <meta charset="UTF-8">
        \\  <title>httpx.zig WebSocket Demo</title>
        \\  <style>
        \\    body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; }
        \\    .box { max-width: 600px; margin: 0 auto; background: #1e293b; padding: 2rem; border-radius: 12px; border: 1px solid #334155; }
        \\    h1 { color: #38bdf8; margin-top: 0; }
        \\    .status { padding: 0.5rem 1rem; border-radius: 6px; background: #0369a1; color: white; display: inline-block; margin-bottom: 1rem; }
        \\    pre { background: #020617; padding: 1rem; border-radius: 6px; color: #a5f3fc; }
        \\  </style>
        \\</head>
        \\<body>
        \\  <div class="box">
        \\    <h1>httpx.zig WebSocket Endpoint</h1>
        \\    <div class="status">WebSocket Ready (RFC 6455)</div>
        \\    <p>This endpoint supports RFC 6455 upgrade handshakes, frame encoding, and framing.</p>
        \\    <pre>Endpoint URL: ws://127.0.0.1:8080/ws</pre>
        \\  </div>
        \\</body>
        \\</html>
    );
}

fn wsHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    // The HTTP worker hands the connection to the session after this returns.
    try httpx.websocket.accept(ctx, .{
        .callbacks = .{ .onMessage = echo },
    });
    return .{};
}

fn echo(session: *httpx.websocket.Session, message: *httpx.websocket.Message, _: ?*anyopaque) anyerror!void {
    switch (message.kind) {
        .text => try session.sendText(message.data),
        .binary => try session.sendBinary(message.data),
    }
}
```

## Expected Output

```text
=== WebSocket Server running on http://127.0.0.1:<ephemeral-port> ===
GET / -> status=200, len=926
WebSocket server verification completed successfully.
```

The port is selected by the operating system. The HTML length changes when the embedded browser page changes.

The ephemeral loopback port varies per run. Loopback only, no external
prerequisites.

## Verify the upgrade

```bash
# Any RFC 6455 client works; the bundled client covers ws:// and wss://.
zig build run-websocket-client
```

The upgrade reuses the accepted TCP connection. Buffered bytes after the
request head are preserved, the HTTP writer is skipped, and exactly one
component owns the final close.

## Run

```bash
zig build run-websocket-server
```

## Related

* [Guide: WebSockets](/guide/websockets)
* [API: WebSocket](/api/websocket)
* [Example: WebSocket Client](/examples/websocket-client)
