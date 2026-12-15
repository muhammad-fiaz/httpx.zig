# HTML Templates: Basic Rendering

Demonstrates the HTTPX native template engine: loading HTML templates, variable substitution, conditionals ({% if %}), loops ({% for %}), and raw safe HTML output.

## Complete Example

```zig
const std = @import("std");
const httpx = @import("httpx");

fn homeHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    return ctx.render("index.html", .{
        .title = "HTTPX Native Templates",
        .message = "Hello from high-performance native Zig templates!",
        .zigVersion = std.fmt.comptimePrint("{f}", .{@import("builtin").zig_version}),
    });
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
        .templates = .{
            .directory = "examples/web/templates/basic/templates",
        },
    });
    defer server.deinit();

    try server.get("/", homeHandler);

    const port = server.localPort();
    std.debug.print("Basic Template Server listening on http://127.0.0.1:{d}\n", .{port});

    const thread = try server.start();
    defer thread.join();

    // Client verification
    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/", .{port});

    var res = try client.get(url, .{});
    defer res.deinit();

    std.debug.print("GET / -> Status {d}, Length {d} bytes\n", .{ res.status, res.body.len });
    for (res.headers) |h| {
        std.debug.print("Header: {s} = {s}\n", .{ h.name, h.value });
    }
    std.debug.print("Body bytes: {any}\n", .{res.body[0..@min(res.body.len, 16)]});
    std.debug.print("Response preview:\n{s}\n", .{res.body[0..@min(res.body.len, 250)]});

    server.stop();
}
```

## Expected Output

```text
Basic Template Server listening on http://127.0.0.1:<ephemeral-port>
GET / -> Status 200, Length 578 bytes
Header: Connection = close
Header: Content-Type = text/html; charset=utf-8
Header: Vary = Accept-Encoding
Header: Content-Encoding = identity
Header: Content-Length = 578
Body bytes: { 60, 33, 68, 79, 67, 84, 89, 80, 69, 32, 104, 116, 109, 108, 62, 13 }
Response preview:
<!DOCTYPE html>
<html>
<head>
  <title>HTTPX Native Templates</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 3rem; margin: 0; }
    h1 { color: #38bdf8; }
    .card { background: 
```

This is the exact 250-byte preview (shown with line breaks for readability); the
program's preview ends partway through the `.card` CSS rule. The port is dynamic.

Actual port numbers and timings vary with environment allocation.

## How to Run

```bash
zig build run-template-basic
```

## Related

* [Server Guide](/guide/routing)
* [All Examples](/examples/)
