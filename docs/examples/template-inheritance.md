# HTML Templates: Template Inheritance

Demonstrates template inheritance in HTTPX: creating reusable master layouts with {% block content %} and extending them in child templates with {% extends "base.html" %}.

## Complete Example

```zig
const std = @import("std");
const httpx = @import("httpx");

fn inheritanceHandler(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    return ctx.render("index.html", .{
        .title = "HTTPX Inheritance Demo",
        .heading = "Template Inheritance Works!",
        .description = "This page extends base.html and overrides the content block dynamically.",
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
            .directory = "examples/web/templates/inheritance/templates",
        },
    });
    defer server.deinit();

    try server.get("/", inheritanceHandler);

    const port = server.localPort();
    std.debug.print("Inheritance Template Server listening on http://127.0.0.1:{d}\n", .{port});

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
    std.debug.print("Rendered HTML:\n{s}\n", .{res.body});

    server.stop();
}
```

## Expected Output

```text
Inheritance Template Server listening on http://127.0.0.1:<ephemeral-port>
GET / -> Status 200, Length 968 bytes
Rendered HTML:
<!DOCTYPE html>
<html>
<head>
  <title>HTTPX Inheritance Demo</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; padding: 2rem; margin: 0; }
    header { border-bottom: 1px solid #334155; padding: 1rem 0; margin-bottom: 2rem; }
    header h2 { margin: 0; color: #38bdf8; }
    footer { border-top: 1px solid #334155; padding-top: 1rem; margin-top: 2rem; color: #94a3b8; font-size: 0.9rem; }
    .card { background: #1e293b; padding: 1.5rem; border-radius: 8px; border: 1px solid #334155; }
  </style>
</head>
<body>
  <header>
    <h2>HTTPX Web Framework</h2>
  </header>
  <main>
    
<div class="card">
  <h1>Template Inheritance Works!</h1>
  <p>This page extends base.html and overrides the content block dynamically.</p>
  <p>Status: <span style="color: #4ade80;">Active</span></p>
</div>
  </main>
  <footer>
    <p>Powered by HTTPX &amp; Zig <version from this Zig build></p>
  </footer>
</body>
</html>
```

The output uses CRLF line endings. The port and Zig version depend on the
environment; placeholders above indicate those two values.

Actual port numbers and timings vary with environment allocation.

## How to Run

```bash
zig build run-template-inheritance
```

## Related

* [Server Guide](/guide/routing)
* [All Examples](/examples/)
