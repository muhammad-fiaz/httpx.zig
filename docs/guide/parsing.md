# Parsing

`httpx.zig` provides a native Zig parsing subsystem for HTML, XML, RSS/Atom/JSON feeds, `robots.txt`, XML sitemaps, CSS selectors, and Jinja2-compatible templates.

## Quick Start

```zig
const std = @import("std");
const httpx = @import("httpx");

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    var parser = httpx.parsing.init(allocator, io, .{});
    var doc = try parser.parseHtml("<html><head><title>Hello</title></head><body><a href=\"/docs\">Docs</a></body></html>");
    defer doc.deinit();

    std.debug.print("Title: {s}\n", .{try doc.title()});
}
```

## Capabilities

- **HTML & XML**: Single-pass DOM parsing with void/raw-text element handling, namespaces, CDATA, and incremental updates (`doc.incrementalUpdate`).
- **CSS Selectors & Extraction**: Query elements (`doc.select`), links, images, forms, and metadata.
- **Feeds, Robots & Sitemaps**: Parse RSS, Atom, JSON Feed, `robots.txt`, and XML sitemaps.
- **Templates**: Native Jinja2-compatible template rendering via `httpx.templates.Engine`.
