<div align="center">
<img  height="200" alt="android-chrome-512x512" src="https://github.com/user-attachments/assets/3ffd4bcf-31e8-480f-b767-3a781baa1566" />
    
<h1>HTTPX.Zig</h1>


<a href="https://muhammad-fiaz.github.io/httpx.zig/"><img src="https://img.shields.io/badge/docs-muhammad--fiaz.github.io-blue" alt="Documentation"></a>
<a href="https://ziglang.org/"><img src="https://img.shields.io/badge/Zig-0.17.0-orange.svg?logo=zig" alt="Zig Version"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig"><img src="https://img.shields.io/github/stars/muhammad-fiaz/httpx.zig" alt="GitHub stars"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig/issues"><img src="https://img.shields.io/github/issues/muhammad-fiaz/httpx.zig" alt="GitHub issues"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig/pulls"><img src="https://img.shields.io/github/issues-pr/muhammad-fiaz/httpx.zig" alt="GitHub pull requests"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig"><img src="https://img.shields.io/github/last-commit/muhammad-fiaz/httpx.zig" alt="GitHub last commit"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig"><img src="https://img.shields.io/github/license/muhammad-fiaz/httpx.zig" alt="License"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig/actions/workflows/ci.yml"><img src="https://github.com/muhammad-fiaz/httpx.zig/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<img src="https://img.shields.io/badge/platforms-linux%20%7C%20windows%20%7C%20macos-blue" alt="Supported Platforms">
<a href="https://github.com/muhammad-fiaz/httpx.zig/actions/workflows/github-code-scanning/codeql"><img src="https://github.com/muhammad-fiaz/httpx.zig/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a>
<a href="https://github.com/muhammad-fiaz/httpx.zig/releases/latest"><img src="https://img.shields.io/github/v/release/muhammad-fiaz/httpx.zig?label=Latest%20Release&style=flat-square" alt="Latest Release"></a>
<a href="https://github.com/sponsors/muhammad-fiaz"><img src="https://img.shields.io/badge/Sponsor-GitHub-pink?style=social&logo=github" alt="GitHub Sponsors"></a>
<a href="https://hits.sh/muhammad-fiaz/httpx.zig/"><img src="https://hits.sh/muhammad-fiaz/httpx.zig.svg?label=Visitors&extraCount=0&color=green" alt="Repo Visitors"></a>

<p><em>A Fast, High-Performance HTTP Client and Server Library for Zig.</em></p>

<b><a href="https://muhammad-fiaz.github.io/httpx.zig/">Website</a> |
<a href="https://muhammad-fiaz.github.io/httpx.zig/docs/">Documentation</a> |
<a href="https://muhammad-fiaz.github.io/httpx.zig/docs/api/">API Reference</a> |
<a href="https://muhammad-fiaz.github.io/httpx.zig/docs/getting-started/">Quick Start</a> |
<a href="CONTRIBUTING.md">Contributing</a></b>

</div>

`httpx.zig` is a modern, high-performance HTTP library for Zig, providing everything needed to build fast and reliable networked applications, including HTTP clients, servers, APIs, web services, reverse proxies, and full-stack websites.


> [!TIP]
> If you build with httpx.zig, make sure to give it a ⭐ star.

---

<details>
<summary><strong>Table of Contents</strong> (click to expand)</summary>

- [Why Use httpx.zig?](#why-use-httpxzig)
- [Prerequisites](#prerequisites)
- [Supported Platforms](#supported-platforms)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Performance](#performance)
- [Contributing](#contributing)
- [License](#license)

</details>

---

## Why Use httpx.zig?

**One native Zig networking library for HTTP/1.0–HTTP/3, TLS 1.2/1.3, WebSockets, DNS, and web services.**

- **Full native HTTP & TLS stack:** HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3 (QUIC), TLS 1.2, TLS 1.3, mTLS, and ALPN implemented natively in Zig with no C TLS runtime or `std.http` delegation.
- **Client and server in one package:** Connection pooling, persistent RFC 9111 caching (`stale-if-error`, custom backends), streaming uploads/downloads, proxies (HTTP CONNECT, SOCKS4/4a, SOCKS5/5h), and reverse proxy middleware.
- **Complete web & API toolkit:** Typed routing, middleware (CORS, Helmet, CSRF, rate limiting, JWT, RBAC), OpenAPI 3.1 + offline Swagger UI/ReDoc/Scalar/GraphiQL, GraphQL, RPC (JSON-RPC, gRPC/gRPC-Web, ConnectRPC, tRPC, XML-RPC), WebSockets (with auto-reconnect), SSE, and templates.
- **Networking, parsing & observability:** Typed DNS records (`A`/`AAAA`/`CNAME`/`MX`/`TXT`/`NS`/`SRV`/`PTR`), DoT/DoH, Happy Eyeballs, CIDR, Unix domain sockets, HTML/XML DOM & streaming SAX parsing, zstd/Brotli/gzip/deflate, Prometheus metrics, and W3C tracing.
- **Explicit Zig discipline:** Caller-provided allocators, explicit `std.Io`, `zigantic`-validated `.{}` defaults, and 32-bit/64-bit cross-platform support (Windows, Linux, macOS, BSD, and WebAssembly).

See [Feature Coverage](https://muhammad-fiaz.github.io/httpx.zig/docs/reference/feature-coverage/) for the full `httpx.zig` vs `std.http` matrix.

---

<details>
<summary><strong>Similar Zig Projects</strong> (click to expand)</summary>

- For **environment variables and `.env` parsing**, check out [env.zig](https://github.com/muhammad-fiaz/env.zig).
- For **TUI (Terminal User Interface)** support, check out [tui.zig](https://github.com/muhammad-fiaz/tui.zig).
- For **ZON file format** support, check out [zon.zig](https://github.com/muhammad-fiaz/zon.zig).
- For **spinners, loading indicators, and progress bars**, check out [loaders.zig](https://github.com/muhammad-fiaz/loaders.zig).
- For **terminal colors and text styling**, check out [tint.zig](https://github.com/muhammad-fiaz/tint.zig).
- For **Model Context Protocol (MCP)** support, check out [mcp.zig](https://github.com/muhammad-fiaz/mcp.zig).
- For **API framework** support, check out [api.zig](https://github.com/muhammad-fiaz/api.zig).
- For **web framework** support, check out [zix](https://github.com/muhammad-fiaz/zix).
- For **archive handling and compression**, check out [archive.zig](https://github.com/muhammad-fiaz/archive.zig).
- For **compression file formats**, check out [zigx](https://github.com/muhammad-fiaz/zigx).
- For **CUDA** support, check out [cuda.zig](https://github.com/muhammad-fiaz/cuda.zig).
- For **simplified `build.zig` configuration**, check out [buildx.zig](https://github.com/muhammad-fiaz/buildx.zig).
- For **SQLite with a Zig-native implementation**, check out [sqlite.zig](https://github.com/muhammad-fiaz/sqlite.zig).
- For **file downloading**, check out [downloader.zig](https://github.com/muhammad-fiaz/downloader.zig).
- For **update checking and automatic updates**, check out [updater.zig](https://github.com/muhammad-fiaz/updater.zig).
- For **numerical computing**, check out [num.zig](https://github.com/muhammad-fiaz/num.zig).
- For **logging**, check out [logly.zig](https://github.com/muhammad-fiaz/logly.zig).
- For **data validation and serialization**, check out [zigantic](https://github.com/muhammad-fiaz/zigantic).
- For **UUID** support, check out [uuid.zig](https://github.com/muhammad-fiaz/uuid.zig).
- For **key-value database** support, check out [zkv.zig](https://github.com/muhammad-fiaz/zkv.zig).
- For **Brotli compression**, check out [brotli.zig](https://github.com/muhammad-fiaz/brotli.zig).
- For **Zstandard (Zstd) compression**, check out [zstd.zig](https://github.com/muhammad-fiaz/zstd.zig).
- For **Tree-sitter** integration, check out [tree-sitter.zig](https://github.com/muhammad-fiaz/tree-sitter.zig).
- For **regular expressions**, check out [regex.zig](https://github.com/muhammad-fiaz/regex.zig).
- For **Markdown Parsing & Rendering**, check out [markdown.zig](https://github.com/muhammad-fiaz/markdown.zig)

</details>

---

<details>
<summary><strong>Features</strong> (click to expand)</summary>

| Feature | Documentation | Description |
|---------|---------------|-------------|
| **HTTP/1.0 – HTTP/3** | [Protocols](https://muhammad-fiaz.github.io/httpx.zig/docs/protocols/) | Native HTTP/1.0, HTTP/1.1, HTTP/2 (HPACK, multiplexing), and HTTP/3 (QUIC, QPACK, 0-RTT) client and server runtimes. |
| **TLS 1.2 & TLS 1.3** | [TLS](https://muhammad-fiaz.github.io/httpx.zig/docs/protocols/tls/) | Native Zig TLS 1.3 and TLS 1.2 client/server, mTLS, ALPN, configurable cipher suites, session tickets, and PSK resumption. |
| **HTTP Client & Pooling** | [Client](https://muhammad-fiaz.github.io/httpx.zig/docs/client/) | Connection pooling, retries, redirects, cookies, streaming uploads/downloads, and `Client.batch` multiplexing. |
| **HTTP Caching** | [Caching](https://muhammad-fiaz.github.io/httpx.zig/docs/client/caching/) | RFC 9111 private/shared cache with `ETag`/`304` revalidation, `Vary`, `stale-if-error`, JSON/file persistence, and pluggable `StorageBackend`. |
| **Server & Routing** | [Server](https://muhammad-fiaz.github.io/httpx.zig/docs/server/) | Pattern routing, typed parameters, groups, static files, SPA fallback, templates, and `ReverseProxy` middleware. |
| **Auth & Security** | [Security](https://muhammad-fiaz.github.io/httpx.zig/docs/security/) | Basic, Bearer, Digest, JWT (HS256/384/512), RBAC policies, CORS, Helmet, CSRF, rate limiting, and webhook HMAC verification. |
| **WebSockets & SSE** | [WebSockets](https://muhammad-fiaz.github.io/httpx.zig/docs/server/websockets/) | RFC 6455 WebSocket client/server with permessage-deflate and `ReconnectingClient`, plus Server-Sent Events. |
| **DNS & Networking** | [DNS](https://muhammad-fiaz.github.io/httpx.zig/docs/networking/dns/) | Typed DNS (`A`/`AAAA`/`CNAME`/`MX`/`TXT`/`NS`/`SRV`/`PTR`), DoT (RFC 7858), DoH (RFC 8484), Happy Eyeballs, CIDR, TCP, UDP, and Unix domain sockets. |
| **Proxies & SOCKS** | [Proxies](https://muhammad-fiaz.github.io/httpx.zig/docs/networking/proxies-and-socks/) | HTTP CONNECT proxy with `Proxy-Authorization` and SOCKS4/4a/5/5h tunneling with remote DNS delegation. |
| **Parsing & Compression** | [Parsing](https://muhammad-fiaz.github.io/httpx.zig/docs/parsing/) | HTML/XML DOM, incremental SAX `StreamParser`, CSS selectors, RSS/Atom/JSON feeds, sitemaps, and gzip/deflate/Brotli/Zstandard codecs. |
| **REST, OpenAPI & RPC** | [REST & OpenAPI](https://muhammad-fiaz.github.io/httpx.zig/docs/server/rest-and-openapi/) | OpenAPI 3.1, offline Swagger UI/ReDoc/Scalar/GraphiQL, GraphQL, and JSON-RPC/gRPC/ConnectRPC/tRPC/XML-RPC codecs. |
| **Observability & Testing** | [Observability](https://muhammad-fiaz.github.io/httpx.zig/docs/observability/) | Prometheus `/metrics`, W3C Trace Context, structured logging, `httpx.testing.Server`, and mock/recording transports. |

</details>


---

<details>
<summary><strong>Prerequisites and Supported Platforms</strong> (click to expand)</summary>

<br>

## Prerequisites

| Requirement | Version | Notes |
|-------------|---------|-------|
| **Zig** | **0.17.0+** (`0.17.1` tested in CI) | Download from [ziglang.org](https://ziglang.org/download/) |
| **Operating System** | Windows 10+, Linux, macOS | Cross-platform networking support |

> [!IMPORTANT]
> **Zig 0.17.0 or newer is required.** This library targets Zig 0.17 (`0.17.1` verified in CI) using the `std.Io` interface.

---

## Supported Platforms

| Platform | x86_64 (64-bit) | aarch64 (ARM64) | x86 (32-bit) |
|----------|-----------------|-----------------|--------------|
| **Linux** | Yes | Yes | Yes |
| **Windows** | Yes | Yes | Yes |
| **macOS** | Yes | Yes (Apple Silicon) | No |

32-bit macOS (`x86-macos`) is not supported because Zig 0.17's standard library
does not implement that target. Use `x86_64-macos` or `aarch64-macos`.

### Cross-Compilation

```bash
# Build for Linux ARM64 from Windows
zig build -Dtarget=aarch64-linux

# Build for Windows from Linux
zig build -Dtarget=x86_64-windows

# Build for macOS Apple Silicon from Linux
zig build -Dtarget=aarch64-macos

# Build for 32-bit Windows
zig build -Dtarget=x86-windows
```

</details>

---

## Installation

### Method 1: Zig Fetch (Recommended)

**Latest Release (v0.2.7)**

```bash
zig fetch --save https://github.com/muhammad-fiaz/httpx.zig/archive/refs/tags/0.2.7.tar.gz
```

> [!NOTE]
> **httpx.zig** requires Zig **0.17.0+**.
>
> For documentation matching older releases of `httpx.zig`, checkout that release's tag and generate local documentation using `zig build docs`, which emits native HTML documentation into `zig-out/docs/`.

---

<details>
<summary><strong>Method 2: Latest Beta / Development Build</strong> (click to expand)</summary>

Use this for the latest beta development build from the GitHub `main` branch:

```bash
zig fetch --save git+https://github.com/muhammad-fiaz/httpx.zig.git
```

</details>

---

<details>
<summary><strong>Method 3: Manual `build.zig.zon` Configuration</strong> (click to expand)</summary>

```zig
.dependencies = .{
    .httpx = .{
        .url = "https://github.com/muhammad-fiaz/httpx.zig/archive/refs/tags/0.2.7.tar.gz",
        .hash = "...", // Run `zig fetch --save <url>` to generate the hash.
    },
},
```

</details>

---

<details>
<summary><strong>Method 4: Local Source Checkout</strong> (click to expand)</summary>

```bash
git clone https://github.com/muhammad-fiaz/httpx.zig.git
cd httpx.zig
zig build
```

To use a local checkout from another project:

```zig
.dependencies = .{
    .httpx = .{
        .path = "../httpx.zig",
    },
},
```

</details>

---

### Wire into `build.zig`

```zig
const httpx_dep = b.dependency("httpx", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("httpx", httpx_dep.module("httpx"));
```
---

## Quick Start

A concise HTTP server and client example in a single program:

```zig
const std = @import("std");
const httpx = @import("httpx");

fn hello(_: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{
        .status = 200,
        .body = "hello from httpx.zig",
        .contentType = "text/plain",
    };
}

fn echo(ctx: *httpx.router.Context) anyerror!httpx.router.Response {
    return .{
        .status = 200,
        .body = ctx.body,
        .contentType = "application/json",
    };
}

pub fn main() !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const io = std.Io.Threaded.global_single_threaded.io();

    // Start HTTP server on an ephemeral port
    var server = try httpx.Server.init(allocator, io, .{
        .host = "127.0.0.1",
        .port = 0,
    });
    defer server.deinit();

    try server.router.add(.GET, "/hello", hello, .{});
    try server.router.add(.POST, "/echo", echo, .{});

    const port = server.localPort();
    const thread = try server.start();
    defer {
        server.requestShutdown();
        thread.join();
    }

    // Initialize HTTP client
    var client = httpx.Client.init(allocator, io, .{});
    defer client.deinit();

    var urlBuf: [64]u8 = undefined;

    // GET request
    const get_url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/hello", .{port});
    var res1 = try client.get(get_url, .{});
    defer res1.deinit();
    std.debug.print("GET {s} -> {d}: {s}\n", .{ get_url, res1.status, res1.bytes() });

    // POST request with JSON
    const post_url = try std.fmt.bufPrint(&urlBuf, "http://127.0.0.1:{d}/echo", .{port});
    var res2 = try client.post(post_url, .{
        .json = .{ .message = "hello", .status = "ok" },
    });
    defer res2.deinit();
    std.debug.print("POST {s} -> {d}: {s}\n", .{ post_url, res2.status, res2.bytes() });
}
```
---
## Performance

<p align="center">
  <img
    src="https://github.com/user-attachments/assets/e1bf1b1c-ab9d-4d53-8e20-ec669ccca762"
    alt="HTTPX.Zig v0.2.7 performance benchmarks"
    width="600"
  />
</p>


---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, formatting, test commands, and documentation workflows:

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure formatting and tests pass (`zig fmt --check src/ examples/` and `zig build test --summary all`)
5. Submit a pull request

---

## License

MIT License - see [LICENSE](LICENSE) for details.
