# httpx.zig examples

Runnable Zig programs that demonstrate the public `httpx.zig` API. Examples are grouped by use case. Most start a local server on an ephemeral port, exercise it with the built-in client, then shut down cleanly; they do not need internet access.

## Build and run

From the repository root:

```bash
# Check formatting
zig fmt --check src/ examples/

# Compile every example
zig build build-all-examples -j2 --summary all

# Run every runnable example (sequential; long-running signal examples are compile-only)
zig build run-all-examples

# Compile and run one example (step names derive from relative path)
zig build example-client-basicGet
zig build run-client-basicGet
```

Each example owns its runtime resources:

1. Create `std.heap.DebugAllocator(.{})` and defer `deinit()`.
2. Get `allocator` and `io = std.Io.Threaded.global_single_threaded.io()`.
3. Initialize `httpx.Client.init(...)` or `httpx.Server.init(...)` with an options literal.
4. Defer `deinit()` for clients, servers, routers, documents, and results.
5. Start servers with `server.start()` on a background thread and call `server.requestShutdown()` then join.

Examples that write downloads use a `downloads/` directory in the current working directory. Delete it after manual runs if you do not want the files.

## Layout

```text
examples/
├── client/              Basic client requests, headers, pooling, retries, concurrency, streaming, multipart
│   └── downloads/       Download, verification, resume, progress, batch, update
├── server/              Routing, REST/OpenAPI, auth, middleware, cookies, sessions, SSE, testing
│   └── signals/         Default, custom, and manual shutdown-signal handling
├── protocols/           HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3, TLS, mTLS, WebSocket, FTP/FTPS
├── web/                 Static files, embedded assets, SPA fallback, live reload, templates, website
├── parsing/             HTML/XML/feed/robots/sitemap parsing, selectors, extraction, mutation, streaming
├── networking/          DNS resolution/cache, local TCP/UDP sockets
├── development/         Development server, file watcher, manual browser demo server
└── integration/         Full client + server + web integration
```

## Client examples

| File | Build target | Purpose |
|---|---|---|
| `client/basicGet.zig` | `run-simple-get` | Minimal GET request and response reading |
| `client/postJson.zig` | `run-post-json` | POST a JSON body with a local echo server |
| `client/customHeaders.zig` | `run-custom-headers` | Send and inspect custom request/response headers |
| `client/connectionPool.zig` | `run-connection-pool` | Reuse pooled connections across requests |
| `client/redirect.zig` | `run-redirect` | Follow HTTP redirects |
| `client/streaming.zig` | `run-streaming` | Stream a response body through `Response.reader()` |
| `client/multipart.zig` | `run-multipart` | Multipart form-data upload |
| `client/interceptor.zig` | `run-interceptor-example` | Client request/response interceptors |
| `client/concurrent.zig` | `run-concurrent-demo` | Concurrent requests with a worker pool |
| `client/proxy.zig` | `run-proxy-demo` | HTTP proxy configuration and local round trip |
| `client/retry.zig` | `run-retry-demo` | Retry policy with backoff on failures |
| `client/connectivity.zig` | `run-connectivity` | Reachability check using connectivity/socket helpers. Requires outbound network access for public hosts; failures are handled. |
| `client/htmlClient.zig` | `run-html-client` | Fetch HTML and parse the response with the unified parser |
| `client/downloads/basic.zig` | `run-download` | Remote metadata, directory/explicit destinations, existing-file policies |
| `client/downloads/verify.zig` | `run-download-verify` | Atomic verified download, size limits, SHA-256 and checksum manifest parsing |
| `client/downloads/resume.zig` | `run-download-resume` | Partial download resume using range requests |
| `client/downloads/customProgress.zig` | `run-download-custom-progress` | Custom progress callback plus error handling |
| `client/downloads/batch.zig` | `run-download-batch` | Concurrent downloads with a shared client and worker pool |
| `client/downloads/update.zig` | `run-download-update` | Replace existing files with backup and verification |

## Server examples

| File | Build target | Purpose |
|---|---|---|
| `server/simpleServer.zig` | `run-simple-server` | Basic server, route registration, start/stop |
| `server/routing.zig` | `run-routing-demo` | Path/query parameters and HTTP methods |
| `server/customResponses.zig` | `run-custom-responses` | Custom status, headers, bodies, media types |
| `server/bodyParser.zig` | `run-body-parser-server` | Parse JSON and form request bodies |
| `server/restApi.zig` | `run-rest-api` | Typed REST CRUD with OpenAPI/Swagger/ReDoc/Scalar docs |
| `server/openapi.zig` | `run-openapi` | Standalone OpenAPI 3.1 document generation |
| `server/docs.zig` | `run-docs-server` | Serve all documentation UIs and assets |
| `server/graphql.zig` | `run-graphql-server` | GraphQL schema, typed resolvers, GraphiQL IDE |
| `server/authAndErrors.zig` | `run-auth-and-errors` | Bearer/Basic auth, custom 404 and 500 handlers |
| `server/compression.zig` | `run-compression-demo` | Response compression negotiation |
| `server/cors.zig` | `run-cors-server` | CORS middleware preflight and headers |
| `server/rateLimit.zig` | `run-rate-limit-server` | Rate limiter middleware |
| `server/helmet.zig` | `run-helmet-server` | Security headers middleware |
| `server/healthCheck.zig` | `run-health-check` | Liveness and readiness endpoints |
| `server/metrics.zig` | `run-metrics-server` | Metrics snapshots and Prometheus output |
| `server/cookies.zig` | `run-cookie-server` | Set, read, and clear cookies |
| `server/sessions.zig` | `run-session-server` | Session middleware and state |
| `server/sse.zig` | `run-sse-server` | Server-Sent Events stream |
| `server/testing.zig` | `run-server-testing` | `httpx.testing.Server` request/response tests |
| `server/reverseProxy.zig` | `run-server-reverseProxy` | Native `ReverseProxy` upstream forwarding and prefix stripping |
| `server/signals/default.zig` | `run-server-signals` | Server-integrated signal handling (long-running; compile-only in the build matrix) |
| `server/signals/custom.zig` | `run-custom-signals` | Custom signal callback configuration (long-running; compile-only) |
| `server/signals/manual.zig` | `run-manual-signals` | Manual subscription driving `requestShutdown`/`stop` (long-running; compile-only) |

## Protocol examples

| File | Build target | Purpose |
|---|---|---|
| `protocols/http10.zig` | `run-http10-server` | HTTP/1.0 preferred server with loopback version check |
| `protocols/http11Client.zig` | `run-http11-client` | HTTP/1.1 GET with headers and query parameters |
| `protocols/http11Server.zig` | `run-http11-server` | HTTP/1.1 server routes with loopback check |
| `protocols/http2.zig` | `run-http2` | HTTP/2 (h2c), HPACK compression, and stream multiplexing |
| `protocols/http2Tls.zig` | `run-http2-tls` | HTTP/2 over TLS with ALPN |
| `protocols/http3Client.zig` | `run-http3-client` | HTTP/3 request/response over QUIC |
| `protocols/http3Quic.zig` | `run-http3-quic` | Lower-level QUIC handshake and stream transport |
| `protocols/http3ZeroRtt.zig` | `run-http3-0rtt` | TLS 1.3 session resumption and 0-RTT early data |
| `protocols/tlsServer.zig` | `run-tls-server` | HTTPS server and TLS 1.3 client verification |
| `protocols/tlsMtls.zig` | `run-tls-mtls` | Mutual TLS client certificate enforcement |
| `protocols/websocketServer.zig` | `run-websocket-server` | WebSocket echo server |
| `protocols/websocketClient.zig` | `run-websocket-client` | WebSocket client exchange |
| `protocols/ftpServer.zig` | `run-ftp-server` | Local FTP/FTPS test server |
| `protocols/ftpClient.zig` | `run-ftp-client` | FTP listing plus explicit FTPS loopback verification. External FTP host is optional; failures are handled. |

## Web, parsing, networking, development, and integration

| File | Build target | Purpose |
|---|---|---|
| `web/staticFiles.zig` | `run-static-files` | Static mount under `/static` using `examples/web/static` |
| `web/staticEmbedded.zig` | `run-static-embedded` | Embedded static assets |
| `web/spaServer.zig` | `run-spa-server` | SPA fallback to `index.html` with API routes |
| `web/liveReload.zig` | `run-live-reload` | Built-in live-reload injection and watcher |
| `web/templates/basic/main.zig` | `run-template-basic` | Variables in templates |
| `web/templates/inheritance/main.zig` | `run-template-inheritance` | Template inheritance and blocks |
| `web/templates/loops/main.zig` | `run-template-loops` | Loops over collections |
| `web/templates/includes/main.zig` | `run-template-includes` | Partial includes |
| `web/templates/liveReload/main.zig` | `run-template-live-reload` | Template reload workflow |
| `web/templates/jinja/main.zig` | `run-template-jinja` | Jinja-style features |
| `web/website/main.zig` | `run-web-website-main` | Full website example (embedded by default, `--fs` for filesystem assets) |
| `web/jwtRbac.zig` | `run-web-jwtRbac` | Native JWT (HS256) signing/verification and RBAC policy checks |
| `parsing/documents.zig` | `run-parse-html` | HTML/XML/feed/robots/sitemap parsing |
| `parsing/domQuery.zig` | `run-html-select` | CSS selector queries |
| `parsing/extract.zig` | `run-html-extract` | Metadata, links, images, forms extraction |
| `parsing/transform.zig` | `run-html-transform` | DOM mutation and XSS-safe serialization |
| `parsing/streaming.zig` | `run-html-stream` | Streaming HTML parse with bounded memory |
| `parsing/htmlFile.zig` | `run-html-file` | Parse HTML from a file |
| `networking/dns.zig` | `run-dns-demo` | Dual-stack, IPv4-only, and URL DNS resolution (external DNS lookup) |
| `networking/dnsCache.zig` | `run-networking-dnsCache` | Client DNS TTL cache across two requests |
| `networking/dnsRecords.zig` | `run-networking-dnsRecords` | CIDR matching, reverse PTR label formatting, and DNS wire queries |
| `networking/tcpLocal.zig` | `run-tcp-local` | Local TCP socket exchange |
| `networking/udpLocal.zig` | `run-udp-local` | Local UDP datagram exchange |
| `development/developmentServer.zig` | `run-development-server` | Dev server with watcher and incremental document parsing |
| `development/fileWatcher.zig` | `run-file-watcher` | Debounced file watcher events |
| `development/browserDemoServer.zig` | `run-browser-demo-server` | Manual browser/live-reload verification server (long-running) |
| `integration/fullIntegration.zig` | `run-full-integration` | Combined client, server, and web features |

## Platform and network notes

- Loopback examples bind `127.0.0.1` with `port = 0`, so they are safe to run concurrently.
- DNS, connectivity, and the external part of the FTP client need outbound network access; they catch connection failures and do not fail the example when offline.
- Signal examples and `browserDemoServer.zig` run until interrupted; the build marks signal examples compile-only (`run = false`).
- The static and website examples use paths relative to the repository root, so run them from the repository root.
