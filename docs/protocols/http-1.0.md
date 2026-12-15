# HTTP/1.0

The client and server support HTTP/1.0 over TCP and HTTPS. HTTP/1.0 message
bodies use `Content-Length` when present, or the connection close to mark the
end of a response body. Chunked transfer coding is rejected for HTTP/1.0.
Connections close by default; the client and server support the historical
`Connection: keep-alive` extension when both sides request it.

HTTP/1.0 does not require `Host`. The HTTPX client still sends one `Host`
field for interoperability. The server accepts HTTP/1.0 requests without it.
When the client uses native TLS with mutual authentication, it offers the
selected HTTP/1.x version through ALPN, including `http/1.0`.

## Client

Select HTTP/1.0 for one request with `httpVersion`. A request option overrides
the client-level version:

```zig
var client = httpx.Client.init(allocator, io, .{ .httpVersion = .http11 });
defer client.deinit();

var response = try client.get("http://legacy.example/", .{
    .httpVersion = .http10,
});
defer response.deinit();
```

The response owns its headers, body, and decoded JSON arena. Call `deinit`
before the allocator is released.

## Server

HTTP/1.0 is enabled by default. To serve only HTTP/1.0, set
`protocols.preferred`:

```zig
var server = try httpx.Server.init(allocator, io, .{
    .host = "127.0.0.1",
    .port = 8080,
    .protocols = .{ .preferred = .http10 },
});
defer server.deinit();
try server.router.get("/", handler, .{});
server.serve();
```

The server responds using the request's HTTP version and closes an HTTP/1.0
connection unless the request explicitly asks for keep-alive. The
[HTTP/1.0 server example](/examples/http10-server) runs a local client request
with a per-request version override and checks the negotiated response
version.

## Limits

HTTP/1.0 does not provide chunked uploads, pipelining, or protocol-level
compression negotiation. Streaming request bodies therefore need a known
content length; the client rejects an unknown-length source before connecting
instead of sending an ambiguous request. Use HTTP/1.1 or later for chunked or
unknown-length uploads.

## Related

- [HTTP/1.1](/protocols/http-1.1)
- [Request configuration](/guide/requests)
