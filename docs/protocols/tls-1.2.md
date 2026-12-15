# TLS 1.2 client interoperability

The ordinary HTTPS/1.1 client uses Zig's `std.crypto.tls` client. That
transport supports TLS 1.2 and TLS 1.3 and negotiates a version with the
server. httpx does not expose an option to pin TLS 1.2 or inspect the
negotiated version through the high-level HTTP response.

The native `httpx.tls.Client` and `httpx.tls.Server` engines implement TLS
1.3. The native server does not accept TLS 1.2. HTTP/2 over TLS and HTTP/3
over QUIC use the native TLS 1.3 paths.

## Connecting to a TLS 1.2-only endpoint

Use the ordinary HTTPS/1.1 client API and keep certificate verification
enabled. The endpoint must present a certificate trusted by the system root
store. A successful request to an endpoint that offers both TLS 1.2 and TLS
1.3 does not prove which version was negotiated; check the server's TLS
diagnostics when the version matters to an integration.

```zig
var client = httpx.Client.init(allocator, io, .{});
defer client.deinit();

var response = try client.get("https://legacy.example/health", .{
    .httpVersion = .http11,
    .timeoutMs = 10_000,
});
defer response.deinit();

if (response.status != 200) return error.UnhealthyEndpoint;
```

The request uses normal CA and hostname verification. Do not set
`.tls.verify = .none` to work around a certificate failure.

## Version configuration

The removed `httpx.tls.TlsVersion` enum was not connected to a transport
configuration and could not pin the negotiated version. Callers that used it
should omit it; the standard HTTPS/1.1 transport negotiates with the peer,
while the native TLS APIs are TLS 1.3 only.

## Related

* [TLS 1.3](/protocols/tls-1.3)
* [TLS configuration guide](/guide/tls)
* [TLS API](/api/tls)
