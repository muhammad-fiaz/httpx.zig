# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.7+  | :white_check_mark: |
| < 0.2.7 | :x: Deprecated (please upgrade to latest) |

Versions 0.2.7 and newer receive active security patches and updates.
Versions below 0.2.7 are deprecated and will not receive security fixes.
Users running versions earlier than 0.2.7 should upgrade to the latest release.

---

## Security Features

`httpx.zig` includes the following built-in security mechanisms:

### TLS & Encryption

- **Native TLS 1.3 (RFC 8446) and TLS 1.2 (RFC 5246) engines** for client and server. TLS 1.3 is the default; `minVersion` / `maxVersion` select TLS 1.2. No `std.crypto.tls` delegation or C TLS runtime is used.
- **Key exchange**: X25519MLKEM768, X25519, and P-256 for TLS 1.3; X25519 and P-256 ECDHE for TLS 1.2
- **AEAD cipher suites**: TLS 1.3 offers AES-128-GCM/SHA-256, AES-256-GCM/SHA-384, and ChaCha20-Poly1305. TLS 1.2 offers ECDHE-ECDSA and ECDHE-RSA with AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305.
- **ALPN negotiation** (RFC 7301) for automatic protocol selection
- **X.509 certificate parsing** and chain verification
- **mTLS** (mutual TLS) support for client certificate authentication
- Custom CA trust stores with system, custom, combined, and self-signed modes

### HTTP Security

- **CRLF injection defense** in header values and request paths
- **Path traversal rejection** in static file serving and template loading (safe relative-path resolution)
- **Request size limits** via `maxBody` configuration (default 8 MB)
- **Connection limits** via `maxConnections` to prevent resource exhaustion

### Authentication & Authorization

- **Bearer token extraction** and validation helpers
- **Basic authentication** parsing and verification
- **CSRF token generation and verification** helpers
- **Security headers (Helmet)** middleware for HSTS, X-Frame-Options, CSP, etc.

### Network Security

- **DNS resolution with caching** and concurrent lookup coalescing
- **Rate limiting** middleware to prevent brute-force and DDoS
- **SOCKS5 proxy** support for privacy-preserving connections
- **Connection pooling** with stale-connection eviction

### Data Integrity

- **Chunked transfer encoding** with proper termination validation
- **Content-Length enforcement** to prevent body injection
- **Multipart form parsing** with boundary validation (RFC 2046)
- **Cookie security** with proper attribute handling

---

## Recent Hardening

The following behavior is security-relevant and is enforced by the current code:

- **Digest authentication** rejects duplicate parameters and unknown algorithms. MD5 is disabled by default and requires `VerifyOptions{ .allow_md5 = true }`.
- **Digest nonces** are stateless; replay within the nonce lifetime is not detected. Applications that need replay protection must supply their own nonce store.
- **HTTP Range headers** that are malformed or unsupported are ignored and the full representation is served. Only a valid unsatisfiable byte range returns `416`.
- **HTTP/3 control frames** are limited to 64 KiB. Oversized HEADERS frames are rejected before their payload is buffered.
- **WebSocket extensions** reject empty, duplicate-separator, and trailing parameters. Compressed messages are bounded by both the inflate limit and `maxMsgBytes`.
- **WebSocket close frames** require a valid close code and at most 123 bytes of UTF-8 reason text; invalid reasons are rejected instead of truncated.
- **DNS responses** must have QR=1 and opcode=0. Authoritative responses (AA=1) are accepted. CNAME chains are filtered for private or loopback targets.
- **TLS version and certificate limits**: TLS 1.3 `CertificateVerify` supports ECDSA P-256 and RSA-PSS RSAE SHA-256 with RSA keys up to 4096 bits; RSA-PSS-SHA384, ECDSA P-384, and Ed25519 are not implemented. TLS 1.3 tickets/resumption support AES-128-GCM/SHA-256, AES-256-GCM/SHA-384 (48-byte SHA-384 PSK), and ChaCha20-Poly1305/SHA-256; 0-RTT early data supports both SHA-256 and SHA-384 early secrets. TLS 1.2 supports ECDHE-ECDSA and ECDHE-RSA suites with session-ID resumption and RFC 5077 stateless session tickets (ticket keys configured by the server; tickets are AEAD-sealed with lifetime and ALPN/suite/EMS binding). The high-level HTTP client session cache stores and automatically offers TLS 1.3 and TLS 1.2 tickets for HTTPS over HTTP/1.1 and HTTP/2; HTTP/3 uses TLS 1.3 tickets only, and TLS 1.2 does not support 0-RTT. There is no insecure fallback.
- **Independent TLS review**: the native TLS 1.2/1.3 implementation has not had an independent cryptographic security review. Changes and specialist interoperability validation require qualified security reviewers before those limitations are marked resolved. See `docs/content/docs/protocols/tls.mdx#tracked-tls-limitations`.
- **TLS `.none`** skips all certificate and hostname verification, including IP SAN checks. It is documented as insecure and is not a production mode.
- **Windows UDP receive timeouts** are not supported for AFD sockets. DNS uses a raw Winsock fallback path.
- **zstd** may allocate up to the configured maximum window unless `decompressLimited` is used.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly.

### Where to Report

Preferred reporting method:

- **GitHub Security Advisory** (private, recommended for sensitive issues)
  https://github.com/muhammad-fiaz/httpx.zig/security/advisories/new

Other supported options:

- Open an issue on the repository
  https://github.com/muhammad-fiaz/httpx.zig/issues
- Create a Pull Request if you have already resolved the issue
  (avoid including sensitive exploit details in the PR description)

### What to Include

When reporting a vulnerability, please include:

- Affected version(s)
- Clear description of the issue
- Steps to reproduce (if applicable)
- Potential impact or severity
- Suggested fix or mitigation (optional)

### Response Timeline

- **Acknowledgement**: within 48 hours
- **Initial review**: within 5-7 business days
- **Resolution**: depends on severity and complexity
- **Disclosure**: coordinated disclosure after fix is released

### Accepted vs Declined Reports

**Accepted:**
- A fix will be released for supported versions
- A security advisory will be published
- Credit will be given upon request

**Declined:**
- Issues affecting unsupported or deprecated versions (< 0.2.7)
- Expected or documented behavior
- Issues already fixed in a newer release
- Reports without sufficient detail to reproduce

---

## Security Best Practices for Users

When using `httpx.zig` in production:

1. **Always use HTTPS** in production (avoid `.verify = .none` in production)
2. **Set `maxConnections`** to prevent resource exhaustion
3. **Enable rate limiting** for public-facing endpoints
4. **Use the Helmet middleware** to set security headers
5. **Validate and sanitize** all user input before processing
6. **Keep httpx.zig updated** to the latest supported version
7. **Use mTLS** for service-to-service communication when possible

---

Thank you for helping keep this project secure.
