import {
  type FeatureEntry,
  ext,
  httpxSrc,
  na,
  no,
  par,
  stdSrc,
  sup,
} from './types';

export const CORE_FEATURES: readonly FeatureEntry[] = [
  // A. HTTP protocols
  {
    id: 'http-10-client',
    name: 'HTTP/1.0 client',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http1/http10/writer.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Parses HTTP/1.0 responses; sends HTTP/1.1 requests'),
    },
  },
  {
    id: 'http-10-server',
    name: 'HTTP/1.0 server',
    category: 'http-protocols',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Server.zig')),
    },
  },
  {
    id: 'http-11-client',
    name: 'HTTP/1.1 client',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'http-11-server',
    name: 'HTTP/1.1 server',
    category: 'http-protocols',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Server.zig')),
    },
  },
  {
    id: 'http-2-client',
    name: 'HTTP/2 client',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http2/transport.zig'), 'Native Zig RFC 9113 + HPACK'),
      'std.http': no(),
    },
  },
  {
    id: 'http-2-server',
    name: 'HTTP/2 server',
    category: 'http-protocols',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http2/connection.zig'), 'Native Zig RFC 9113 + HPACK'),
      'std.http': no(),
    },
  },
  {
    id: 'http-3-client',
    name: 'HTTP/3 client',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http3/transport.zig'), 'Native Zig HTTP/3 + QPACK over QUIC'),
      'std.http': no(),
    },
  },
  {
    id: 'http-3-server',
    name: 'HTTP/3 server',
    category: 'http-protocols',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http3/connection.zig'), 'Native Zig HTTP/3 + QPACK over QUIC'),
      'std.http': no(),
    },
  },
  {
    id: 'quic-client',
    name: 'QUIC client',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/quic/connection.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'quic-server',
    name: 'QUIC server',
    category: 'http-protocols',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/quic/transport.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'http-version-negotiation',
    name: 'HTTP version negotiation',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/common/alpn.zig'), 'ALPN for h3/h2/http/1.1/http/1.0'),
      'std.http': no(),
    },
  },
  {
    id: 'http-upgrade',
    name: 'HTTP upgrade',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/handshake.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Server supports WebSocket upgrade handling'),
    },
  },
  {
    id: 'keep-alive',
    name: 'Keep-alive',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig'), 'Server defaults to keepAlive = false; opt-in via config'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'connection-reuse',
    name: 'Connection reuse',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/pool.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'request-streaming',
    name: 'Request streaming',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/body.zig'), 'BodySource / CallbackReader'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'Streaming request writer'),
    },
  },
  {
    id: 'response-streaming',
    name: 'Response streaming',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'ResponseSink streaming across H1/H2/H3'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'std.Io.Writer streaming'),
    },
  },
  {
    id: 'chunked-transfer',
    name: 'Chunked transfer encoding',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http1/common/parser.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/ChunkParser.zig')),
    },
  },
  {
    id: 'http-trailers',
    name: 'Trailers',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'H1 chunked, H2, and H3 trailers'),
      'std.http': par('stdlib', stdSrc('std/http/HeaderIterator.zig'), 'Parser marks trailer headers'),
    },
  },
  {
    id: 'range-requests',
    name: 'Range requests',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/downloads.zig'), 'Resumable Range downloads & static file serving'),
      'std.http': no('Manual Range header only'),
    },
  },
  {
    id: 'content-negotiation',
    name: 'Content negotiation',
    category: 'http-protocols',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/negotiate.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'redirect-handling',
    name: 'Redirect handling',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), '301/302/303/307/308 with maxRedirects'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'retry-policies',
    name: 'Retry policies',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'request-cancellation',
    name: 'Request cancellation',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'Atomic cancel flags'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io cancellation only'),
    },
  },
  {
    id: 'request-timeouts',
    name: 'Request timeouts',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'timeoutMs on client and server'),
      'std.http': no('No built-in client request deadline'),
    },
  },
  {
    id: 'connection-timeouts',
    name: 'Connection timeouts',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'streaming-timeouts',
    name: 'Streaming timeouts',
    category: 'http-protocols',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'ResponseStream.setReadTimeoutMs() total deadline plus per-chunk socket timeouts'),
      'std.http': no(),
    },
  },
  {
    id: 'proxy-support-http',
    name: 'Proxy support',
    category: 'http-protocols',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'HTTP CONNECT, SOCKS4/4a, SOCKS5/5h'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'http_proxy / https_proxy fields'),
    },
  },
  {
    id: 'reverse-proxy',
    name: 'Reverse proxy support',
    category: 'http-protocols',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/middleware/proxy.zig'), 'ReverseProxy middleware with hop-by-hop stripping and X-Forwarded-* headers'),
      'std.http': no(),
    },
  },

  // B. TLS and HTTPS
  {
    id: 'native-tls12-client',
    name: 'Native TLS 1.2 client',
    category: 'tls-https',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls12/client.zig'), 'RFC 5246 ECDHE-ECDSA/RSA AEAD, ECDSA P-256/P-384, Ed25519, RSA <= 4096-bit, EMS, SCSV, mTLS, session-ID & RFC 5077 tickets; interop-tested (Go/OpenSSL), pending independent cryptographic audit'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'Uses std.crypto.tls.Client (TLS 1.2 / 1.3)'),
    },
  },
  {
    id: 'native-tls12-server',
    name: 'Native TLS 1.2 server',
    category: 'tls-https',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls12/server.zig'), 'RFC 5246 ECDHE-ECDSA/RSA AEAD, ECDSA P-256/P-384, Ed25519, RSA <= 4096-bit (non-CRT/non-blinded), EMS, mTLS, tickets; interop-tested (Go/OpenSSL), pending independent cryptographic audit'),
      'std.http': no(),
    },
  },
  {
    id: 'native-tls13-client',
    name: 'Native TLS 1.3 client',
    category: 'tls-https',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/client.zig'), 'RFC 8446 + X25519MLKEM768/X25519/P-256; ECDSA P-256/P-384, Ed25519, RSA <= 4096-bit; interop-tested (Go/OpenSSL), pending independent cryptographic audit'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'Via std.crypto.tls.Client'),
    },
  },
  {
    id: 'native-tls13-server',
    name: 'Native TLS 1.3 server',
    category: 'tls-https',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/server.zig'), 'RFC 8446 ECDSA P-256/P-384, Ed25519, RSA <= 4096-bit (non-CRT/non-blinded) identity; interop-tested (Go/OpenSSL), pending independent cryptographic audit'),
      'std.http': no(),
    },
  },
  {
    id: 'https-client',
    name: 'HTTPS client',
    category: 'tls-https',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'Native TLS 1.3 by default; TLS 1.2 selectable with `minVersion` / `maxVersion`'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'https-server',
    name: 'HTTPS server',
    category: 'tls-https',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig'), 'Native TLS 1.3 by default; TLS 1.2 selectable via `.tls.minVersion` / `maxVersion` (single-socket dispatch)'),
      'std.http': no(),
    },
  },
  {
    id: 'mtls',
    name: 'Mutual TLS (mTLS)',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/server.zig'), 'Native TLS 1.3 client & server'),
      'std.http': no(),
    },
  },
  {
    id: 'tls-sni',
    name: 'SNI',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/handshake.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'Client SNI via std.crypto.tls.Client'),
    },
  },
  {
    id: 'tls-alpn',
    name: 'ALPN',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/common/alpn.zig'), 'Native TLS 1.3 and TLS 1.2 client & server (RFC 7301)'),
      'std.http': no('No ALPN hook in std.crypto.tls.Client'),
    },
  },
  {
    id: 'cert-validation',
    name: 'Certificate validation',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/common/verification.zig'), 'RFC 5280 chain, validity, CA & SAN validation; OCSP/SCT parsers separate (no live CRL/OCSP fetch during handshake)'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'hostname-verification',
    name: 'Hostname verification',
    category: 'tls-https',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/common/verification.zig'), 'RFC 6125 DNS + IP-literal SAN'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'system-trust-store',
    name: 'System trust store',
    category: 'tls-https',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/common/trust.zig'), 'Windows, Linux, macOS'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'ca_bundle.rescan'),
    },
  },
  {
    id: 'custom-trust-store',
    name: 'Custom trust store',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/common/trust.zig'), 'PEM/DER custom CA anchors'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'Custom ca_bundle'),
    },
  },
  {
    id: 'session-resumption',
    name: 'Session resumption',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/session.zig'), 'PSK resumption for SHA-256/SHA-384 suites + 0-RTT replay cache'),
      'std.http': no(),
    },
  },
  {
    id: 'session-tickets',
    name: 'Session tickets',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/session.zig'), 'TLS 1.3 SHA-256 and SHA-384 suites: TicketKeys + NewSessionTicket capture. TLS 1.2: RFC 5077 TicketKeys, issuance, renewal, capture, resumption; HTTP/1.1 and HTTP/2 cache reuse'),
      'std.http': no(),
    },
  },
  {
    id: 'tls-version-negotiation',
    name: 'TLS version negotiation',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/client.zig'), 'minVersion/maxVersion negotiation across native TLS 1.3 and TLS 1.2'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'TLS 1.2 and 1.3'),
    },
  },
  {
    id: 'configurable-cipher-suites',
    name: 'Configurable cipher suites',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/client.zig'), 'Configurable tls13CipherSuites and tls12CipherSuites across native TLS 1.3 and TLS 1.2'),
      'std.http': no(),
    },
  },
  {
    id: 'cert-key-loading',
    name: 'Certificate and private key loading',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/server.zig'), 'PEM/DER/PKCS#12 for ECDSA P-256/P-384, Ed25519, and RSA <= 4096-bit (non-CRT/non-blinded signing)'),
      'std.http': no('Client-only trust bundle'),
    },
  },
  {
    id: 'tls-handshake-timeouts',
    name: 'TLS handshake timeouts',
    category: 'tls-https',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/tls/tls13/client.zig'), 'Explicit ConnectOptions.handshakeTimeoutMs applied to TLS 1.2/1.3 handshakes'),
      'std.http': no(),
    },
  },

  // C. WebSockets
  {
    id: 'ws-client',
    name: 'WebSocket client',
    category: 'websockets',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/client.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-server',
    name: 'WebSocket server',
    category: 'websockets',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/server.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Upgrade helpers only, no frame codec'),
    },
  },
  {
    id: 'wss-client',
    name: 'Secure WebSocket client (WSS)',
    category: 'websockets',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/client.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'wss-server',
    name: 'Secure WebSocket server (WSS)',
    category: 'websockets',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/server.zig'), 'Over native TLS 1.3 server'),
      'std.http': no(),
    },
  },
  {
    id: 'ws-upgrade-handshake',
    name: 'HTTP upgrade handshake',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/handshake.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Server upgrade handshake helper only'),
    },
  },
  {
    id: 'ws-text-frames',
    name: 'Text frames',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/frame.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-binary-frames',
    name: 'Binary frames',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/frame.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-fragmentation',
    name: 'Fragmentation',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/frame.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-ping-pong',
    name: 'Ping and pong',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/session.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-close-handshake',
    name: 'Close handshake',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/session.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-subprotocol',
    name: 'Subprotocol negotiation',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/client.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-extension-negotiation',
    name: 'Extension negotiation',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/deflate.zig'), 'permessage-deflate'),
      'std.http': no(),
    },
  },
  {
    id: 'ws-permessage-compression',
    name: 'Per-message compression',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/deflate.zig'), 'RFC 7692 permessage-deflate'),
      'std.http': no(),
    },
  },
  {
    id: 'ws-message-limits',
    name: 'Message size limits',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/session.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ws-streaming-messages',
    name: 'Streaming messages',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/session.zig'), 'Session.sendFragment() and sendStream() across RFC 6455 continuation frames'),
      'std.http': no(),
    },
  },
  {
    id: 'ws-timeouts',
    name: 'WebSocket connection timeouts',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/session.zig'), 'Session.Config readMs/writeMs/closeMs and dynamic setTimeouts()'),
      'std.http': no(),
    },
  },
  {
    id: 'ws-auto-reconnect',
    name: 'Automatic reconnection',
    category: 'websockets',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/reconnect.zig'), 'ReconnectingClient with capped exponential backoff'),
      'std.http': no(),
    },
  },
  {
    id: 'ws-concurrent',
    name: 'Concurrent WebSocket connections',
    category: 'websockets',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig')),
      'std.http': no(),
    },
  },

  // D. SOCKS and proxy protocols
  {
    id: 'socks4',
    name: 'SOCKS4',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/socks/v4.zig'), 'IPv4 literals only'),
      'std.http': no(),
    },
  },
  {
    id: 'socks4a',
    name: 'SOCKS4a',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/socks/v4.zig'), 'Remote DNS hostname extension'),
      'std.http': no(),
    },
  },
  {
    id: 'socks5',
    name: 'SOCKS5 (local DNS)',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/socks/v5.zig'), 'RFC 1928 local DNS'),
      'std.http': no(),
    },
  },
  {
    id: 'socks5h',
    name: 'SOCKS5h (proxy-side DNS)',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'remoteDns = true for socks5h://'),
      'std.http': no(),
    },
  },
  {
    id: 'socks5-auth',
    name: 'SOCKS5 authentication',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/socks/v5.zig'), 'RFC 1929 username/password + no-auth'),
      'std.http': no(),
    },
  },
  {
    id: 'socks5-connect',
    name: 'SOCKS5 TCP CONNECT',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/socks/v5.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'socks5-udp-associate',
    name: 'SOCKS5 UDP ASSOCIATE',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/socks/v5.zig'), 'RFC 1928 udpAssociate() plus encodeUdpDatagram/decodeUdpDatagram'),
      'std.http': no(),
    },
  },
  {
    id: 'http-proxy',
    name: 'HTTP proxy',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'http_proxy field'),
    },
  },
  {
    id: 'https-proxy',
    name: 'HTTPS proxy',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'TLS-wrapped https:// CONNECT proxy tunneling via openTlsProxyTunnel()'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'https_proxy field'),
    },
  },
  {
    id: 'http-connect-tunnel',
    name: 'HTTP CONNECT tunneling',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'proxy-auth',
    name: 'Proxy authentication',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'Proxy-Authorization Basic from URL userinfo'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'proxy-dns-remote',
    name: 'Proxy-side DNS resolution',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'socks5h:// and socks4a://'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Delegated via HTTP proxy authority'),
    },
  },
  {
    id: 'proxy-dns-local',
    name: 'Local DNS resolution (proxy)',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'socks5:// and socks4://'),
      'std.http': no(),
    },
  },
  {
    id: 'proxy-chaining',
    name: 'Proxy chaining',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'Multi-hop Client.Config.proxyChain and dialChain() across HTTP/HTTPS/SOCKS4/SOCKS5 hops'),
      'std.http': no(),
    },
  },
  {
    id: 'proxy-bypass-rules',
    name: 'Proxy bypass rules (NO_PROXY)',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'shouldBypassProxy (exact, suffix, wildcard, :port)'),
      'std.http': no(),
    },
  },
  {
    id: 'proxy-env-config',
    name: 'Environment-based proxy config',
    category: 'socks-proxy',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig'), 'EnvConfig + selectStrategyFromEnv (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY)'),
      'std.http': no(),
    },
  },

  // E. DNS and name resolution
  {
    id: 'dns-resolution',
    name: 'DNS resolution',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io.net.HostName'),
    },
  },
  {
    id: 'dns-ipv4',
    name: 'IPv4 resolution',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'resolveA'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io.net'),
    },
  },
  {
    id: 'dns-ipv6',
    name: 'IPv6 resolution',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'resolveAAAA'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io.net'),
    },
  },
  {
    id: 'dns-a',
    name: 'A records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'dns-aaaa',
    name: 'AAAA records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'dns-cname',
    name: 'CNAME records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Typed resolveCNAME() and Client.resolveCNAME()'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-mx',
    name: 'MX records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Typed MxRecord decoding and preference-sorted resolveMX()'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-txt',
    name: 'TXT records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Multi-chunk RFC 1035 TXT decoding and resolveTXT()'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-ns',
    name: 'NS records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Typed NS RDATA decoding and resolveNS()'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-srv',
    name: 'SRV records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Typed SrvRecord decoding and priority/weight-sorted resolveSRV()'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-ptr',
    name: 'PTR records',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Typed PTR decoding, resolvePTR(), and arpaPtrName() for IPv4/IPv6'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-caching',
    name: 'DNS caching',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/cache.zig'), 'Single-flight cache'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-ttl',
    name: 'TTL expiration',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/cache.zig'), 'ttlMs default 60,000'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-negative-caching',
    name: 'Negative caching',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/cache.zig'), 'negativeTtlMs default 5,000'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-custom-resolvers',
    name: 'Custom DNS resolvers',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Configurable nameserver & injectable LookupFn'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-udp',
    name: 'DNS over UDP',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'dns-tcp',
    name: 'DNS over TCP',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), '2-byte framed fallback on UDP truncation'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-doh',
    name: 'DNS over HTTPS (DoH)',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig'), 'RFC 8484 Client.queryDoh() supporting POST and GET application/dns-message'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-dot',
    name: 'DNS over TLS (DoT)',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'RFC 7858 queryDot() over native TLS 1.2/1.3 (port 853)'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-async',
    name: 'Asynchronous resolution',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/resolve.zig'), 'Resolver.lookupAsync() returning cancellable std.Io.Future plus single-flight DNS cache'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-timeouts',
    name: 'Resolution timeouts',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'DNS_QUERY_TIMEOUT_MS = 5000'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-concurrent',
    name: 'Concurrent resolution',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/cache.zig'), 'Synchronized single-flight deduplication'),
      'std.http': no(),
    },
  },
  {
    id: 'dns-fallback',
    name: 'Resolver fallback',
    category: 'dns-resolution',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'Multi-nameserver fallback (.nameservers) plus UDP -> TCP fallback on TC bit'),
      'std.http': no(),
    },
  },
  {
    id: 'happy-eyeballs',
    name: 'Happy Eyeballs',
    category: 'dns-resolution',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/resolve.zig'), 'RFC 8305 family interleaving and dialHappyEyeballs() staggered parallel TCP racing'),
      'std.http': no(),
    },
  },

  // F. HTTP caching
  {
    id: 'cache-response',
    name: 'HTTP response caching',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-rfc9111',
    name: 'RFC 9111 compliance',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'RFC 9111 Sections 3, 4, 5 plus RFC 5861 stale-while-revalidate and stale-if-error'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-memory',
    name: 'In-memory caching',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-persistent',
    name: 'Persistent caching',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'exportJson/importJson and saveToFile/loadFromFile persistence'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-control',
    name: 'Cache-Control',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'parseCacheControl'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-expires',
    name: 'Expires',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Expires - Date freshness'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-etag',
    name: 'ETag',
    category: 'http-caching',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/static.zig'), 'Client revalidation + server static ETags'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-last-modified',
    name: 'Last-Modified',
    category: 'http-caching',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-if-none-match',
    name: 'If-None-Match',
    category: 'http-caching',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-if-modified-since',
    name: 'If-Modified-Since',
    category: 'http-caching',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-conditional',
    name: 'Conditional requests',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-revalidation',
    name: 'Cache revalidation (304)',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-expiration',
    name: 'Cache expiration',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-eviction',
    name: 'Cache eviction (LRU)',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Bounded maxEntries & maxBytes'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-invalidation',
    name: 'Cache invalidation',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'POST/PUT/DELETE/PATCH invalidate'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-vary',
    name: 'Vary header',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cache-private',
    name: 'Private caching',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Default shared = false'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-shared',
    name: 'Shared caching',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Opt-in shared = true'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-swr',
    name: 'Stale-while-revalidate',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'lookupStaleWhileRevalidate() returning stale representation and conditional validators (RFC 5861)'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-sie',
    name: 'Stale-if-error',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Automatic RFC 5861 stale-if-error fallback on transport and 5xx errors'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-limits',
    name: 'Configurable cache limits',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'maxEntries, maxBytes'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-custom-backend',
    name: 'Custom cache backends',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Pluggable StorageBackend vtable via saveToBackend/loadFromBackend'),
      'std.http': no(),
    },
  },
  {
    id: 'cache-concurrent',
    name: 'Concurrent cache access',
    category: 'http-caching',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cache.zig'), 'Thread-safe mutex synchronization'),
      'std.http': no(),
    },
  },
];
