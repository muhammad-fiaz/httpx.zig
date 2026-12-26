/**
 * Verified wire-protocol configuration and engine schemas derived from
 * src/protocols/http1/common/parser.zig, src/protocols/http2/connection.zig,
 * src/protocols/http3/connection.zig, src/protocols/quic/connection.zig,
 * src/protocols/tls/client.zig, src/protocols/tls/server.zig,
 * src/client/ftp.zig, and src/server/ftp.zig.
 */

export interface Http1ParserOptions {
  /**
   * Accept single `\n` line endings instead of strictly requiring CRLF (`\r\n`).
   * @defaultValue false
   * @remarks `bool`
   */
  allowLfLineEndings?: boolean;
}

export interface Http2Settings {
  /**
   * HPACK dynamic table maximum size in octets (`SETTINGS_HEADER_TABLE_SIZE`).
   * @defaultValue 4096
   * @remarks `u32`
   */
  headerTableSize?: number;
  /**
   * Whether peer server push is permitted (`SETTINGS_ENABLE_PUSH`).
   * @defaultValue 1
   * @remarks `u32`
   */
  enablePush?: number;
  /**
   * Maximum concurrent active HTTP/2 streams (`SETTINGS_MAX_CONCURRENT_STREAMS`).
   * @defaultValue 100
   * @remarks `u32`
   */
  maxConcurrentStreams?: number;
  /**
   * Initial per-stream flow-control window in octets (`SETTINGS_INITIAL_WINDOW_SIZE`). Connection window stays fixed at `65535`.
   * @defaultValue 65_535
   * @remarks `u32`
   */
  initialWindowSize?: number;
  /**
   * Largest accepted single HTTP/2 frame payload (`SETTINGS_MAX_FRAME_SIZE`).
   * @defaultValue 16_384
   * @remarks `u32`
   */
  maxFrameSize?: number;
  /**
   * Maximum decoded header list byte budget (`SETTINGS_MAX_HEADER_LIST_SIZE`). Encoded HEADERS+CONTINUATION retains cap at 256 KiB; rapid-reset protection closes above `1000` resets.
   * @defaultValue 65_536
   * @remarks `u32`
   */
  maxHeaderListSize?: number;
}

export interface Http3ConnectionConfig {
  /**
   * Local HTTP/3 connection endpoint role: `.client` (even stream IDs) or `.server` (odd stream IDs).
   * @defaultValue .client
   * @remarks `Role`
   * @fumadocsType `.client | .server`
   */
  role?: 'client' | 'server';
}

export interface QuicConnectionConfig {
  /**
   * QUIC idle connection timeout in milliseconds.
   * @defaultValue 30_000
   * @remarks `u64`
   */
  maxIdleMs?: number;
  /**
   * Initial connection-level data window (`MAX_DATA`, max `(1 << 62) - 1`).
   * @defaultValue 1 << 20
   * @remarks `u64`
   */
  initialMaxData?: number;
  /**
   * Initial flow-control limit on locally opened bidirectional streams.
   * @defaultValue 65_535
   * @remarks `u64`
   */
  initialMaxStreamDataBidiLocal?: number;
  /**
   * Initial flow-control limit on peer-opened bidirectional streams.
   * @defaultValue 65_535
   * @remarks `u64`
   */
  initialMaxStreamDataBidiRemote?: number;
  /**
   * Initial flow-control limit on unidirectional control and QPACK streams.
   * @defaultValue 65_535
   * @remarks `u64`
   */
  initialMaxStreamDataUni?: number;
  /**
   * Initial maximum concurrent bidirectional streams (`1 << 60` max).
   * @defaultValue 128
   * @remarks `u64`
   */
  initialMaxStreamsBidi?: number;
  /**
   * Initial maximum concurrent unidirectional streams.
   * @defaultValue 128
   * @remarks `u64`
   */
  initialMaxStreamsUni?: number;
  /**
   * Maximum UDP payload size in bytes (`1200..1500` on raw QUIC config; server HTTP/3 allows up to `65527`).
   * @defaultValue 1472
   * @remarks `usize`
   */
  maxUdpPayload?: number;
  /**
   * Connection role: `.client` or `.server`.
   * @defaultValue .client
   * @remarks `Role`
   * @fumadocsType `.client | .server`
   */
  role?: 'client' | 'server';
  /**
   * QUIC wire version (`0x00000001` for QUIC v1 RFC 9000; QUIC v2 negotiation also supported).
   * @defaultValue 0x00000001
   * @remarks `u32`
   */
  version?: number;
  /**
   * Issue QUIC Retry packets with integrity tags and address-validation tokens on Initial packets.
   * @defaultValue false
   * @remarks `bool`
   */
  retry?: boolean;
  /**
   * Disable connection migration via peer transport parameter `disable_active_migration`.
   * @defaultValue false
   * @remarks `bool`
   */
  disableActiveMigration?: boolean;
  /**
   * Optional 32-byte key authenticating Retry address-validation tokens.
   * @defaultValue null
   * @remarks `?[32]u8`
   */
  retryKey?: unknown | null;
}

export interface TlsClientConfig {
  /**
   * Server certificate validation policy: `.caBundle` (system/PEM trust), `.none` (disable checks), or `.customBundle`.
   * @defaultValue .caBundle
   * @remarks `VerifyMode`
   * @fumadocsType `.caBundle | .none | .customBundle`
   */
  verify?: 'caBundle' | 'none' | 'customBundle';
  /**
   * Optional custom PEM CA certificate string borrowed for the client lifetime.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  caPem?: string | null;
  /**
   * Optional client certificate chain PEM for mutual TLS (`mTLS`).
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  clientCertPem?: string | null;
  /**
   * Optional client private key PEM matching `clientCertPem`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  clientKeyPem?: string | null;
  /**
   * Offered ALPN protocol tokens (`&.{ .h2, .@"http/1.1" }`).
   * @defaultValue &.{ .h2, .@"http/1.1" }
   * @remarks `[]const alpn.Protocol`
   */
  alpn?: string[];
  /**
   * Ordered AEAD cipher suites offered for TLS 1.3 connections.
   * @defaultValue &.{ .AES_128_GCM_SHA256, .AES_256_GCM_SHA384, .CHACHA20_POLY1305_SHA256 }
   * @remarks `[]const CipherSuite`
   */
  tls13CipherSuites?: string[];
  /**
   * Ordered AEAD cipher suites offered for TLS 1.2 connections (ECDHE-ECDSA and ECDHE-RSA).
   * @defaultValue &tls12.cipher.DEFAULT_SUITES
   * @remarks `[]const tls12.cipher.CipherSuite`
   */
  tls12CipherSuites?: string[];
  /**
   * Requests OCSP stapling (`status_request`, RFC 6066/8446) in ClientHello.
   * @defaultValue true
   * @remarks `bool`
   */
  requestOcspStaple?: boolean;
  /**
   * Fails the handshake if the server does not staple a valid fresh OCSP response.
   * @defaultValue false
   * @remarks `bool`
   */
  requireOcspStaple?: boolean;
  /**
   * Requests Certificate Transparency SCTs (`signed_certificate_timestamp`, RFC 6962) in ClientHello.
   * @defaultValue true
   * @remarks `bool`
   */
  requestSct?: boolean;
  /**
   * Underlying transport mode (`.auto`, etc.). `allowTruncation` and `session`/`captureSession` are accepted on per-connection `ConnectOptions`.
   * @defaultValue .auto
   * @remarks `Transport`
   */
  transport?: string;
}

export interface TlsServerConfig {
  /**
   * Server X.509 certificate chain PEM string or file path.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  certificatePem?: string | null;
  /**
   * Server private key PEM string or file path (PKCS#8 / EC / RSA). Zeroed on cleanup.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  privateKeyPem?: string | null;
  /**
   * Optional SNI callback selecting per-hostname `CertPair` dynamically (`certSelector`).
   * @defaultValue null
   * @remarks `?CertSelector`
   */
  certSelector?: unknown | null;
  /**
   * Advertised ALPN protocols in preference order.
   * @defaultValue &alpn.DEFAULT_TCP_PREFERENCE
   * @remarks `[]const alpn.Protocol`
   */
  alpn?: string[];
  /**
   * Mutual TLS client certificate requirement: `.disabled`, `.optional`, or `.required`.
   * @defaultValue .disabled
   * @remarks `ClientAuthMode`
   * @fumadocsType `.disabled | .optional | .required`
   */
  clientAuth?: 'disabled' | 'optional' | 'required';
  /**
   * Custom trusted CA chain PEM verifying client certificates when `clientAuth != .disabled`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  clientCaPem?: string | null;
  /**
   * Optional stateless session ticket encryption keys for TLS 1.3 and RFC 5077 TLS 1.2 (`TicketKeys`).
   * @defaultValue null
   * @remarks `?TicketKeys`
   */
  ticketKeys?: unknown | null;
  /**
   * Issued `NewSessionTicket` lifetime in seconds.
   * @defaultValue 7200
   * @remarks `u32`
   */
  ticketLifetimeSecs?: number;
  /**
   * Maximum TLS 1.3 0-RTT early-data bytes advertised in `NewSessionTicket` (`0` disables 0-RTT).
   * @defaultValue 0
   * @remarks `u32`
   */
  maxEarlyData?: number;
  /**
   * Bounded capacity of the server-side anti-replay cache for 0-RTT `ClientHello` tickets.
   * @defaultValue 1024
   * @remarks `u32`
   */
  replayWindowCapacity?: number;
  /**
   * Allow fallback plaintext HTTP detection on listener ports when true.
   * @defaultValue false
   * @remarks `bool`
   */
  allowPlainHttp?: boolean;
  /**
   * Minimum TLS protocol version accepted. Defaults to TLS 1.3. TLS 1.2 supports ECDSA P-256/P-384, Ed25519, and RSA certificates.
   * @defaultValue .tls13
   * @remarks `Version`
   * @fumadocsType `.tls12 | .tls13`
   */
  minVersion?: 'tls12' | 'tls13';
  /**
   * Maximum TLS protocol version accepted. Defaults to `.tls13`.
   * @defaultValue .tls13
   * @remarks `Version`
   * @fumadocsType `.tls12 | .tls13`
   */
  maxVersion?: 'tls12' | 'tls13';
  /**
   * Optional DER-encoded OCSP response stapled to the leaf certificate when requested by the client.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  ocspResponseDer?: string | null;
  /**
   * Optional serialized RFC 6962 `SignedCertificateTimestampList` attached to the leaf certificate when requested.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  sctListBytes?: string | null;
}

export interface FtpClientOptions {
  /**
   * FTP/FTPS server hostname or IP literal (non-empty, max `256` bytes).
   * @remarks `[]const u8`
   */
  host: string;
  /**
   * FTP control channel port.
   * @defaultValue 21
   * @remarks `u16`
   */
  port?: number;
  /**
   * Login username used when `autoLogin = true` or by the managed `Downloader`.
   * @defaultValue "anonymous"
   * @remarks `[]const u8`
   */
  user?: string;
  /**
   * Login password used when `autoLogin = true` or by the managed `Downloader`.
   * @defaultValue "anonymous@"
   * @remarks `[]const u8`
   */
  password?: string;
  /**
   * Upgrade control and data connections with explicit FTPS (`AUTH TLS` + `PBSZ 0` + `PROT P`). Never silently downgrades to plaintext.
   * @defaultValue false
   * @remarks `bool`
   */
  secure?: boolean;
  /**
   * Certificate validation policy for FTPS: `.caBundle`, `.none`, or `.customBundle`.
   * @defaultValue .caBundle
   * @remarks `TlsVerifyMode`
   */
  tlsVerify?: 'caBundle' | 'none' | 'customBundle';
  /**
   * Optional custom PEM CA certificate chain for FTPS peer verification.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  tlsCaPem?: string | null;
  /**
   * Protect passive data channels with `PROT P` (`false` switches to `PROT C` clear data channel).
   * @defaultValue true
   * @remarks `bool`
   */
  protPrivate?: boolean;
  /**
   * Control and data socket inactivity timeout in milliseconds (`0` disables timeout).
   * @defaultValue 30_000
   * @remarks `u31`
   */
  timeoutMs?: number;
  /**
   * Automatically send `USER`/`PASS` and `TYPE I` during `init`/`connect`. Leave `false` to call `client.login(user, password)` explicitly.
   * @defaultValue false
   * @remarks `bool`
   */
  autoLogin?: boolean;
}

export interface FtpServerConfig {
  /**
   * Bind IP address for the control listener (`"0.0.0.0"`, `"::"`, or IP literal).
   * @defaultValue "0.0.0.0"
   * @remarks `[]const u8`
   */
  host?: string;
  /**
   * TCP control port (`0` selects an OS-assigned port, readable via `server.localPort()`).
   * @defaultValue 2121
   * @remarks `u16`
   */
  port?: number;
  /**
   * Default expected username when no custom `authenticate` callback is supplied.
   * @defaultValue "anonymous"
   * @remarks `[]const u8`
   */
  user?: string;
  /**
   * Default expected password.
   * @defaultValue "anonymous@"
   * @remarks `[]const u8`
   */
  password?: string;
  /**
   * Control and transfer I/O timeout in milliseconds.
   * @defaultValue 30_000
   * @remarks `u31`
   */
  timeoutMs?: number;
  /**
   * Application handlers for `.authenticate`, `.list`, `.retrieve`, `.store`, `.directory`, `.remove`, `.size`, and `.context`.
   * @defaultValue .{}
   * @remarks `Callbacks`
   */
  callbacks?: Record<string, unknown>;
  /**
   * Maximum uploaded payload size accepted in `STOR`.
   * @defaultValue 16 * 1024 * 1024
   * @remarks `usize`
   */
  maxUploadSize?: number;
  /**
   * Enable FTP `PORT` active data mode (`false` enforces `PASV`/`EPSV` passive mode).
   * @defaultValue false
   * @remarks `bool`
   */
  allowActiveMode?: boolean;
  /**
   * Server certificate chain PEM enabling explicit `AUTH TLS` (`FTPS`).
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  certChainPem?: string | null;
  /**
   * Server private key PEM paired with `certChainPem`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  privateKeyPem?: string | null;
}

export interface ProtocolSupportMatrix {
  /**
   * HTTP/1.0 & HTTP/1.1 (`src/protocols/http1/`): chunked framing, trailers, strict CRLF or `allowLfLineEndings`, keep-alive.
   * @remarks `HTTP/1.x (RFC 9112)`
   */
  http1: string;
  /**
   * HTTP/2 (`src/protocols/http2/`): HPACK (RFC 7541), stream state machine, `WINDOW_UPDATE` flow control, `GOAWAY`/`RST_STREAM`, `h2` ALPN & `h2c`.
   * @remarks `HTTP/2 (RFC 9113)`
   */
  http2: string;
  /**
   * HTTP/3 & QPACK (`src/protocols/http3/`): QPACK static/dynamic tables, control & request streams, unidirectional streams, GREASE tolerance.
   * @remarks `HTTP/3 (RFC 9114, RFC 9204)`
   */
  http3: string;
  /**
   * QUIC (`src/protocols/quic/`): Initial/Handshake/1-RTT packet protection, NewReno & Cubic congestion control, PTO recovery, Retry tokens, 0-RTT, v1/v2.
   * @remarks `QUIC (RFC 9000, RFC 9001)`
   */
  quic: string;
  /**
   * TLS (`src/protocols/tls/`): Native TLS 1.3 (AES-128-GCM/SHA-256, AES-256-GCM/SHA-384, ChaCha20-Poly1305; X25519 / X25519MLKEM768 / P-256 key shares; SNI, ALPN, mTLS, ECDSA P-256 and RSA-PSS-SHA256 certificates, SHA-256/SHA-384 PSK tickets and resumption, opt-in 0-RTT with anti-replay) and native TLS 1.2 (ECDHE-ECDSA and ECDHE-RSA over X25519/P-256, session-ID resumption, RFC 5077 session tickets with client offer/capture/resumption and server issuance/renewal; automatic HTTP/1.1 and HTTP/2 cache reuse through `client.session`). No `std.crypto.tls` fallback. Open limitations: extra TLS 1.3 signature schemes (RSA-PSS-SHA384, ECDSA P-384, Ed25519), TLS 1.2 has no 0-RTT, independent review pending.
   * @remarks `TLS 1.3 / 1.2 (RFC 8446 / RFC 5246)`
   */
  tls: string;
  /**
   * WebSockets & SSE (`src/protocols/websocket/`, `src/web/http/sse/`): RFC 6455 client/server sessions, `permessage-deflate`, WHATWG `text/event-stream` writer/parser.
   * @remarks `Realtime streams`
   */
  realtime: string;
  /**
   * FTP & FTPS (`src/client/ftp.zig`, `src/server/ftp.zig`): RFC 959 passive `PASV`/`EPSV` transfers plus RFC 4217 explicit `AUTH TLS` + `PROT P`/`PROT C`.
   * @remarks `File transfer`
   */
  ftp: string;
  /**
   * Proxy Tunnels (`src/net/`): HTTP `CONNECT` (`Proxy-Authorization`), SOCKS4/4a, SOCKS5/5h remote DNS delegation.
   * @remarks `Forward tunnels`
   */
  proxies: string;
}

export interface H3ResponseSink {
  /**
   * Optional caller-owned context pointer forwarded to every sink callback.
   * @defaultValue null
   * @remarks `?*anyopaque`
   */
  ctx?: string;
  /**
   * Called for each validated `1xx` informational response block before final headers arrive.
   * @defaultValue null
   * @remarks `?*const fn (ctx: ?*anyopaque, sid: u64, status: u16, fields: []const h3qpack.FieldLine) void`
   */
  onInformational?: string;
  /**
   * Called when final response headers arrive. Returning an error cancels the stream.
   * @defaultValue null
   * @remarks `?*const fn (ctx: ?*anyopaque, sid: u64, status: u16, fields: []const h3qpack.FieldLine) anyerror!void`
   */
  onHeaders?: string;
  /**
   * Called incrementally for each body chunk without buffering the full body in `Response.body`. Returning an error cancels the stream.
   * @defaultValue null
   * @remarks `?*const fn (ctx: ?*anyopaque, sid: u64, data: []const u8) anyerror!void`
   */
  onData?: string;
  /**
   * Called if trailing headers arrive after the response body. Returning an error cancels the stream.
   * @defaultValue null
   * @remarks `?*const fn (ctx: ?*anyopaque, sid: u64, fields: []const h3qpack.FieldLine) anyerror!void`
   */
  onTrailers?: string;
  /**
   * Called once when the response stream finishes cleanly.
   * @defaultValue null
   * @remarks `?*const fn (ctx: ?*anyopaque, sid: u64) void`
   */
  onComplete?: string;
}

export interface RpcSubmodules {
  /**
   * `Dispatcher` (single, notification, batch, `handleHttp`), `Client` (`call`, `notify`), `ErrorCode`.
   * @remarks `Live HTTP client + server`
   */
  'httpx.rpc.jsonrpc': string;
  /**
   * `Dispatcher` (`application/grpc`, `application/grpc-web`, `application/grpc-web-text`), `Client` (`callWeb`, `callWebText`), 5-byte envelope codec with gzip, `0x80` trailer frames, base64 text mode, `encodeHealthCheckResponse`, `encodeListServicesResponse`.
   * @remarks `Unary HTTP client + server & wire codecs`
   */
  'httpx.rpc.grpc': string;
  /**
   * `Dispatcher`, `Client.callJson`, `ErrorCode` with HTTP status mapping, `0x02` end-of-stream envelope codec.
   * @remarks `Unary JSON client + server & framing`
   */
  'httpx.rpc.connect': string;
  /**
   * `Dispatcher` (`registerQuery`, `registerMutation`, `?batch=1`), `Client` (`query`, `mutate`, `batchQuery`).
   * @remarks `HTTP v10/v11 client + server`
   */
  'httpx.rpc.trpc': string;
  /**
   * `Dispatcher`, `Client.call`, recursive `Value` (`int`, `boolean`, `string`, `double`, `array`, `struct`), `parseValue`, `freeValue`, `formatCall`, `formatResponse`, `formatFault`.
   * @remarks `HTTP client + server`
   */
  'httpx.rpc.xmlrpc': string;
  /**
   * `isSessionRequest` (extended `CONNECT`), RFC 9297 quarter-stream-id datagram `encodeDatagram` / `decodeDatagram`.
   * @remarks `Framing helpers only`
   */
  'httpx.rpc.webtransport': string;
}
