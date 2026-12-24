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

export const APP_FEATURES: readonly FeatureEntry[] = [
  // M. HTTP server features
  {
    id: 'srv-typed-routing',
    name: 'Typed routing',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-dynamic-routing',
    name: 'Dynamic routing',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/pattern.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-route-params',
    name: 'Route parameters',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/pattern.zig'), '{param} and *wildcard'),
      'std.http': no(),
    },
  },
  {
    id: 'srv-query-params',
    name: 'Query parameters',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-middleware',
    name: 'Middleware',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/middleware/root.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-middleware-groups',
    name: 'Middleware groups',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-route-groups',
    name: 'Route groups',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-request-context',
    name: 'Request context',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig'), 'router.Context'),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Server.Request'),
    },
  },
  {
    id: 'srv-response-builders',
    name: 'Response builders',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'req.respond()'),
    },
  },
  {
    id: 'srv-error-handlers',
    name: 'Error handlers',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/router/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-error-pages',
    name: 'Custom error pages',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/host.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-static-files',
    name: 'Static file serving',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/static.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-spa-fallback',
    name: 'SPA fallback',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/spa.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-templates',
    name: 'Template rendering',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/templates/engine.zig'), 'Jinja-style inheritance/macros/blocks'),
      'std.http': no(),
    },
  },
  {
    id: 'srv-file-uploads',
    name: 'File uploads',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/server.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-multipart-uploads',
    name: 'Multipart uploads',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/parser.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-streaming-uploads',
    name: 'Streaming uploads',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/server.zig'), 'streamSaveFiles() chunk-by-chunk streaming multipart disk sink'),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Request body reader'),
    },
  },
  {
    id: 'srv-streaming-downloads',
    name: 'Streaming downloads',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/static.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Server.zig')),
    },
  },
  {
    id: 'srv-cors',
    name: 'CORS',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/middleware/security.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-csrf',
    name: 'CSRF protection',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/middleware/security.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-ratelimit',
    name: 'Rate limiting',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/middleware/ratelimit.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-body-limits',
    name: 'Request body limits',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-header-limits',
    name: 'Header size limits',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig'), 'maxHeadBytes = 32 KiB'),
      'std.http': sup('stdlib', stdSrc('std/http/Server.zig'), 'Reader buffer bound'),
    },
  },
  {
    id: 'srv-graceful-shutdown',
    name: 'Server graceful shutdown',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig'), 'stop()'),
      'std.http': no(),
    },
  },
  {
    id: 'srv-req-timeouts',
    name: 'Server request timeouts',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'srv-health',
    name: 'Health check endpoints',
    category: 'http-server',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig'), 'gRPC health helper + HTTP routes'),
      'std.http': no(),
    },
  },

  // N. HTTP client features
  ...(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE'] as const).map(
    (m): FeatureEntry => ({
      id: `cli-method-${m.toLowerCase()}`,
      name: m,
      category: 'http-client',
      scope: 'client',
      libraries: {
        'httpx.zig': sup('native', httpxSrc('src/common/http/method.zig')),
        'std.http': sup('stdlib', stdSrc('std/http.zig'), 'Method enum'),
      },
    }),
  ),
  {
    id: 'cli-custom-methods',
    name: 'Custom HTTP methods',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/method.zig')),
      'std.http': no('Fixed Method enum'),
    },
  },
  {
    id: 'cli-request-builders',
    name: 'Request builders',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'RequestOptions struct'),
    },
  },
  {
    id: 'cli-response-builders',
    name: 'Response builders',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig'), 'MockReply / Response'),
      'std.http': no(),
    },
  },
  {
    id: 'cli-auto-redirects',
    name: 'Automatic redirects',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'Default followRedirects = true'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cli-redirect-limits',
    name: 'Configurable redirect limits',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'maxRedirects default 5'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'RedirectBehavior'),
    },
  },
  {
    id: 'cli-auto-retries',
    name: 'Automatic retries',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-retry-backoff',
    name: 'Retry backoff',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-cookie-jar',
    name: 'Cookie jar',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cookies.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-cookie-persistence',
    name: 'Cookie persistence',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cookies.zig'), 'Jar.exportJson/importJson and saveToFile/loadFromFile'),
      'std.http': no(),
    },
  },
  {
    id: 'cli-pool',
    name: 'Client connection pooling',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/pool.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cli-cancel',
    name: 'Client request cancellation',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io cancellation'),
    },
  },
  {
    id: 'cli-stream-req',
    name: 'Streaming request bodies',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/body.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cli-stream-resp',
    name: 'Streaming response bodies',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'ResponseSink'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cli-file-uploads',
    name: 'Client file uploads',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/encoder.zig')),
      'std.http': no('Manual streaming only'),
    },
  },
  {
    id: 'cli-file-downloads',
    name: 'Client file downloads',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/downloads.zig'), 'Atomic writes, checksums, resume'),
      'std.http': no(),
    },
  },
  {
    id: 'cli-download-progress',
    name: 'Download progress',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/downloads.zig'), 'ProgressTracker'),
      'std.http': no(),
    },
  },
  {
    id: 'cli-upload-progress',
    name: 'Upload progress',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/body.zig'), 'ProgressSource wrapping any BodySource plus FTP upload progress callbacks'),
      'std.http': no(),
    },
  },
  {
    id: 'cli-proxy',
    name: 'Client proxy support',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/proxy.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cli-custom-dns',
    name: 'Custom DNS resolver (client)',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/cache.zig'), 'Injectable LookupFn'),
      'std.http': no(),
    },
  },
  {
    id: 'cli-custom-tls',
    name: 'Custom TLS configuration (client)',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'TlsOptions'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'ca_bundle & ssl_key_log'),
    },
  },
  {
    id: 'cli-custom-transports',
    name: 'Custom transports (client)',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-interceptors',
    name: 'Interceptors',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-req-middleware',
    name: 'Request middleware (client)',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-resp-middleware',
    name: 'Response middleware (client)',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cli-mock-transports',
    name: 'Mock transports (client)',
    category: 'http-client',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig')),
      'std.http': no(),
    },
  },

  // O. FTP and file transfer
  {
    id: 'ftp-client',
    name: 'FTP client',
    category: 'ftp-transfer',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-server',
    name: 'FTP server',
    category: 'ftp-transfer',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftps-explicit',
    name: 'Explicit FTPS (AUTH TLS)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'RFC 4217 over native TLS 1.3'),
      'std.http': no(),
    },
  },
  {
    id: 'ftps-implicit',
    name: 'Implicit FTPS',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'Options.implicitTls wraps control channel in TLS before 220 banner + PBSZ/PROT'),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-active',
    name: 'Active FTP (PORT)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'Options.activeMode with formatPortCommand() and local ephemeral Listener'),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-passive',
    name: 'Passive FTP (PASV)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-epsv',
    name: 'Extended passive mode (EPSV)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'Preferred over PASV'),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-uploads',
    name: 'FTP file uploads (STOR)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-downloads',
    name: 'FTP file downloads (RETR)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-list',
    name: 'Directory listing (LIST/NLST)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-mkdir',
    name: 'Directory creation (MKD)',
    category: 'ftp-transfer',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-delete',
    name: 'File deletion (DELE)',
    category: 'ftp-transfer',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-rename',
    name: 'File renaming (RNFR/RNTO)',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/ftp.zig'), 'Client rename() and server RNFR/RNTO callback handling'),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-resume',
    name: 'Transfer resumption',
    category: 'ftp-transfer',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'Shares downloadMod resume/verify options'),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-progress',
    name: 'Transfer progress',
    category: 'ftp-transfer',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'ProgressTracker'),
      'std.http': no(),
    },
  },
  {
    id: 'ftp-timeouts',
    name: 'Transfer timeouts',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'Configurable timeoutMs applied across control and passive/active data sockets on client and server'),
      'std.http': no(),
    },
  },
  {
    id: 'ftps-data-tls',
    name: 'TLS-protected data connections',
    category: 'ftp-transfer',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/ftp.zig'), 'PROT P data wrapping'),
      'std.http': no(),
    },
  },

  // P. Real-time communication
  {
    id: 'rt-sse-client',
    name: 'Server-Sent Events client',
    category: 'realtime',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/sse/parser.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rt-sse-server',
    name: 'Server-Sent Events server',
    category: 'realtime',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/sse/writer.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rt-sse-reconnect',
    name: 'SSE reconnection metadata',
    category: 'realtime',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/sse/client.zig'), 'ReconnectingEventSource sending Last-Event-ID and honoring retry: backoff'),
      'std.http': no(),
    },
  },
  {
    id: 'rt-sse-event-id',
    name: 'SSE event IDs',
    category: 'realtime',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/sse/parser.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rt-sse-retry',
    name: 'SSE retry directives',
    category: 'realtime',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/sse/parser.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rt-streaming-resp',
    name: 'Real-time streaming responses',
    category: 'realtime',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'rt-long-polling',
    name: 'Long polling',
    category: 'realtime',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/sse/client.zig'), 'LongPoller with per-poll timeouts, interval pacing, maxPolls, and cancellation'),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Manual handler loop'),
    },
  },
  {
    id: 'rt-bidi',
    name: 'Bidirectional communication',
    category: 'realtime',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/websocket/session.zig'), 'WebSockets + H2/H3 streams'),
      'std.http': no(),
    },
  },

  // Q. API frameworks and RPC
  {
    id: 'api-rest-routing',
    name: 'REST routing',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rest.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'api-rest-helpers',
    name: 'REST API helpers',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rest.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'api-openapi-31',
    name: 'OpenAPI 3.1',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/openapi.zig'), 'openApiVersion = "3.1.0"'),
      'std.http': no(),
    },
  },
  {
    id: 'api-openapi-gen',
    name: 'OpenAPI schema generation',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/openapi.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'api-docs-ui',
    name: 'API documentation UI',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/docs.zig'), 'Vendored Swagger UI, ReDoc, Scalar'),
      'std.http': no(),
    },
  },
  {
    id: 'api-graphql-server',
    name: 'GraphQL server',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/graphql/server.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'api-graphql-client',
    name: 'GraphQL client',
    category: 'api-rpc',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/core.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'api-graphiql',
    name: 'GraphiQL',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/docs.zig'), 'Vendored local assets'),
      'std.http': no(),
    },
  },
  {
    id: 'api-graphql-subs',
    name: 'GraphQL subscriptions',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/graphql/server.zig'), 'graphql-transport-ws handleSubscriptionMessage() plus AST/parser support'),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-jsonrpc',
    name: 'JSON-RPC 2.0',
    category: 'api-rpc',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-xmlrpc',
    name: 'XML-RPC',
    category: 'api-rpc',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-grpc',
    name: 'gRPC',
    category: 'api-rpc',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig'), 'Envelope framing, trailers, health, reflection, unary/stream'),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-grpc-web',
    name: 'gRPC-Web',
    category: 'api-rpc',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig'), 'Binary & base64 text modes'),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-connect',
    name: 'ConnectRPC',
    category: 'api-rpc',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-trpc',
    name: 'tRPC',
    category: 'api-rpc',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/api/rpc.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-webhooks',
    name: 'Webhook handling',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/webhook.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'rpc-webhook-sig',
    name: 'Webhook signature verification',
    category: 'api-rpc',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/webhook.zig'), 'Constant-time HMAC-SHA256'),
      'std.http': no(),
    },
  },

  // R. Observability and testing
  {
    id: 'obs-metrics',
    name: 'Built-in metrics',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/metrics/registry.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'obs-prometheus',
    name: 'Prometheus export',
    category: 'observability-testing',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/metrics/registry.zig'), 'Text exposition + latency buckets'),
      'std.http': no(),
    },
  },
  {
    id: 'obs-logging',
    name: 'Structured logging',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/logging.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'obs-tracing',
    name: 'Request tracing',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/trace.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'obs-w3c-trace',
    name: 'W3C Trace Context',
    category: 'observability-testing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/trace.zig'), 'Zero-alloc traceparent parse/format'),
      'std.http': no(),
    },
  },
  {
    id: 'obs-corr-id',
    name: 'Correlation IDs',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/trace.zig'), 'CorrelationId.generate() and extractFromHeaders() for X-Correlation-ID/X-Request-ID/traceparent'),
      'std.http': no(),
    },
  },
  {
    id: 'obs-req-timing',
    name: 'Request timing',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/metrics/snapshot.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'obs-resp-timing',
    name: 'Response timing',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/metrics/snapshot.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'obs-conn-metrics',
    name: 'Connection metrics',
    category: 'observability-testing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/metrics/registry.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'obs-custom-metrics',
    name: 'Custom metrics',
    category: 'observability-testing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/observability/metrics/registry.zig'), 'Counter, Gauge, Histogram'),
      'std.http': no(),
    },
  },
  {
    id: 'tst-mock-transport',
    name: 'Mock transport',
    category: 'observability-testing',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'tst-mock-server',
    name: 'Mock server',
    category: 'observability-testing',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/server.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'tst-recording',
    name: 'HTTP recording',
    category: 'observability-testing',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'tst-replay',
    name: 'HTTP replay',
    category: 'observability-testing',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig')),
      'std.http': no(),
    },
  },
];
