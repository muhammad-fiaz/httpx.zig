import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';
import {
  Activity,
  BookOpen,
  Code2,
  Cpu,
  Database,
  Download,
  FileArchive,
  FileCode2,
  FlaskConical,
  Gauge,
  Globe,
  HardDrive,
  Layers,
  LifeBuoy,
  Lock,
  Network,
  Radio,
  Repeat,
  Rocket,
  Server,
  ShieldCheck,
  Users,
  Wrench,
  Zap,
} from 'lucide-react';
import { repositoryUrl, withBase } from './shared';

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: (
        <span className="inline-flex items-center gap-2.5 text-base font-bold tracking-tight sm:text-lg">
          <img
            src={withBase('/logo.svg')}
            alt=""
            width={28}
            height={28}
            loading="eager"
            decoding="async"
            className="size-7 shrink-0 object-contain"
          />
          <span className="font-extrabold">HTTPX.zig</span>
        </span>
      ),
      url: withBase('/'),
      transparentMode: 'top',
    },
    githubUrl: repositoryUrl,
    links: [
      { type: 'main', text: 'Docs', url: withBase('/docs/'), active: 'nested-url' },
      {
        type: 'menu',
        text: 'Guides',
        items: [
          {
            text: 'Getting Started',
            description: 'Install with zig fetch, wire build.zig, and run your first client and server.',
            url: withBase('/docs/getting-started/'),
            icon: <Rocket />,
          },
          {
            text: 'Fundamentals',
            description: 'Allocators, std.Io, ownership, errors, request lifecycle, and architecture.',
            url: withBase('/docs/fundamentals/'),
            icon: <Cpu />,
          },
          {
            text: 'HTTP Client',
            description: 'Requests, pooling, DNS cache, caching, TLS, proxies, downloads, ws, and sse.',
            url: withBase('/docs/client/'),
            icon: <Globe />,
          },
          {
            text: 'HTTP Server',
            description: 'Typed routing, middleware, REST/OpenAPI 3.1, GraphQL, static, SPA, and templates.',
            url: withBase('/docs/server/'),
            icon: <Server />,
          },
          {
            text: 'Examples',
            description: 'Runnable client, server, protocol, RPC, streaming, and web examples.',
            url: withBase('/docs/examples/'),
            icon: <FileCode2 />,
          },
        ],
      },
      {
        type: 'menu',
        text: 'Protocols',
        url: withBase('/docs/protocols/'),
        items: [
          {
            text: 'HTTP/1.0 & HTTP/1.1',
            description: 'Framing, keep-alive, chunked encoding, streaming, and upgrades.',
            url: withBase('/docs/protocols/http1/'),
            icon: <Globe />,
          },
          {
            text: 'HTTP/2',
            description: 'Multiplexing, HPACK, flow control, 1xx callbacks, PUSH_PROMISE, and h2c.',
            url: withBase('/docs/protocols/http2/'),
            icon: <Layers />,
          },
          {
            text: 'HTTP/3 & QUIC',
            description: 'RFC 9000 transport, QPACK, chunked flow-control streaming, and 0-RTT.',
            url: withBase('/docs/protocols/http3-and-quic/'),
            icon: <Zap />,
          },
          {
            text: 'TLS 1.2 / 1.3 & mTLS',
            description: 'Native TLS 1.2/1.3, X.509 verification, custom CA stores, ALPN, mTLS, and tickets.',
            url: withBase('/docs/protocols/tls/'),
            icon: <Lock />,
          },
          {
            text: 'RPC Suite',
            description: 'JSON-RPC 2.0, gRPC/gRPC-Web, ConnectRPC, tRPC, XML-RPC, and WebTransport.',
            url: withBase('/docs/protocols/rpc/'),
            icon: <Repeat />,
          },
          {
            text: 'FTP & FTPS',
            description: 'PASV/EPSV transfers, directory listings, resume, and explicit AUTH TLS.',
            url: withBase('/docs/protocols/ftp/'),
            icon: <HardDrive />,
          },
          {
            text: 'Networking & Proxies',
            description: 'TCP/UDP sockets, DNS TTL cache, HTTP CONNECT, SOCKS4/5h, and signals.',
            url: withBase('/docs/networking/'),
            icon: <Network />,
          },
        ],
      },
      {
        type: 'menu',
        text: 'Features',
        items: [
          {
            text: 'Caching (RFC 9111)',
            description: 'Cache-Control, Vary, ETag/304 revalidation, and bounded LRU eviction.',
            url: withBase('/docs/client/caching/'),
            icon: <Database />,
          },
          {
            text: 'Downloads & Streaming',
            description: 'Resumable atomic downloads, checksums, uploads, and HTTP/3 response sinks.',
            url: withBase('/docs/client/downloads/'),
            icon: <Download />,
          },
          {
            text: 'WebSockets & SSE',
            description: 'RFC 6455 client/server sessions, permessage-deflate, and Server-Sent Events.',
            url: withBase('/docs/server/websockets/'),
            icon: <Radio />,
          },
          {
            text: 'Parsing',
            description: 'HTML/XML DOM, CSS selectors, RSS/Atom/JSON feeds, robots.txt, and sitemaps.',
            url: withBase('/docs/parsing/'),
            icon: <FileCode2 />,
          },
          {
            text: 'Compression',
            description: 'Gzip, Deflate, Brotli, and Zstd codecs with Accept-Encoding negotiation.',
            url: withBase('/docs/compression/'),
            icon: <FileArchive />,
          },
          {
            text: 'Security & Webhooks',
            description: 'CORS, CSRF, Helmet headers, rate limiting, and HMAC-SHA256 webhooks.',
            url: withBase('/docs/security/'),
            icon: <ShieldCheck />,
          },
          {
            text: 'Observability & Tracing',
            description: 'Structured logging, events, Prometheus metrics, and W3C traceparent.',
            url: withBase('/docs/observability/'),
            icon: <Activity />,
          },
          {
            text: 'Mock Testing & Replay',
            description: 'In-memory HTTP stubs, request recording, and FIFO replay queues.',
            url: withBase('/docs/client/mock-testing/'),
            icon: <FlaskConical />,
          },
        ],
      },
      {
        type: 'menu',
        text: 'Reference',
        url: withBase('/docs/reference/'),
        items: [
          {
            text: 'Public API Map',
            description: 'Top-level facade exports for Client, Server, Router, and web modules.',
            url: withBase('/docs/api/'),
            icon: <Code2 />,
          },
          {
            text: 'Client API',
            description: 'Client, RequestBuilder, Response, ResponseStream, ws, sse, and responseSink.',
            url: withBase('/docs/api/client/'),
            icon: <Globe />,
          },
          {
            text: 'Server & Router API',
            description: 'Server, Router, Context, middleware, OpenAPI, and testing harness.',
            url: withBase('/docs/api/server/'),
            icon: <Server />,
          },
          {
            text: 'Configuration Defaults',
            description: 'Auto-typed option tables for client, server, TLS, cache, and downloads.',
            url: withBase('/docs/reference/configuration/'),
            icon: <Wrench />,
          },
          {
            text: 'Compatibility',
            description: 'Supported Zig versions, OS targets, protocols, and platform notes.',
            url: withBase('/docs/reference/compatibility/'),
            icon: <BookOpen />,
          },
          {
            text: 'Benchmarks',
            description: 'Measured ReleaseFast latency, throughput, and benchmark methodology.',
            url: withBase('/docs/reference/benchmarks/'),
            icon: <Gauge />,
          },
          {
            text: 'Troubleshooting',
            description: 'Common build, TLS, protocol, client, server, and website fixes.',
            url: withBase('/docs/reference/troubleshooting/'),
            icon: <LifeBuoy />,
          },
          {
            text: 'Contributing',
            description: 'Repository conventions, testing workflows, and docs website guide.',
            url: withBase('/docs/contributing/'),
            icon: <Users />,
          },
        ],
      },
    ],
  };
}
