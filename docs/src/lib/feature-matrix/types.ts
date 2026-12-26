export const LIB_ORDER = ['httpx.zig', 'std.http'] as const;
export type LibId = (typeof LIB_ORDER)[number];

export type SupportStatus =
  | 'supported'
  | 'partial'
  | 'external'
  | 'unsupported'
  | 'na'
  | 'unverified';

export type ImplType = 'native' | 'stdlib' | 'external' | 'none' | 'na';

export type FeatureScope = 'client' | 'server' | 'both' | 'shared' | 'na';

export interface LibraryMeta {
  id: LibId;
  name: string;
  version: string;
  commit: string;
  repoUrl: string;
  pinnedUrl: string;
  role: string;
  auditDate: string;
}

export interface CategoryDef {
  id: string;
  code: string;
  title: string;
  anchor: string;
  description: string;
}

export interface LibrarySupport {
  status: SupportStatus;
  impl: ImplType;
  note?: string;
  sourceUrl?: string;
  testUrl?: string;
}

export interface FeatureEntry {
  id: string;
  name: string;
  category: string;
  scope: FeatureScope;
  libraries: Record<LibId, LibrarySupport>;
}

export const AUDIT_DATE = '2026-12-25';

export const HTTPX_COMMIT = 'main';
export const ZIG_VERSION = '0.17.1';

export const LIBRARIES: readonly LibraryMeta[] = [
  {
    id: 'httpx.zig',
    name: 'httpx.zig',
    version: 'v0.2.7',
    commit: 'workspace',
    repoUrl: 'https://github.com/muhammad-fiaz/httpx.zig',
    pinnedUrl: 'https://github.com/muhammad-fiaz/httpx.zig/tree/main',
    role: 'Native Zig HTTP/1.0–HTTP/3, TLS 1.2/1.3, Networking & Web Toolkit',
    auditDate: AUDIT_DATE,
  },
  {
    id: 'std.http',
    name: 'std.http',
    version: `Zig ${ZIG_VERSION}`,
    commit: ZIG_VERSION,
    repoUrl: 'https://github.com/ziglang/zig',
    pinnedUrl: `https://github.com/ziglang/zig/tree/${ZIG_VERSION}/lib/std/http`,
    role: 'Built-in Standard Library HTTP Client & Server',
    auditDate: AUDIT_DATE,
  },
];

export const httpxSrc = (path: string) =>
  `https://github.com/muhammad-fiaz/httpx.zig/blob/${HTTPX_COMMIT}/${path}`;
export const stdSrc = (path: string) =>
  `https://github.com/ziglang/zig/blob/${ZIG_VERSION}/lib/${path}`;

// Concise cell constructors keeping every status, impl type, and source URL explicit.
export const sup = (
  impl: 'native' | 'stdlib',
  sourceUrl: string,
  note?: string,
  testUrl?: string,
): LibrarySupport => ({ status: 'supported', impl, sourceUrl, note, testUrl });

export const par = (
  impl: 'native' | 'stdlib',
  sourceUrl: string,
  note: string,
  testUrl?: string,
): LibrarySupport => ({ status: 'partial', impl, sourceUrl, note, testUrl });

export const ext = (
  sourceUrl: string,
  note: string,
  testUrl?: string,
): LibrarySupport => ({ status: 'external', impl: 'external', sourceUrl, note, testUrl });

export const no = (note?: string): LibrarySupport => ({
  status: 'unsupported',
  impl: 'none',
  note,
});

export const na = (note?: string): LibrarySupport => ({
  status: 'na',
  impl: 'na',
  note,
});

export const unv = (note: string): LibrarySupport => ({
  status: 'unverified',
  impl: 'none',
  note,
});

export const STATUS_LABELS: Record<SupportStatus, string> = {
  supported: 'Supported',
  partial: 'Partial',
  external: 'External',
  unsupported: 'Not supported',
  na: 'N/A',
  unverified: 'Unverified',
};

export const STATUS_DEFINITIONS: ReadonlyArray<{
  status: SupportStatus;
  meaning: string;
}> = [
  { status: 'supported', meaning: 'Implemented and publicly accessible in the inspected revision.' },
  { status: 'partial', meaning: 'Implemented with meaningful limitations noted on the cell.' },
  { status: 'external', meaning: 'Requires enabling an optional external package or C library.' },
  { status: 'unsupported', meaning: 'No implementation found in the inspected source revision.' },
  { status: 'na', meaning: 'Outside the library scope (for example, client features on a server-only library).' },
  { status: 'unverified', meaning: 'Insufficient source evidence to determine support.' },
];

export const CATEGORIES: readonly CategoryDef[] = [
  { id: 'http-protocols', code: 'A', title: 'HTTP protocols', anchor: 'http-protocols', description: 'Wire versions, negotiation, framing, streaming, timeouts, and proxy integration.' },
  { id: 'tls-https', code: 'B', title: 'TLS and HTTPS', anchor: 'tls-https', description: 'Native TLS engines, stdlib/external TLS wrappers, verification, and session handling.' },
  { id: 'websockets', code: 'C', title: 'WebSockets', anchor: 'websockets', description: 'Client and server WebSocket framing, extensions, limits, and lifecycle.' },
  { id: 'socks-proxy', code: 'D', title: 'SOCKS and proxy protocols', anchor: 'socks-proxy', description: 'SOCKS4/4a/5/5h, HTTP CONNECT tunneling, DNS delegation, and proxy rules.' },
  { id: 'dns-resolution', code: 'E', title: 'DNS and name resolution', anchor: 'dns-resolution', description: 'Record types, transports, caching, TTL behavior, and resolver options.' },
  { id: 'http-caching', code: 'F', title: 'HTTP caching', anchor: 'http-caching', description: 'Response caching, RFC 9111 directives, validation, eviction, and concurrency.' },
  { id: 'url-parsing', code: 'G', title: 'URL, URI, and network parsing', anchor: 'url-parsing', description: 'URI handling, query strings, IP/CIDR parsing, headers, cookies, and forms.' },
  { id: 'data-formats', code: 'H', title: 'Data formats and serialization', anchor: 'data-formats', description: 'Structured formats, binary payloads, streaming codecs, and validation.' },
  { id: 'html-xml', code: 'I', title: 'HTML and XML processing', anchor: 'html-xml', description: 'DOM parsing, CSS selectors, feeds, sitemaps, and HTML/XML serialization.' },
  { id: 'auth-authz', code: 'J', title: 'Authentication and authorization', anchor: 'auth-authz', description: 'HTTP auth schemes, session/cookie auth, HMAC, and access control.' },
  { id: 'networking-transport', code: 'K', title: 'Networking and transport', anchor: 'networking-transport', description: 'TCP/UDP sockets, pooling, timeouts, shutdown, and custom transports.' },
  { id: 'compression', code: 'L', title: 'Compression and decompression', anchor: 'compression', description: 'Separate compression and decompression coverage for gzip, deflate, Brotli, and Zstd.' },
  { id: 'http-server', code: 'M', title: 'HTTP server features', anchor: 'http-server', description: 'Routing, middleware, static assets, templates, uploads, and security protections.' },
  { id: 'http-client', code: 'N', title: 'HTTP client features', anchor: 'http-client', description: 'HTTP methods, redirects, retries, cookie jars, transfers, middleware, and mocking.' },
  { id: 'ftp-transfer', code: 'O', title: 'FTP and file transfer', anchor: 'ftp-transfer', description: 'FTP/FTPS client and server operations, modes, and transfer controls.' },
  { id: 'realtime', code: 'P', title: 'Real-time communication', anchor: 'realtime', description: 'WebSockets, SSE, reconnection metadata, streaming, and bidirectional messaging.' },
  { id: 'api-rpc', code: 'Q', title: 'API frameworks and RPC', anchor: 'api-rpc', description: 'REST, OpenAPI, GraphQL, JSON-RPC, XML-RPC, gRPC, ConnectRPC, tRPC, and webhooks.' },
  { id: 'observability-testing', code: 'R', title: 'Observability and testing', anchor: 'observability-testing', description: 'Metrics, logging, tracing, mocks, and HTTP recording/replay.' },
];
