/**
 * Verified web stack schemas derived from src/web/site/docs.zig,
 * src/web/api/rest.zig, src/web/api/graphql/root.zig, src/web/site/static.zig,
 * src/web/site/spa.zig, src/web/site/templates/engine.zig,
 * src/web/http/middleware/security.zig, src/web/http/middleware/ratelimit.zig,
 * src/protocols/websocket/*.zig, src/web/http/sse/writer.zig,
 * src/watcher/backend.zig, and src/web/site/host.zig.
 */

export interface RestEndpointOptions {
  /**
   * Typed handler function: `fn (*Context) !Result(T)` or `fn (*Context, Body) !Result(T)`.
   * @remarks `HandlerFn | typed handler`
   */
  handler: string;
  /**
   * OpenAPI `operationId` string (`null` omits explicit ID).
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  operationId?: string | null;
  /**
   * Short one-line endpoint summary shown in OpenAPI and docs UIs.
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  summary?: string;
  /**
   * Detailed endpoint description rendered in OpenAPI/Swagger/ReDoc/Scalar.
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  description?: string;
  /**
   * OpenAPI tag grouping names (for example `&.{ "users" }`).
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  tags?: string[];
  /**
   * Mark route as deprecated in generated OpenAPI 3.1 output.
   * @defaultValue false
   * @remarks `bool`
   */
  deprecated?: boolean;
  /**
   * Explicit parameter schemas (`name`, `in = .path | .query | .header | .cookie`, `required`, `schema`). Path parameters not listed here are synthesized from `{param:type}` converters.
   * @defaultValue &.{}
   * @remarks `[]const Param`
   */
  params?: unknown[];
  /**
   * Explicit status responses mapped to JSON schemas (`status`, `description`, `schema`).
   * @defaultValue &.{}
   * @remarks `[]const ResponseDesc`
   */
  responses?: unknown[];
  /**
   * Optional request body OpenAPI metadata (`content = .json | .form | .text | .binary`, `description`, `required`).
   * @defaultValue null
   * @remarks `?RequestBody`
   */
  request?: unknown | null;
  /**
   * OpenAPI security schemes required for this operation.
   * @defaultValue &.{}
   * @remarks `[]const SecurityReq`
   */
  security?: unknown[];
  /**
   * Omit this route from generated OpenAPI documentation when `true`.
   * @defaultValue false
   * @remarks `bool`
   */
  internal?: boolean;
  /**
   * Default `Content-Type` emitted for typed responses.
   * @defaultValue "application/json; charset=utf-8"
   * @remarks `[]const u8`
   */
  mediaType?: string;
}

export interface DocsMountConfig {
  /**
   * Disable all documentation routes when `false`.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * OpenAPI `info.title`.
   * @defaultValue versionInfo.defaultInfo.title
   * @remarks `[]const u8`
   */
  title?: string;
  /**
   * OpenAPI `info.version`.
   * @defaultValue versionInfo.defaultInfo.version
   * @remarks `[]const u8`
   */
  version?: string;
  /**
   * OpenAPI `info.description`.
   * @defaultValue versionInfo.defaultInfo.description
   * @remarks `[]const u8`
   */
  description?: string;
  /**
   * OpenAPI 3.1 JSON schema route (`enabled`, `route = "/openapi.json"`).
   * @defaultValue .{ .enabled = true, .route = "/openapi.json" }
   * @remarks `OpenApiConfig`
   */
  openapi?: OpenApiConfig;
  /**
   * Offline Swagger UI asset mount configuration.
   * @defaultValue .{ .enabled = true, .route = "/docs" }
   * @remarks `SwaggerConfig`
   * @fumadocsHref #type-table-web.ts-SwaggerConfig
   */
  swagger?: SwaggerConfig;
  /**
   * Offline ReDoc reference UI configuration.
   * @defaultValue .{ .enabled = true, .route = "/redoc" }
   * @remarks `RedocConfig`
   * @fumadocsHref #type-table-web.ts-RedocConfig
   */
  redoc?: RedocConfig;
  /**
   * Offline Scalar API reference UI configuration.
   * @defaultValue .{ .enabled = true, .route = "/scalar" }
   * @remarks `ScalarConfig`
   * @fumadocsHref #type-table-web.ts-ScalarConfig
   */
  scalar?: ScalarConfig;
  /**
   * Offline GraphiQL IDE configuration (`endpoint` links to `server.graphql`).
   * @defaultValue .{ .enabled = true, .route = "/graphiql" }
   * @remarks `GraphiQLConfig`
   * @fumadocsHref #type-table-web.ts-GraphiQLConfig
   */
  graphiql?: GraphiQLConfig;
}

export interface OpenApiConfig {
  /**
   * Serve generated OpenAPI 3.1 JSON spec.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Route path where OpenAPI JSON is mounted (must start with `/`).
   * @defaultValue "/openapi.json"
   * @remarks `[]const u8`
   */
  route?: string;
}

export interface SwaggerConfig {
  /**
   * Mount offline Swagger UI at `route`.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Swagger UI mount path (must begin with `/`).
   * @defaultValue "/docs"
   * @remarks `[]const u8`
   */
  route?: string;
  /**
   * HTML `<title>` for the Swagger UI page.
   * @defaultValue "Swagger UI"
   * @remarks `[]const u8`
   */
  title?: string;
  /**
   * Default section expansion state: `.list`, `.full`, or `.none`.
   * @defaultValue .list
   * @remarks `DocExpansion`
   * @fumadocsType `.list | .full | .none`
   */
  docExpansion?: 'list' | 'full' | 'none';
  /**
   * Initial schema view in parameters/responses: `.example` or `.model`.
   * @defaultValue .example
   * @remarks `DefaultModelRendering`
   * @fumadocsType `.example | .model`
   */
  defaultModelRendering?: 'example' | 'model';
  /**
   * Initial expansion depth of the Schemas section (`-1` hides Schemas).
   * @defaultValue 1
   * @remarks `i32`
   */
  defaultModelsExpandDepth?: number;
  /**
   * Default expansion depth for nested properties inside an operation model.
   * @defaultValue 1
   * @remarks `i32`
   */
  defaultModelExpandDepth?: number;
  /**
   * Enable URL fragment deep linking for tags and operations.
   * @defaultValue true
   * @remarks `bool`
   */
  deepLinking?: boolean;
  /**
   * Render `operationId` next to each operation heading.
   * @defaultValue false
   * @remarks `bool`
   */
  displayOperationId?: boolean;
  /**
   * Show elapsed request duration in milliseconds after "Try it out".
   * @defaultValue false
   * @remarks `bool`
   */
  displayRequestDuration?: boolean;
  /**
   * Enable top filter bar to search operations by tag/summary.
   * @defaultValue false
   * @remarks `bool`
   */
  filter?: boolean;
  /**
   * Store authorization credentials across browser reloads.
   * @defaultValue false
   * @remarks `bool`
   */
  persistAuthorization?: boolean;
  /**
   * Expand "Try it out" editor automatically for every operation.
   * @defaultValue false
   * @remarks `bool`
   */
  tryItOutEnabled?: boolean;
  /**
   * Include OpenAPI `x-*` vendor extension fields in the rendered UI (`showExtensions`, `showCommonExtensions`), request snippet controls (`requestSnippetsEnabled`), `withCredentials`, `showMutatedRequest`, and `supportedSubmitMethods`.
   * @defaultValue false
   * @remarks `Swagger UI behavioral flags`
   */
  uiBehaviorFlags?: boolean;
}

export interface RedocConfig {
  /**
   * Mount offline ReDoc UI at `route`.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * ReDoc UI route path (must begin with `/`).
   * @defaultValue "/redoc"
   * @remarks `[]const u8`
   */
  route?: string;
  /**
   * HTML page `<title>`.
   * @defaultValue "ReDoc"
   * @remarks `[]const u8`
   */
  title?: string;
  /**
   * Suppress server hostname prefix (`hideHostname`), OpenAPI JSON download button (`hideDownloadButton`), floating action button (`hideFab`), loading spinner (`hideLoading`), logo (`hideLogo`), or auth section (`hideSecuritySection`).
   * @defaultValue false
   * @remarks `bool`
   */
  hideOptions?: boolean;
  /**
   * Comma-separated response codes auto-expanded by default (e.g. `"200,201"` or `"all"`).
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  expandResponses?: string;
  /**
   * Move path and HTTP method badge from the middle panel into the right samples panel (`false` keeps in middle).
   * @defaultValue false
   * @remarks `bool`
   */
  pathInMiddlePanel?: boolean;
  /**
   * Sort schema fields with required attributes first (`requiredPropsFirst`), alphabetically (`sortPropsAlphabetically`), or enum values (`sortEnumValuesAlphabetically`).
   * @defaultValue false
   * @remarks `bool`
   */
  sortingOptions?: boolean;
  /**
   * Hide search box (`disableSearch`), show only required sample fields (`onlyRequiredInSamples`), `nativeScrollbars`, `noAutoAuth`, `menuToggle`.
   * @defaultValue false
   * @remarks `bool`
   */
  panelOptions?: boolean;
  /**
   * JSON payload sample auto-expand depth.
   * @defaultValue 2
   * @remarks `i32`
   */
  jsonSampleExpandLevel?: number;
  /**
   * Maximum nested payload generation depth and optional `scrollYOffset`.
   * @defaultValue 10
   * @remarks `i32`
   */
  generatedPayloadSamplesMaxDepth?: number;
}

export interface ScalarConfig {
  /**
   * Mount offline Scalar API reference at `route`.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Scalar UI route path (must begin with `/`).
   * @defaultValue "/scalar"
   * @remarks `[]const u8`
   */
  route?: string;
  /**
   * HTML page `<title>`.
   * @defaultValue "Scalar API Reference"
   * @remarks `[]const u8`
   */
  title?: string;
  /**
   * Built-in Scalar color preset name (`"default"`, `"alternate"`, `"moon"`, `"purple"`, `"solarized"`, `"bluePlanet"`, `"saturn"`, `"kepler"`, `"mars"`, `"deepSpace"`, `"none"`).
   * @defaultValue "default"
   * @remarks `[]const u8`
   */
  theme?: string;
  /**
   * Force dark color palette on initial page load.
   * @defaultValue false
   * @remarks `bool`
   */
  darkMode?: boolean;
  /**
   * Left sidebar visibility (`showSidebar = true`), `defaultOpenAllTags`, `hideModels`, `hideDownloadButton`, `hideTestRequestButton`, `hideClientButton`, `isEditable`.
   * @defaultValue see defaults
   * @remarks `Scalar UI layout flags`
   */
  layoutFlags?: boolean;
  /**
   * Keyboard shortcut suffix (combined with Cmd/Ctrl) opening search modal.
   * @defaultValue "k"
   * @remarks `[]const u8`
   */
  searchHotKey?: string;
  /**
   * Inject extra inline CSS styles into the rendered Scalar page (`persistAuth`, `telemetry`, `withDefaultFonts`, `proxyUrl`, `customCss`).
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  customCss?: string;
}

export interface GraphiQLConfig {
  /**
   * Mount offline GraphiQL 6.1.1 IDE at `route`.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * GraphiQL IDE path (must start with `/`).
   * @defaultValue "/graphiql"
   * @remarks `[]const u8`
   */
  route?: string;
  /**
   * Target GraphQL HTTP POST endpoint executed by GraphiQL (`server.graphql`).
   * @defaultValue "/graphql"
   * @remarks `[]const u8`
   */
  graphqlEndpoint?: string;
  /**
   * HTML `<title>` of the GraphiQL IDE page.
   * @defaultValue "GraphiQL IDE"
   * @remarks `[]const u8`
   */
  title?: string;
  /**
   * Initial GraphQL query populated inside the editor when no saved tab exists.
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  defaultQuery?: string;
  /**
   * Monaco/editor color theme string (for example `"vs-dark"`).
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  editorTheme?: string;
  /**
   * Default request headers injected by GraphiQL (`authorization`, `cookie`, `accept`, `custom`).
   * @defaultValue .{}
   * @remarks `GraphiQLHeaders`
   */
  headers?: { authorization?: string; cookie?: string; accept?: string; custom?: unknown[] };
  /**
   * Open documentation explorer panel on startup (`docExplorerOpen`), `shouldPersistHeaders`, `inputValueDeprecation`, `schemaDescription`, `isHeadersEditorEnabled`.
   * @defaultValue isHeadersEditorEnabled = true
   * @remarks `GraphiQL UI flags`
   */
  ideFlags?: boolean;
}

export interface StaticFilesConfig {
  /**
   * Root filesystem directory (relative to working directory or absolute) served on disk.
   * @defaultValue "public"
   * @remarks `[]const u8`
   */
  root?: string;
  /**
   * URL prefix mount path (must begin with `/`).
   * @defaultValue "/"
   * @remarks `[]const u8`
   */
  mount?: string;
  /**
   * Default document filename resolved when a directory URL is requested.
   * @defaultValue "index.html"
   * @remarks `[]const u8`
   */
  indexFile?: string;
  /**
   * Maximum servable file byte size.
   * @defaultValue 16 * 1024 * 1024
   * @remarks `usize`
   */
  maxFileSize?: number;
  /**
   * Value emitted in the `Cache-Control` response header.
   * @defaultValue "public, max-age=3600"
   * @remarks `[]const u8`
   */
  cacheControl?: string;
  /**
   * Inject live-reload SSE script into HTML files when true.
   * @defaultValue false
   * @remarks `bool`
   */
  liveReload?: boolean;
  /**
   * SSE live-reload endpoint path referenced by injected HTML script.
   * @defaultValue "/__httpx_liveReload"
   * @remarks `[]const u8`
   */
  reloadSsePath?: string;
  /**
   * Optional relative fallback HTML filename when a path misses on disk.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  spaFallback?: string | null;
  /**
   * Route prefixes (e.g. `&.{ "/api" }`) excluded from `spaFallback` rewrites.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  spaExcludePrefixes?: string[];
  /**
   * Enable filesystem reads (`false` limits serving to registered embedded assets).
   * @defaultValue true
   * @remarks `bool`
   */
  filesystem?: boolean;
}

export interface SpaConfig {
  /**
   * Build output directory (e.g. `"dist"`) containing the SPA bundle.
   * @defaultValue "dist"
   * @remarks `[]const u8`
   */
  root?: string;
  /**
   * Fallback HTML file returned for unmatched non-API client-side routes.
   * @defaultValue "index.html"
   * @remarks `[]const u8`
   */
  fallback?: string;
  /**
   * URL mount prefix.
   * @defaultValue "/"
   * @remarks `[]const u8`
   */
  mount?: string;
  /**
   * Allow reading files from `root` directory (`false` uses embedded store only).
   * @defaultValue true
   * @remarks `bool`
   */
  filesystem?: boolean;
  /**
   * Prefixes such as `&.{ "/api", "/metrics" }` that return 404 rather than serving `fallback`.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  excludePrefixes?: string[];
  /**
   * Inject live-reload script into served HTML responses.
   * @defaultValue false
   * @remarks `bool`
   */
  liveReload?: boolean;
  /**
   * Live-reload SSE endpoint path.
   * @defaultValue "/__httpx_liveReload"
   * @remarks `[]const u8`
   */
  reloadSsePath?: string;
  /**
   * Value sent in `Cache-Control` headers.
   * @defaultValue "public, max-age=3600"
   * @remarks `[]const u8`
   */
  cacheControl?: string;
}

export interface TemplateEngineConfig {
  /**
   * Enable template loading and rendering on `httpx.Server`.
   * @defaultValue true
   * @remarks `bool`
   */
  enabled?: boolean;
  /**
   * Base directory containing `.html` / Jinja template files.
   * @defaultValue "templates"
   * @remarks `[]const u8`
   */
  directory?: string;
  /**
   * Cache parsed template ASTs in memory across renders.
   * @defaultValue true
   * @remarks `bool`
   */
  enableCache?: boolean;
  /**
   * Maximum compiled templates retained in cache.
   * @defaultValue 1024
   * @remarks `usize`
   */
  maxTemplates?: number;
  /**
   * Maximum individual template source file size in bytes.
   * @defaultValue 10 * 1024 * 1024
   * @remarks `usize`
   */
  maxFileSize?: number;
  /**
   * Maximum nested `{% include %}` recursion depth (`32`), `maxInheritanceDepth` (`16`), and `maxMacroDepth` (`64`).
   * @defaultValue 32
   * @remarks `usize`
   */
  maxIncludeDepth?: number;
  /**
   * Raise a render error when a referenced template variable is undefined (`false` treats missing vars as empty/falsy).
   * @defaultValue false
   * @remarks `bool`
   */
  strictUndefined?: boolean;
  /**
   * HTML-escape variable interpolations automatically (`{{ value }}`).
   * @defaultValue true
   * @remarks `bool`
   */
  autoescape?: boolean;
  /**
   * Maximum rendered output size (`64 MiB`) and max `range()` loop items (`1_048_576`).
   * @defaultValue 64 << 20
   * @remarks `usize`
   */
  maxOutput?: number;
}

export interface CorsConfig {
  /**
   * Allowed origins supporting exact strings and `*` wildcards.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  allowedOrigins?: string[];
  /**
   * Regular expressions compiled via `regex.zig` matching allowed `Origin` headers.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  allowedOriginPatterns?: string[];
  /**
   * Emit `Access-Control-Allow-Origin: *`. Cannot be combined with `allowCredentials = true` (`corsIsSafe` returns false).
   * @defaultValue false
   * @remarks `bool`
   */
  allowAllOrigins?: boolean;
  /**
   * Allowed HTTP methods advertised in `Access-Control-Allow-Methods`.
   * @defaultValue &.{ "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS" }
   * @remarks `[]const []const u8`
   */
  allowedMethods?: string[];
  /**
   * Permitted request headers advertised in preflight responses.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  allowedHeaders?: string[];
  /**
   * Response headers exposed to browser JavaScript (`Access-Control-Expose-Headers`).
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  exposedHeaders?: string[];
  /**
   * Permit credentialed requests (`Access-Control-Allow-Credentials: true`).
   * @defaultValue false
   * @remarks `bool`
   */
  allowCredentials?: boolean;
  /**
   * Preflight cache TTL in seconds (`Access-Control-Max-Age`).
   * @defaultValue 600
   * @remarks `u32`
   */
  maxAgeSeconds?: number;
}

export interface RateLimiterPolicy {
  /**
   * Maximum token bucket refills / requests allowed per `windowMs`.
   * @defaultValue 100
   * @remarks `u32`
   */
  limit?: number;
  /**
   * Replenishment period window in milliseconds (positive integer).
   * @defaultValue 60_000
   * @remarks `i64`
   */
  windowMs?: number;
  /**
   * Extra instantaneous burst capacity above `limit`.
   * @defaultValue 0
   * @remarks `u32`
   */
  burst?: number;
  /**
   * Idle bucket eviction TTL in milliseconds.
   * @defaultValue 300_000
   * @remarks `i64`
   */
  ttlMs?: number;
}

export interface WebSocketClientConfig {
  /**
   * Custom HTTP upgrade headers attached to the WebSocket handshake request.
   * @defaultValue &.{}
   * @remarks `[]const Header`
   */
  headers?: Array<{ name: string; value: string }>;
  /**
   * Ordered list of offered `Sec-WebSocket-Protocol` subprotocol names.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  subprotocols?: string[];
  /**
   * Request RFC 7692 `permessage-deflate` compression during upgrade handshake.
   * @defaultValue false
   * @remarks `bool`
   */
  compression?: boolean;
  /**
   * TCP + TLS + HTTP upgrade handshake timeout in milliseconds.
   * @defaultValue 10_000
   * @remarks `u32`
   */
  connectMs?: number;
  /**
   * Maximum HTTP upgrade response head byte length.
   * @defaultValue 32 * 1024
   * @remarks `usize`
   */
  maxHead?: number;
  /**
   * TLS server verification mode for `wss://`: `.caBundle`, `.none`, or `.customBundle`.
   * @defaultValue .caBundle
   * @remarks `VerifyMode`
   */
  verify?: 'caBundle' | 'none' | 'customBundle';
  /**
   * Optional custom PEM CA certificate chain for `wss://`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  caPem?: string | null;
  /**
   * WebSocket frame and message session bounds (`maxMsgBytes`, `maxFrame`, `readMs`, `writeMs`, `autoPong`, etc.).
   * @defaultValue .{}
   * @remarks `websocket.Session.Config`
   * @fumadocsHref #type-table-web.ts-WebSocketSessionConfig
   */
  session?: WebSocketSessionConfig;
  /**
   * Upgrade authentication policy (`scheme = .none | .bearer | .basic`, credentials/token).
   * @defaultValue .{ .scheme = .none }
   * @remarks `websocketAuth.Config`
   */
  auth?: Record<string, unknown>;
}

export interface WebSocketServerConfig {
  /**
   * Subprotocols accepted during server handshake negotiation.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  subprotocols?: string[];
  /**
   * Accept `permessage-deflate` extension when offered by the client.
   * @defaultValue false
   * @remarks `bool`
   */
  compression?: boolean;
  /**
   * Custom origin validation callback `fn (*Context) bool` invoked before `101 Switching Protocols`.
   * @defaultValue null
   * @remarks `?*const fn (*Context) bool`
   */
  originCheck?: unknown | null;
  /**
   * Message frame size and timeout policy (`WebSocketSessionConfig`).
   * @defaultValue .{}
   * @remarks `websocket.Session.Config`
   * @fumadocsHref #type-table-web.ts-WebSocketSessionConfig
   */
  session?: WebSocketSessionConfig;
  /**
   * Lifecycle callbacks: `.context`, `.onOpen`, `.onMessage`, `.onClose`.
   * @defaultValue .{}
   * @remarks `Callbacks`
   */
  callbacks?: Record<string, unknown>;
  /**
   * Handshake auth validation (`scheme`, `token`, `username`, `password`, etc.).
   * @defaultValue .{}
   * @remarks `websocketAuth.Config`
   */
  auth?: Record<string, unknown>;
}

export interface WebSocketSessionConfig {
  /**
   * Maximum reassembled text or binary message payload size in bytes.
   * @defaultValue 16 * 1024 * 1024
   * @remarks `usize`
   */
  maxMsgBytes?: number;
  /**
   * Maximum single WebSocket frame payload length in bytes.
   * @defaultValue 16 * 1024 * 1024
   * @remarks `usize`
   */
  maxFrame?: number;
  /**
   * Internal read buffer chunk size in bytes.
   * @defaultValue 8 * 1024
   * @remarks `usize`
   */
  readBuf?: number;
  /**
   * Socket read timeout in milliseconds (`readMs`), write timeout (`writeMs` = `30_000`), and close handshake wait (`closeMs` = `5_000`).
   * @defaultValue 30_000
   * @remarks `u32`
   */
  readMs?: number;
  /**
   * Automatically reply with Pong frames when Ping frames arrive.
   * @defaultValue true
   * @remarks `bool`
   */
  autoPong?: boolean;
  /**
   * Upper bound on decompressed `permessage-deflate` payload bytes.
   * @defaultValue 16 * 1024 * 1024
   * @remarks `usize`
   */
  maxInflate?: number;
}

export interface SseEventConfig {
  /**
   * Optional SSE `event:` field name line.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  event?: string | null;
  /**
   * Optional numeric SSE `id:` line for client `Last-Event-ID` resumption.
   * @defaultValue null
   * @remarks `?u64`
   */
  id?: number | null;
  /**
   * Optional `retry:` reconnection delay in milliseconds.
   * @defaultValue null
   * @remarks `?u32`
   */
  retryMs?: number | null;
}

export interface WatcherConfig {
  /**
   * Root directory monitored by `httpx.Watcher`.
   * @defaultValue ""
   * @remarks `[]const u8`
   */
  dirPath?: string;
  /**
   * Optional file extension filter (for example `&.{ ".html", ".css" }`). Empty watches all files.
   * @defaultValue &.{}
   * @remarks `[]const []const u8`
   */
  extensions?: string[];
  /**
   * Polling scan interval in milliseconds when polling backend is active.
   * @defaultValue 50
   * @remarks `u64`
   */
  pollMs?: number;
  /**
   * Coalesce rapid successive modifications into one event within this window in milliseconds.
   * @defaultValue 50
   * @remarks `i64`
   */
  debounceMs?: number;
  /**
   * Backend strategy: `.auto`, `.native`, `.poll`, or `.hybrid`.
   * @defaultValue .auto
   * @remarks `BackendMode`
   * @fumadocsType `.auto | .native | .poll | .hybrid`
   */
  mode?: 'auto' | 'native' | 'poll' | 'hybrid';
  /**
   * Automatically fall back to polling if native OS directory notifications are unavailable or overflow.
   * @defaultValue true
   * @remarks `bool`
   */
  allowFallback?: boolean;
  /**
   * Recurse into subdirectories up to `maxDepth` (`32`).
   * @defaultValue true
   * @remarks `bool`
   */
  recursive?: boolean;
  /**
   * Directory names skipped during scans and watches.
   * @defaultValue &.{ "node_modules", ".git", ".zig-cache", "zig-out", "zig-pkg", ".cache", "dist" }
   * @remarks `[]const []const u8`
   */
  ignoredDirs?: string[];
  /**
   * File modification callback `fn (event: WatchEvent, userData: ?*anyopaque) void`.
   * @defaultValue null
   * @remarks `?*const fn (WatchEvent, ?*anyopaque) void`
   */
  onChange?: unknown | null;
  /**
   * Backend lifecycle status callback (`nativeActive`, `pollingActive`, `fallbackActivated`, `overflowDetected`, etc.).
   * @defaultValue null
   * @remarks `?StatusCallback`
   */
  onStatus?: unknown | null;
  /**
   * Opaque user context pointer passed to `onChange` and `onStatus`.
   * @defaultValue null
   * @remarks `?*anyopaque`
   */
  userData?: unknown | null;
  /**
   * Maximum tracked files (`100_000`) and maximum recursion depth (`32`).
   * @defaultValue 100_000
   * @remarks `usize`
   */
  maxFiles?: number;
}

export interface SiteHostConfig {
  /**
   * Directory root when serving website pages and assets from disk. Mutually exclusive with `embedded`.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  filesystem?: string | null;
  /**
   * Compile-time embedded asset manifest slice (`httpx.assets.EmbeddedFile`). Mutually exclusive with `filesystem`.
   * @defaultValue null
   * @remarks `?[]const EmbeddedFile`
   */
  embedded?: unknown[] | null;
  /**
   * Public URL mount base prefix (must start with `/`).
   * @defaultValue "/"
   * @remarks `[]const u8`
   */
  base?: string;
  /**
   * Route generation style: `.clean` (`/about`), `.html` (`/about.html`), or `.both`.
   * @defaultValue .both
   * @remarks `routes.UrlStyle`
   * @fumadocsType `.clean | .html | .both`
   */
  urls?: 'clean' | 'html' | 'both';
  /**
   * Trailing slash handling policy (`.serveBoth`, `.redirectSlash`, `.redirectNoSlash`, `.strict`).
   * @defaultValue .serveBoth
   * @remarks `TrailingSlash`
   */
  trailing?: 'serveBoth' | 'redirectSlash' | 'redirectNoSlash' | 'strict';
  /**
   * Index basename resolved inside directories (`"index"` maps `index.html`).
   * @defaultValue "index"
   * @remarks `[]const u8`
   */
  indexBase?: string;
  /**
   * Optional HTML fallback file for client-side SPA routes.
   * @defaultValue null
   * @remarks `?[]const u8`
   */
  spaFallback?: string | null;
  /**
   * Watch filesystem changes (`watch = true`) and inject live reload (`reload = true`).
   * @defaultValue true
   * @remarks `bool`
   */
  watch?: boolean;
  /**
   * Template engine configuration and optional explicit `templateDir`.
   * @defaultValue .{}
   * @remarks `templates.Config`
   */
  templates?: TemplateEngineConfig;
}
