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

export const DATA_FEATURES: readonly FeatureEntry[] = [
  // G. URL, URI, and network parsing
  {
    id: 'url-parsing',
    name: 'URL parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'uri-parsing',
    name: 'URI parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'url-construction',
    name: 'URL construction',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'relative-url-resolution',
    name: 'Relative URL resolution',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig'), 'RFC 3986 resolution for redirects'),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig'), 'resolveInPlace'),
    },
  },
  {
    id: 'url-normalization',
    name: 'URL normalization',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': par('stdlib', stdSrc('std/Uri.zig'), 'Basic normalization'),
    },
  },
  {
    id: 'percent-encoding',
    name: 'Percent encoding',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'percent-decoding',
    name: 'Percent decoding',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'query-parsing',
    name: 'Query string parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'query-serialization',
    name: 'Query string serialization',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'repeated-query-params',
    name: 'Repeated query parameters',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'url-fragments',
    name: 'URL fragments',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'ipv4-parsing',
    name: 'IPv4 parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/address.zig')),
      'std.http': sup('stdlib', stdSrc('std/Io/net.zig'), 'Via std.Io.net'),
    },
  },
  {
    id: 'ipv6-parsing',
    name: 'IPv6 parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/address.zig')),
      'std.http': sup('stdlib', stdSrc('std/Io/net.zig'), 'Via std.Io.net'),
    },
  },
  {
    id: 'cidr-parsing',
    name: 'CIDR parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/address.zig'), 'Cidr.parse and contains() for IPv4, IPv6, and v4-mapped IPv6 prefixes'),
      'std.http': no(),
    },
  },
  {
    id: 'host-port-parsing',
    name: 'Host and port parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/parse.zig'), 'parseAuthority'),
      'std.http': sup('stdlib', stdSrc('std/Uri.zig')),
    },
  },
  {
    id: 'domain-name-handling',
    name: 'Domain name handling',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/dns/resolver.zig'), 'encodeName / decodeName'),
      'std.http': par('stdlib', stdSrc('std/Io/net.zig'), 'HostName validation'),
    },
  },
  {
    id: 'header-parsing',
    name: 'HTTP header parsing',
    category: 'url-parsing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http1/common/parser.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/HeadParser.zig')),
    },
  },
  {
    id: 'header-serialization',
    name: 'HTTP header serialization',
    category: 'url-parsing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/protocols/http1/common/writer.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cookie-parsing',
    name: 'Cookie parsing',
    category: 'url-parsing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cookies.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cookie-serialization',
    name: 'Cookie serialization',
    category: 'url-parsing',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cookies.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'mime-parsing',
    name: 'MIME type parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/mime.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'content-type-parsing',
    name: 'Content-Type parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/mime.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'content-disposition-parsing',
    name: 'Content-Disposition parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/parser.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'multipart-parsing',
    name: 'Multipart form-data parsing',
    category: 'url-parsing',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/parser.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'urlencoded-form-parsing',
    name: 'URL-encoded form parsing',
    category: 'url-parsing',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'http-date-parsing',
    name: 'HTTP date parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/parse.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'accept-header-parsing',
    name: 'Accept header parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/negotiate.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'auth-header-parsing',
    name: 'Authorization header parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/root.zig'), 'Basic, Bearer, API key, Digest'),
      'std.http': no(),
    },
  },
  {
    id: 'range-header-parsing',
    name: 'Range header parsing',
    category: 'url-parsing',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/static.zig')),
      'std.http': no(),
    },
  },

  // H. Data formats and serialization
  {
    id: 'fmt-json',
    name: 'JSON',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'Wraps std.json with HTTP helpers'),
      'std.http': sup('stdlib', stdSrc('std/json.zig'), 'Available in std.json'),
    },
  },
  {
    id: 'fmt-xml',
    name: 'XML',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/xml.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'fmt-html',
    name: 'HTML',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/html.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'fmt-form-urlencoded',
    name: 'Form URL encoding',
    category: 'data-formats',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/http/uri.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'fmt-multipart',
    name: 'Multipart forms',
    category: 'data-formats',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/multipart/encoder.zig'), 'Encoder & parser'),
      'std.http': no(),
    },
  },
  {
    id: 'fmt-binary',
    name: 'Binary payloads',
    category: 'data-formats',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'fmt-streaming-ser',
    name: 'Streaming serialization',
    category: 'data-formats',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'writeNdjson() plus BodySource/CallbackReader streaming producers'),
      'std.http': sup('stdlib', stdSrc('std/json.zig'), 'std.json.Stringify writer'),
    },
  },
  {
    id: 'fmt-streaming-de',
    name: 'Streaming deserialization',
    category: 'data-formats',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'Incremental NdjsonStream(T) plus streaming chunk/multipart/SAX readers'),
      'std.http': sup('stdlib', stdSrc('std/json.zig'), 'std.json.Scanner streaming'),
    },
  },
  {
    id: 'fmt-typed-ser',
    name: 'Typed serialization',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'encode()'),
      'std.http': sup('stdlib', stdSrc('std/json.zig')),
    },
  },
  {
    id: 'fmt-typed-de',
    name: 'Typed deserialization',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'decode(T, ...)'),
      'std.http': sup('stdlib', stdSrc('std/json.zig')),
    },
  },
  {
    id: 'fmt-schema-validation',
    name: 'Schema validation',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': ext(httpxSrc('build.zig.zon'), 'Uses zigantic-0.0.5 package'),
      'std.http': no(),
    },
  },
  {
    id: 'fmt-custom-ser',
    name: 'Custom serializers',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'Serializer(T) interface plus std.json stringify hooks'),
      'std.http': sup('stdlib', stdSrc('std/json.zig'), 'jsonStringify hook'),
    },
  },
  {
    id: 'fmt-custom-de',
    name: 'Custom deserializers',
    category: 'data-formats',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/utils/json.zig'), 'Deserializer(T) interface plus std.json parse hooks'),
      'std.http': sup('stdlib', stdSrc('std/json.zig'), 'jsonParse hook'),
    },
  },

  // I. HTML and XML processing
  {
    id: 'html-parsing',
    name: 'HTML parsing',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/html.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'html-dom',
    name: 'HTML DOM',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/dom.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'xml-parsing',
    name: 'XML parsing',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/xml.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'xml-dom',
    name: 'XML DOM',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/dom.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'html-serialization',
    name: 'HTML serialization',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/document.zig'), 'innerHtml / outerHtml'),
      'std.http': no(),
    },
  },
  {
    id: 'xml-serialization',
    name: 'XML serialization',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/xml.zig'), 'serializeDocument() with XML declaration, entity escaping, comments, and CDATA'),
      'std.http': no(),
    },
  },
  {
    id: 'css-selectors',
    name: 'CSS selectors',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/selector.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'selector-queries',
    name: 'Selector queries',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/document.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'dom-traversal',
    name: 'DOM traversal',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/document.zig'), 'parent, nextSibling, prevSibling, firstChild'),
      'std.http': no(),
    },
  },
  {
    id: 'dom-modification',
    name: 'DOM modification',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/document.zig'), 'setAttr, removeAttr, replaceText'),
      'std.http': no(),
    },
  },
  {
    id: 'html-entity-decode',
    name: 'HTML entity decoding',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/html.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'html-entity-encode',
    name: 'HTML entity encoding',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/site/templates/renderer.zig'), 'Auto-escaping in templates'),
      'std.http': no(),
    },
  },
  {
    id: 'feed-rss',
    name: 'RSS',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/feed.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'feed-atom',
    name: 'Atom',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/feed.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'sitemap-parse',
    name: 'Sitemap parsing',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/sitemap.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'sitemap-gen',
    name: 'Sitemap generation',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/sitemap.zig'), 'generate() and generateIndex() emitting sitemaps.org 0.9 XML'),
      'std.http': no(),
    },
  },
  {
    id: 'html-streaming-parse',
    name: 'Streaming HTML/XML parsing',
    category: 'html-xml',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/parsing/sax.zig'), 'Incremental SAX-style StreamParser with bounded token memory'),
      'std.http': no(),
    },
  },

  // J. Authentication and authorization
  {
    id: 'auth-basic',
    name: 'Basic authentication',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/basic.zig'), 'Constant-time ctEql verify'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Basic header support from URL userinfo'),
    },
  },
  {
    id: 'auth-bearer',
    name: 'Bearer authentication',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/bearer.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'auth-apikey',
    name: 'API key authentication',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/bearer.zig'), 'parseApiKey'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-jwt',
    name: 'JWT',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/jwt.zig'), 'RFC 7519 HS256/HS384/HS512 sign/verify with constant-time MAC and exp/nbf/iss/aud claim checks'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-oauth2',
    name: 'OAuth 2.0',
    category: 'auth-authz',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/oauth2.zig'), 'RFC 6749 authorization_code + PKCE URL, client_credentials, and refresh_token grants'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-oidc',
    name: 'OpenID Connect',
    category: 'auth-authz',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/oauth2.zig'), 'OIDC 1.0 /.well-known/openid-configuration discovery and ID token extraction'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-digest',
    name: 'Digest authentication',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/digest.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'auth-hmac',
    name: 'HMAC authentication',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/webhook.zig'), 'HMAC-SHA256 webhook verification'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-session',
    name: 'Session authentication',
    category: 'auth-authz',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/provider.zig'), 'SessionAuth cookie extractor and AuthProvider adapter'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-cookie',
    name: 'Cookie authentication',
    category: 'auth-authz',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/cookies.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'auth-middleware',
    name: 'Authentication middleware',
    category: 'auth-authz',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/middleware/security.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'authz-middleware',
    name: 'Authorization middleware',
    category: 'auth-authz',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/rbac.zig'), 'httpx.auth.rbac.enforcePermission middleware helper returning 401/403'),
      'std.http': no(),
    },
  },
  {
    id: 'authz-rbac',
    name: 'Role-based access control',
    category: 'auth-authz',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/rbac.zig'), 'Declarative Role/Policy matcher with exact and prefix:* wildcards'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-custom-providers',
    name: 'Custom authentication providers',
    category: 'auth-authz',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/provider.zig'), 'Pluggable AuthProvider vtable and enforceAuth() middleware'),
      'std.http': no(),
    },
  },
  {
    id: 'auth-token-refresh',
    name: 'Token refresh',
    category: 'auth-authz',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/web/http/auth/oauth2.zig'), 'refreshAccessToken() and TokenResponse.isExpired()'),
      'std.http': no(),
    },
  },

  // K. Networking and transport
  {
    id: 'net-tcp-client',
    name: 'TCP client',
    category: 'networking-transport',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig')),
      'std.http': sup('stdlib', stdSrc('std/Io/net.zig'), 'Provided by std.Io.net'),
    },
  },
  {
    id: 'net-tcp-server',
    name: 'TCP server',
    category: 'networking-transport',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig')),
      'std.http': sup('stdlib', stdSrc('std/Io/net.zig'), 'Provided by std.Io.net'),
    },
  },
  {
    id: 'net-udp-client',
    name: 'UDP client',
    category: 'networking-transport',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/udp.zig')),
      'std.http': no('HTTP only; UDP lives in std.Io.net'),
    },
  },
  {
    id: 'net-udp-server',
    name: 'UDP server',
    category: 'networking-transport',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/udp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'net-ipv4',
    name: 'IPv4',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/address.zig')),
      'std.http': sup('stdlib', stdSrc('std/Io/net.zig')),
    },
  },
  {
    id: 'net-ipv6',
    name: 'IPv6',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/net/address.zig')),
      'std.http': sup('stdlib', stdSrc('std/Io/net.zig')),
    },
  },
  {
    id: 'net-uds',
    name: 'Unix domain sockets',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/uds.zig'), 'UdsSocket and UdsListener over std.Io.net.UnixAddress'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io.net on POSIX'),
    },
  },
  {
    id: 'net-pooling',
    name: 'Connection pooling',
    category: 'networking-transport',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/pool.zig'), 'H1, TLS, H2, and H3 pools'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'LRU ConnectionPool'),
    },
  },
  {
    id: 'net-conn-limits',
    name: 'Connection limits',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig'), 'limits.maxConnections'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig'), 'free_size limit on client pool'),
    },
  },
  {
    id: 'net-conn-reuse',
    name: 'Socket connection reuse',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/pool.zig')),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'net-sock-config',
    name: 'Socket configuration',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig'), 'setNoDelay, setKeepAlive, timeouts'),
      'std.http': no(),
    },
  },
  {
    id: 'net-tcp-keepalive',
    name: 'TCP keep-alive',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig'), 'setKeepAlive'),
      'std.http': no(),
    },
  },
  {
    id: 'net-read-timeouts',
    name: 'Read timeouts',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig'), 'setReadTimeoutMs'),
      'std.http': no(),
    },
  },
  {
    id: 'net-write-timeouts',
    name: 'Write timeouts',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig'), 'setWriteTimeoutMs'),
      'std.http': no(),
    },
  },
  {
    id: 'net-connect-timeouts',
    name: 'Connect timeouts',
    category: 'networking-transport',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/sockets/tcp.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'net-graceful-shutdown',
    name: 'Graceful shutdown',
    category: 'networking-transport',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig'), 'stop() + signal manager'),
      'std.http': no(),
    },
  },
  {
    id: 'net-cancellation',
    name: 'Transport cancellation',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Via std.Io cancellation'),
    },
  },
  {
    id: 'net-concurrent-conns',
    name: 'Concurrent connections',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/core.zig')),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Thread-safe pool'),
    },
  },
  {
    id: 'net-async-io',
    name: 'Asynchronous I/O',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/concurrency/worker.zig'), 'spawnFuture() std.Io.Future concurrency plus bounded worker Pool'),
      'std.http': par('stdlib', stdSrc('std/http/Client.zig'), 'Uses caller-supplied std.Io'),
    },
  },
  {
    id: 'net-custom-transports',
    name: 'Custom transports',
    category: 'networking-transport',
    scope: 'both',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/testing/mock.zig'), 'Mock transport + Stream vtable'),
      'std.http': par('stdlib', stdSrc('std/http/Server.zig'), 'Accepts any std.Io.Reader / Writer'),
    },
  },
  {
    id: 'net-transport-abstraction',
    name: 'Transport abstraction',
    category: 'networking-transport',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/common/stream.zig'), 'common.stream.Stream'),
      'std.http': sup('stdlib', stdSrc('std/Io/Reader.zig'), 'std.Io.Reader / Writer'),
    },
  },

  // L. Compression and decompression
  {
    id: 'cmp-gzip-c',
    name: 'Gzip compression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/gzip.zig')),
      'std.http': no('Decompression only in std.http'),
    },
  },
  {
    id: 'cmp-gzip-d',
    name: 'Gzip decompression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/gzip.zig')),
      'std.http': sup('stdlib', stdSrc('std/http.zig'), 'ContentEncoding.gzip'),
    },
  },
  {
    id: 'cmp-deflate-c',
    name: 'Deflate compression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/deflate.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-deflate-d',
    name: 'Deflate decompression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/deflate.zig')),
      'std.http': sup('stdlib', stdSrc('std/http.zig'), 'ContentEncoding.deflate (zlib)'),
    },
  },
  {
    id: 'cmp-brotli-c',
    name: 'Brotli compression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': ext(httpxSrc('src/compression/brotli.zig'), 'Via brotli-0.0.8 Zig package'),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-brotli-d',
    name: 'Brotli decompression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': ext(httpxSrc('src/compression/brotli.zig'), 'Via brotli-0.0.8 Zig package'),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-zstd-c',
    name: 'Zstandard compression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': ext(httpxSrc('src/compression/zstd.zig'), 'Via zstd-0.0.6 Zig package'),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-zstd-d',
    name: 'Zstandard decompression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': ext(httpxSrc('src/compression/zstd.zig'), 'Via zstd-0.0.6 Zig package'),
      'std.http': sup('stdlib', stdSrc('std/http.zig'), 'ContentEncoding.zstd'),
    },
  },
  {
    id: 'cmp-streaming-c',
    name: 'Streaming compression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/codec.zig'), 'Unified StreamCompressor across gzip, deflate, zlib, brotli, and zstd'),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-streaming-d',
    name: 'Streaming decompression',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/codec.zig'), 'Unified bounded StreamDecompressor across gzip, deflate, zlib, brotli, and zstd'),
      'std.http': sup('stdlib', stdSrc('std/http.zig'), 'bodyReaderDecompressing'),
    },
  },
  {
    id: 'cmp-auto-client',
    name: 'Automatic content decompression',
    category: 'compression',
    scope: 'client',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/client/http/request.zig'), 'Multi-layer decodeResponseBodyLimited'),
      'std.http': sup('stdlib', stdSrc('std/http/Client.zig')),
    },
  },
  {
    id: 'cmp-auto-server',
    name: 'Automatic response compression',
    category: 'compression',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/encoding.zig'), 'zstd/br/gzip/deflate negotiation'),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-negotiation',
    name: 'Content-Encoding negotiation',
    category: 'compression',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/encoding.zig')),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-levels',
    name: 'Configurable compression levels',
    category: 'compression',
    scope: 'shared',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/compression/brotli.zig'), 'Brotli quality & codec Config'),
      'std.http': no(),
    },
  },
  {
    id: 'cmp-threshold',
    name: 'Compression size thresholds',
    category: 'compression',
    scope: 'server',
    libraries: {
      'httpx.zig': sup('native', httpxSrc('src/server/http/encoding.zig')),
      'std.http': no(),
    },
  },
];
