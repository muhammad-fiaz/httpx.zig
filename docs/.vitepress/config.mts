import { defineConfig } from "vitepress";
import llmstxt from "vitepress-plugin-llms";

// Site configuration
export const SITE_URL = "https://muhammad-fiaz.github.io/httpx.zig";
export const SITE_NAME = "httpx.zig";
export const SITE_DESCRIPTION = "A production-ready, high-performance HTTP client and server library for Zig with HTTP/1.x, HTTP/2, HTTP/3, concurrency, proxy support, and protocol primitives.";

// Google Analytics and Google Tag Manager IDs
export const GA_ID = "G-6BVYCRK57P";
export const GTM_ID = "GTM-P4M9T8ZR";

// Google AdSense Client ID
export const ADSENSE_CLIENT_ID = "ca-pub-2040560600290490";

// Microsoft Clarity Project ID
export const CLARITY_ID = "z5vdzih779";

// SEO Keywords
export const KEYWORDS = "zig, http, https, http3, quic, server, client, networking, library, async, production, connection pooling, middleware, routing, tls, ssl, performance, socks5h, proxy";


export default defineConfig({
  lang: "en-US",
  title: SITE_NAME,
  description: SITE_DESCRIPTION,
  base: "/httpx.zig/",
  lastUpdated: true,
  cleanUrls: false,

  sitemap: {
    // Per VitePress docs: when `base` is set, append it (with trailing
    // slash) to the hostname so generated loc entries keep the subpath.
    hostname: `${SITE_URL}/`,
  },

  vite: {
    plugins: [llmstxt()],
  },


  head: [
    // Primary Meta Tags
    ["meta", { name: "title", content: SITE_NAME }],
    ["meta", { name: "description", content: SITE_DESCRIPTION }],
    ["meta", { name: "keywords", content: KEYWORDS }],
    ["meta", { name: "author", content: "Muhammad Fiaz" }],
    ["meta", { name: "robots", content: "index, follow" }],
    ["meta", { name: "language", content: "English" }],
    ["meta", { name: "revisit-after", content: "7 days" }],
    ["meta", { name: "generator", content: "VitePress" }],

    // Open Graph
    ["meta", { property: "og:type", content: "website" }],
    ["meta", { property: "og:url", content: SITE_URL }],
    ["meta", { property: "og:title", content: SITE_NAME }],
    ["meta", { property: "og:description", content: SITE_DESCRIPTION }],
    ["meta", { property: "og:image", content: `${SITE_URL}/cover.png` }],
    ["meta", { property: "og:image:width", content: "1536" }],
    ["meta", { property: "og:image:height", content: "1024" }],
    ["meta", { property: "og:image:alt", content: "httpx.zig - High Performance Zig HTTP Library" }],
    ["meta", { property: "og:image:secure_url", content: `${SITE_URL}/cover.png` }],
    ["meta", { property: "og:site_name", content: SITE_NAME }],
    ["meta", { property: "og:locale", content: "en_US" }],

    // Twitter Card
    ["meta", { name: "twitter:card", content: "summary_large_image" }],
    ["meta", { name: "twitter:url", content: SITE_URL }],
    ["meta", { name: "twitter:title", content: SITE_NAME }],
    ["meta", { name: "twitter:description", content: SITE_DESCRIPTION }],
    ["meta", { name: "twitter:image", content: `${SITE_URL}/cover.png` }],
    ["meta", { name: "twitter:image:alt", content: "httpx.zig - High Performance Zig HTTP Library" }],
    ["meta", { name: "twitter:site", content: "@muhammadfiaz_" }],
    ["meta", { name: "twitter:creator", content: "@muhammadfiaz_" }],

    // Canonical URL is emitted per page in transformPageData below.

    // Favicons
    ["link", { rel: "icon", href: "/httpx.zig/favicon.ico" }],
    ["link", { rel: "icon", type: "image/png", sizes: "16x16", href: "/httpx.zig/favicon-16x16.png" }],
    ["link", { rel: "icon", type: "image/png", sizes: "32x32", href: "/httpx.zig/favicon-32x32.png" }],
    ["link", { rel: "apple-touch-icon", sizes: "180x180", href: "/httpx.zig/apple-touch-icon.png" }],
    ["link", { rel: "icon", type: "image/png", sizes: "192x192", href: "/httpx.zig/android-chrome-192x192.png" }],
    ["link", { rel: "icon", type: "image/png", sizes: "512x512", href: "/httpx.zig/android-chrome-512x512.png" }],
    ["link", { rel: "manifest", href: "/httpx.zig/site.webmanifest" }],

    // Theme color
    ["meta", { name: "theme-color", content: "#f7a41d" }],
    ["meta", { name: "msapplication-TileColor", content: "#f7a41d" }],

    // Google Analytics
    [
      "script",
      { async: "", src: `https://www.googletagmanager.com/gtag/js?id=${GA_ID}` },
    ],
    [
      "script",
      {},
      `window.dataLayer = window.dataLayer || [];
function gtag(){dataLayer.push(arguments);}
gtag('js', new Date());
gtag('config', '${GA_ID}');`,
    ],

    // Google Tag Manager (noscript fallback is injected after <body> in transformHtml)
    ...(GTM_ID
      ? ([
          [
            "script",
            {},
            `(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start': new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0], j=d.createElement(s), dl=l!='dataLayer'?'&l='+l:''; j.async=true; j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl; f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer','${GTM_ID}');`,
          ],
        ] as [string, Record<string, string>, string][])
      : []),

    // Google AdSense
    [
      "script",
      {
        async: "",
        src: `https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${ADSENSE_CLIENT_ID}`,
        crossorigin: "anonymous",
      },
    ],

    // Microsoft Clarity
    ...(CLARITY_ID
      ? ([
          [
            "script",
            {},
            `(function(c,l,a,r,i,t,y){
              c[a]=c[a]||function(){(c[a].q=c[a].q||[]).push(arguments)};
              t=l.createElement(r);t.async=1;t.src="https://www.clarity.ms/tag/"+i;
              y=l.getElementsByTagName(r)[0];y.parentNode.insertBefore(t,y);
            })(window, document, "clarity", "script", "${CLARITY_ID}");`,
          ],
        ] as [string, Record<string, string>, string][])
      : []),
  ],

  transformHtml(html) {
    if (!GTM_ID) return html;
    const noscript = `<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=${GTM_ID}" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>`;
    return html.replace(/<body([^>]*)>/, `<body$1>\n    ${noscript}`);
  },

  // No ignoreDeadLinks: every internal link resolves (audited), so any
  // future dead link fails the docs build loudly instead of rotting.

  transformPageData(pageData: any) {
    // Dynamic OG image generation based on page title
    const pageTitle = pageData.title || SITE_NAME;
    const pageDescription = pageData.description || SITE_DESCRIPTION;
    // Resolve the published URL. cleanUrls is disabled, so regular pages end
    // in `.html` while directory index pages keep their trailing slash.
    const cleanPath = pageData.relativePath.replace(/\.md$/, "");
    let canonicalUrl: string;
    if (cleanPath === "index") {
      canonicalUrl = `${SITE_URL}/`;
    } else if (cleanPath.endsWith("/index")) {
      canonicalUrl = `${SITE_URL}/${cleanPath.slice(0, -"index".length)}`;
    } else {
      canonicalUrl = `${SITE_URL}/${cleanPath}.html`;
    }

    pageData.frontmatter.head ??= [];
    pageData.frontmatter.head.push(
      ["link", { rel: "canonical", href: canonicalUrl }],
      ["meta", { property: "og:title", content: `${pageTitle} | ${SITE_NAME}` }],
      ["meta", { property: "og:url", content: canonicalUrl }],
      ["meta", { name: "twitter:url", content: canonicalUrl }]
    );

    if (pageData.frontmatter.description) {
      pageData.frontmatter.head.push(
        ["meta", { property: "og:description", content: pageData.frontmatter.description }],
        ["meta", { name: "description", content: pageData.frontmatter.description }]
      );
    }

    // Dynamic JSON-LD Schema
    const isHome = pageData.relativePath === 'index.md';
    const lastUpdated = pageData.lastUpdated
      ? new Date(pageData.lastUpdated).toISOString()
      : new Date().toISOString();

    // Base Graph
    const graph: any[] = [];

    // 1. WebSite Schema (Global, but usually best on Home)
    if (isHome) {
      graph.push({
        "@type": "WebSite",
        "name": SITE_NAME,
        "url": SITE_URL,
        "description": SITE_DESCRIPTION,
        "author": {
          "@type": "Person",
          "name": "Muhammad Fiaz",
          "url": "https://github.com/muhammad-fiaz"
        }
      });
    }

    // 2. Main Entity Schema (SoftwareApplication or TechArticle)
    const authorSchema = {
      "@type": "Person",
      "name": "Muhammad Fiaz",
      "url": "https://muhammadfiaz.com",
      "sameAs": [
        "https://github.com/muhammad-fiaz",
        "https://www.linkedin.com/in/muhammad-fiaz-",
        "https://x.com/muhammadfiaz_"
      ]
    };

    const primarySchema: Record<string, any> = {
      "@type": isHome ? "SoftwareApplication" : "TechArticle",
      "name": isHome ? SITE_NAME : pageTitle,
      "description": pageDescription,
      "url": canonicalUrl,
      "image": `${SITE_URL}/cover.png`,
      "author": authorSchema,
      "publisher": {
        "@type": "Organization",
        "name": "httpx.zig",
        "url": SITE_URL,
        "logo": {
          "@type": "ImageObject",
          "url": `${SITE_URL}/logo.png`
        }
      }
    };

    if (isHome) {
      Object.assign(primarySchema, {
        "applicationCategory": "DeveloperApplication",
        "operatingSystem": "Cross-platform",
        "programmingLanguage": "Zig",
        "offers": {
          "@type": "Offer",
          "price": "0",
          "priceCurrency": "USD"
        },
        "downloadUrl": "https://github.com/muhammad-fiaz/httpx.zig",
        "softwareVersion": "0.2.4",
        "license": "https://opensource.org/licenses/MIT"
      });
    } else {
      // Extract section from path (e.g. guide/getting-started -> Guide)
      const pathParts = pageData.relativePath.split('/');
      const section = pathParts.length > 1
        ? pathParts[0].charAt(0).toUpperCase() + pathParts[0].slice(1)
        : 'Documentation';

      Object.assign(primarySchema, {
        "headline": pageTitle,
        "articleSection": section,
        "mainEntityOfPage": {
          "@type": "WebPage",
          "@id": canonicalUrl
        },
        "datePublished": "2026-01-01T00:00:00Z",
        "dateModified": lastUpdated
      });
    }
    graph.push(primarySchema);

    // 3. BreadcrumbList Schema
    const breadcrumbs: Record<string, unknown>[] = [
      { "@type": "ListItem", position: 1, name: "Home", item: `${SITE_URL}/` },
    ];
    if (!isHome) {
      breadcrumbs.push({
        "@type": "ListItem",
        position: 2,
        name: pageTitle,
        item: canonicalUrl,
      });
    }
    graph.push({ "@type": "BreadcrumbList", itemListElement: breadcrumbs });

    pageData.frontmatter.head.push([
      "script",
      { type: "application/ld+json" },
      JSON.stringify({
        "@context": "https://schema.org",
        "@graph": graph
      })
    ]);
  },

  themeConfig: {
    logo: "/logo.png",
    siteTitle: "httpx.zig",

    nav: [
      { text: "Home", link: "/" },
      { text: "Guide", link: "/guide/getting-started" },
      { text: "API", link: "/api/" },
      { text: "Web", link: "/web/graphql" },
      { text: "Protocols", link: "/protocols/http-1.1" },
      { text: "Security", link: "/security/overview" },
      { text: "Observability", link: "/observability/logging" },
      { text: "Examples", link: "/examples/" },
      { text: "Benchmarks", link: "/reference/benchmarks" },
      { text: "Releases", link: "https://github.com/muhammad-fiaz/httpx.zig/releases" },
      {
        text: "Support",
        items: [
          { text: "Sponsor", link: "https://github.com/sponsors/muhammad-fiaz" },
          { text: "Donate", link: "https://pay.muhammadfiaz.com" },
        ],
      },
      { text: "GitHub", link: "https://github.com/muhammad-fiaz/httpx.zig" },
    ],

    sidebar: {
      "/guide/": [
        {
          text: "Getting Started",
          items: [
            { text: "Getting Started", link: "/guide/getting-started" },
            { text: "Installation", link: "/guide/installation" },
            { text: "Troubleshooting", link: "/guide/troubleshooting" },
          ],
        },
        {
          text: "Client Guide",
          items: [
            { text: "Client Basics", link: "/guide/client-basics" },
            { text: "Requests & Options", link: "/guide/requests" },
            { text: "Responses & Parsing", link: "/guide/responses" },
            { text: "Streaming Transfers", link: "/guide/streaming" },
            { text: "File Downloads", link: "/guide/downloads" },
            { text: "Cookie Handling", link: "/guide/cookies" },
            { text: "Authentication", link: "/guide/authentication" },
            { text: "Connection Pooling", link: "/guide/pooling" },
            { text: "Concurrency", link: "/guide/concurrency" },
            { text: "Proxies & SOCKS5", link: "/guide/proxies" },
            { text: "TLS & HTTPS", link: "/guide/tls" },
            { text: "DNS Resolution", link: "/guide/dns" },
          ],
        },
        {
          text: "Server Guide",
          items: [
            { text: "Routing", link: "/guide/routing" },
            { text: "Testing Server", link: "/guide/testing" },
            { text: "Middleware", link: "/guide/middleware" },
            { text: "Static Files & SPA", link: "/guide/static-files" },
            { text: "Single-File Deployment", link: "/guide/single-file" },
            { text: "Multipart Uploads", link: "/guide/multipart" },
            { text: "Session Management", link: "/guide/sessions" },
            { text: "Rate Limiting", link: "/guide/rate-limiting" },
            { text: "WebSockets", link: "/guide/websockets" },
            { text: "Signals & Graceful Shutdown", link: "/guide/signals" },
            { text: "Server-Sent Events", link: "/web/sse" },
            { text: "Deployment & Nginx", link: "/guide/deployment" },
          ],
        },
        {
          text: "Advanced & Protocols",
          items: [
            { text: "HTTP/2", link: "/guide/http2" },
            { text: "HTTP/3", link: "/guide/http3" },
            { text: "GraphQL", link: "/guide/graphql" },
            { text: "OpenAPI", link: "/guide/openapi" },
            { text: "Swagger UI", link: "/guide/swagger-ui" },
            { text: "ReDoc", link: "/guide/redoc" },
            { text: "Scalar", link: "/guide/scalar" },
            { text: "GraphiQL", link: "/guide/graphiql" },
            { text: "Parsing Architecture", link: "/guide/parsing" },
            { text: "Caching", link: "/guide/caching" },
            { text: "Compression", link: "/guide/compression" },
            { text: "Unix Domain Sockets", link: "/guide/unix-sockets" },
            { text: "Metrics", link: "/guide/metrics" },
            { text: "Interceptors", link: "/guide/interceptors" },
            { text: "Benchmarks", link: "/reference/benchmarks" },
          ],
        },
      ],
      "/api/": [
        {
          text: "API Reference",
          items: [
            { text: "API Overview", link: "/api/" },
            { text: "Constructors & Options", link: "/api/constructors" },
            { text: "Core API", link: "/api/core" },
            { text: "Client API", link: "/api/client" },
            { text: "Authentication API", link: "/api/auth" },
            { text: "Downloads API", link: "/api/downloads" },
            { text: "Parsing API", link: "/api/parsing" },
            { text: "Logging API", link: "/api/logging" },
            { text: "Server API", link: "/api/server" },
            { text: "Signals API", link: "/api/signals" },
            { text: "Testing API", link: "/api/testing" },
            { text: "Request API", link: "/api/request" },
            { text: "Response API", link: "/api/response" },
            { text: "Headers API", link: "/api/headers" },
            { text: "Router API", link: "/api/router" },
            { text: "Middleware API", link: "/api/middleware" },
            { text: "Connection Pool", link: "/api/pool" },
            { text: "Concurrency API", link: "/api/concurrency" },
            { text: "TLS API", link: "/api/tls" },
            { text: "DNS API", link: "/api/dns" },
            { text: "Network Sockets", link: "/api/net" },
            { text: "Protocol Primitives", link: "/api/protocol" },
            { text: "IO Abstraction", link: "/api/io" },
            { text: "Compression", link: "/api/compression" },
            { text: "Cache", link: "/api/cache" },
            { text: "Data Formats", link: "/api/data" },
            { text: "Content Types", link: "/api/content-types" },
            { text: "Multipart API", link: "/api/multipart" },
            { text: "Metrics Registry", link: "/api/metrics" },
            { text: "Session Store", link: "/api/session" },
            { text: "Server-Sent Events", link: "/api/sse" },
            { text: "WebSocket", link: "/api/websocket" },
            { text: "FTP API", link: "/api/ftp" },
            { text: "Proxy API", link: "/api/proxy" },
            { text: "Utilities API", link: "/api/utils" },
            { text: "Documentation UI API", link: "/api/ui" },
          ],
        },
      ],
      "/web/": [
        {
          text: "Web Framework",
          items: [
            { text: "GraphQL Engine", link: "/web/graphql" },
            { text: "OpenAPI Specification", link: "/web/openapi" },
            { text: "Documentation UIs", link: "/web/documentation-ui" },
            { text: "HTML & DOM", link: "/web/html" },
            { text: "Static Files", link: "/web/static-files" },
            { text: "Single-Page Applications", link: "/web/spa" },
            { text: "HTML Templates", link: "/web/templates" },
            { text: "Server-Sent Events", link: "/web/sse" },
            { text: "WebSocket Engine", link: "/web/websocket" },
            { text: "Filesystem Watcher", link: "/web/watcher" },
          ],
        },
      ],
      "/protocols/": [
        {
          text: "HTTP Protocols",
          items: [
            { text: "HTTP/1.0", link: "/protocols/http-1.0" },
            { text: "HTTP/1.1", link: "/protocols/http-1.1" },
            { text: "HTTP/2", link: "/protocols/http-2" },
            { text: "HTTP/3", link: "/protocols/http-3" },
          ],
        },
        {
          text: "Transport & Security",
          items: [
            { text: "TLS 1.2", link: "/protocols/tls-1.2" },
            { text: "TLS 1.3", link: "/protocols/tls-1.3" },
            { text: "ALPN Negotiation", link: "/protocols/alpn" },
            { text: "QUIC Transport", link: "/protocols/quic" },
            { text: "TCP Sockets", link: "/protocols/tcp" },
            { text: "UDP Datagrams", link: "/protocols/udp" },
          ],
        },
        {
          text: "Networking & FTP",
          items: [
            { text: "DNS Resolution", link: "/protocols/dns" },
            { text: "Proxies", link: "/protocols/proxies" },
            { text: "SOCKS5", link: "/protocols/socks5" },
            { text: "SOCKS5H Remote DNS", link: "/protocols/socks5h" },
            { text: "FTP Protocol", link: "/protocols/ftp" },
            { text: "FTPS (TLS)", link: "/protocols/ftp-tls" },
          ],
        },
      ],
      "/security/": [
        {
          text: "Security Architecture",
          items: [
            { text: "Security Overview", link: "/security/overview" },
            { text: "TLS Security", link: "/security/tls" },
            { text: "Security Headers", link: "/security/headers" },
            { text: "Path Traversal Defenses", link: "/security/path-security" },
            { text: "Request Limits", link: "/security/request-limits" },
            { text: "Cookie Hardening", link: "/security/cookies" },
            { text: "CORS Protection", link: "/security/cors" },
            { text: "Rate Limiting", link: "/security/rate-limiting" },
          ],
        },
      ],
      "/observability/": [
        {
          text: "Observability",
          items: [
            { text: "Structured Events", link: "/observability/events" },
            { text: "Logging Callbacks", link: "/observability/logging" },
            { text: "Prometheus Metrics", link: "/observability/metrics" },
            { text: "Distributed Tracing", link: "/observability/tracing" },
          ],
        },
      ],
      "/examples/": [
        {
          text: "Core HTTP & Client",
          collapsed: false,
          items: [
            { text: "All Examples", link: "/examples/" },
            { text: "Simple GET", link: "/examples/simple-get" },
            { text: "Simple GET Deserialize", link: "/examples/simple-get-deserialize" },
            { text: "POST JSON", link: "/examples/post-json" },
            { text: "JSON API", link: "/examples/json-api-example" },
            { text: "Custom Headers", link: "/examples/custom-headers" },
            { text: "Custom Responses", link: "/examples/custom-responses" },
            { text: "HTTP Methods", link: "/examples/http-methods" },
            { text: "HTTP Cache Note", link: "/examples/http-cache-example" },
            { text: "API Aliases", link: "/examples/simplified-api-aliases" },
          ],
        },
        {
          text: "Networking, Pooling & DNS",
          collapsed: true,
          items: [
            { text: "Connection Pool", link: "/examples/connection-pool" },
            { text: "Concurrent Requests", link: "/examples/concurrent-demo" },
            { text: "Batch Concurrent", link: "/examples/batch-concurrent" },
            { text: "Redirect Following", link: "/examples/redirect" },
            { text: "Retries with Backoff", link: "/examples/retry-demo" },
            { text: "Forward & SOCKS5h Proxy", link: "/examples/proxy-demo" },
            { text: "SOCKS5h Remote DNS", link: "/examples/socks5-proxy" },
            { text: "DNS Resolution", link: "/examples/dns-demo" },
            { text: "DNS Cache", link: "/examples/dns-cache" },
            { text: "Resolve Host & URL", link: "/examples/resolve" },
            { text: "DNS Configuration", link: "/examples/dns-configuration" },
            { text: "Multi-Address DNS", link: "/examples/dns-resolve-all" },
            { text: "Connectivity Probes", link: "/examples/connectivity" },
            { text: "Interceptors", link: "/examples/interceptor-example" },
            { text: "Request Customization", link: "/examples/request-response-customization" },
          ],
        },
        {
          text: "HTTP Protocols",
          collapsed: true,
          items: [
            { text: "HTTP/1.0 Client", link: "/examples/http10-client" },
            { text: "HTTP/1.0 Server", link: "/examples/http10-server" },
            { text: "HTTP/1.1 Client", link: "/examples/http11-client" },
            { text: "HTTP/1.1 Server", link: "/examples/http11-server" },
            { text: "HTTP/2 Client", link: "/examples/http2-client" },
            { text: "HTTP/2 Multiplexing", link: "/examples/http2-multiplex" },
            { text: "HTTP/2 TLS with ALPN", link: "/examples/http2-tls" },
            { text: "HTTP/2 Framing", link: "/examples/http2-example" },
            { text: "HTTP/2 Client Runtime", link: "/examples/http2-client-runtime" },
            { text: "HTTP/2 Server Runtime", link: "/examples/http2-server-runtime" },
            { text: "HTTP/2 Advanced", link: "/examples/http2-advanced" },
            { text: "HTTP/3 Client", link: "/examples/http3-client" },
            { text: "HTTP/3 QUIC", link: "/examples/http3-quic" },
            { text: "HTTP/3 0-RTT Resumption", link: "/examples/http3-0rtt" },
            { text: "HTTP/3 Framing & QPACK", link: "/examples/http3-example" },
            { text: "HTTP/3 Client Runtime", link: "/examples/http3-client-runtime" },
            { text: "HTTP/3 Server Runtime", link: "/examples/http3-server-runtime" },
            { text: "HTTP/3 Advanced", link: "/examples/http3-advanced" },
          ],
        },
        {
          text: "TLS & Transport Security",
          collapsed: true,
          items: [
            { text: "TLS Server", link: "/examples/tls-server" },
            { text: "HTTPS Client", link: "/examples/https-client" },
            { text: "TLS 1.3 Client", link: "/examples/tls13-client" },
            { text: "Mutual TLS (mTLS)", link: "/examples/tls-mtls" },
            { text: "TLS GET", link: "/examples/tls-get" },
            { text: "TLS Custom CA", link: "/examples/tls-custom-ca" },
            { text: "TLS HTTPS GET", link: "/examples/tls-https-get" },
            { text: "TLS Handshake Details", link: "/examples/tls-handshake-details" },
            { text: "TLS Config Options", link: "/examples/tls-config-options" },
            { text: "HTTP Auth Helpers", link: "/examples/http-auth-helpers" },
            { text: "Cloud HTTPS Server", link: "/examples/cloud-https-server" },
          ],
        },
        {
          text: "Server, Routing & Middleware",
          collapsed: true,
          items: [
            { text: "Simple Server", link: "/examples/simple-server" },
            { text: "Async Thread Server", link: "/examples/async-server-example" },
            { text: "Framework Routing Demo", link: "/examples/routing-demo" },
            { text: "Custom Server", link: "/examples/custom-server" },
            { text: "Browser Demo Server", link: "/examples/browser-demo-server" },
            { text: "Middleware Pipeline", link: "/examples/middleware-example" },
            { text: "CORS Middleware Server", link: "/examples/cors-server" },
            { text: "Rate Limiting Server", link: "/examples/rate-limit-server" },
            { text: "Security Headers (Helmet)", link: "/examples/helmet-server" },
            { text: "Body Parser Server", link: "/examples/body-parser-server" },
            { text: "Cookie Server", link: "/examples/cookie-server" },
            { text: "Session Server", link: "/examples/session-server" },
            { text: "Auth & Error Handling", link: "/examples/auth-and-errors" },
            { text: "Pre-Route Logic", link: "/examples/pre-route-example" },
            { text: "Reverse Proxy Middleware", link: "/examples/reverse-proxy-middleware" },
          ],
        },
        {
          text: "HTML, Static Files & Templates",
          collapsed: true,
          items: [
            { text: "Static Files", link: "/examples/static-files" },
            { text: "Static Site Live Reload", link: "/examples/static-site" },
            { text: "Embedded Static Assets", link: "/examples/static-embedded" },
            { text: "SPA Server", link: "/examples/spa-server" },
            { text: "SPA Fallback", link: "/examples/spa-fallback" },
            { text: "File-Based Website", link: "/examples/website" },
            { text: "HTML Client", link: "/examples/html-client" },
            { text: "HTML CSS Selectors", link: "/examples/html-select" },
            { text: "HTML Metadata Extraction", link: "/examples/html-extract" },
            { text: "Streaming HTML Parsing", link: "/examples/html-stream" },
            { text: "HTML File Parsing", link: "/examples/html-file" },
            { text: "HTML DOM Transformation", link: "/examples/html-transform" },
            { text: "Parse HTML", link: "/examples/parse-html" },
            { text: "Filesystem Watcher", link: "/examples/file-watcher" },
            { text: "Live Reload with SSE", link: "/examples/live-reload" },
            { text: "Live Static Watcher", link: "/examples/live-static-watcher" },
            { text: "Development Server", link: "/examples/development-server" },
            { text: "Templates: Basic", link: "/examples/template-basic" },
            { text: "Templates: Inheritance", link: "/examples/template-inheritance" },
            { text: "Templates: Loops", link: "/examples/template-loops" },
            { text: "Templates: Includes", link: "/examples/template-includes" },
            { text: "Templates: Live Reload", link: "/examples/template-live-reload" },
            { text: "Templates: Advanced Jinja", link: "/examples/template-jinja" },
          ],
        },
        {
          text: "WebSockets, SSE & Streaming",
          collapsed: true,
          items: [
            { text: "WebSocket Server", link: "/examples/websocket-server" },
            { text: "WebSocket Client", link: "/examples/websocket-client" },
            { text: "WebSocket Primitives", link: "/examples/websocket-example" },
            { text: "Server-Sent Events (SSE)", link: "/examples/sse-server" },
            { text: "Streaming Response Reader", link: "/examples/streaming" },
            { text: "Compression Demo", link: "/examples/compression-demo" },
            { text: "Streaming Compression", link: "/examples/streaming-compression-example" },
            { text: "Multipart Form Data", link: "/examples/multipart" },
          ],
        },
        {
          text: "APIs, Documentation & Testing",
          collapsed: true,
          items: [
            { text: "OpenAPI Server", link: "/examples/openapi" },
            { text: "Typed REST API", link: "/examples/rest-api" },
            { text: "Documentation Server", link: "/examples/docs-server" },
            { text: "GraphQL Server", link: "/examples/graphql-server" },
            { text: "Testing Server", link: "/examples/testing-server" },
            { text: "Full Integration", link: "/examples/full-integration" },
          ],
        },
        {
          text: "Signals, Observability & Sockets",
          collapsed: true,
          items: [
            { text: "Server Signals", link: "/examples/server-signals" },
            { text: "Custom Signals", link: "/examples/custom-signals" },
            { text: "Manual Signals", link: "/examples/manual-signals" },
            { text: "Metrics Server", link: "/examples/metrics-server" },
            { text: "Logging Callback", link: "/examples/logging-callback" },
            { text: "Health Check Probes", link: "/examples/health-check" },
            { text: "Readiness Probes", link: "/examples/readiness-probe-example" },
            { text: "TCP Local Socket", link: "/examples/tcp-local" },
            { text: "UDP Local Datagram", link: "/examples/udp-local" },
            { text: "Unix Domain Sockets Note", link: "/examples/unix-socket-example" },
          ],
        },
        {
          text: "File Downloads & FTP",
          collapsed: true,
          items: [
            { text: "File Download", link: "/examples/download" },
            { text: "Download Info", link: "/examples/download-info" },
            { text: "Download Verify", link: "/examples/download-verify" },
            { text: "Download Resume", link: "/examples/download-resume" },
            { text: "Download Existing", link: "/examples/download-existing" },
            { text: "Download Custom Progress", link: "/examples/download-custom-progress" },
            { text: "Batch Downloads", link: "/examples/download-batch" },
            { text: "Download Update", link: "/examples/download-update" },
            { text: "Download Checksum File", link: "/examples/download-checksum-file" },
            { text: "FTP Client", link: "/examples/ftp-client" },
            { text: "FTP Server", link: "/examples/ftp-server" },
            { text: "FTP Download", link: "/examples/ftp-download" },
          ],
        },
      ],
      "/reference/": [
        {
          text: "Reference & Benchmarks",
          items: [
            { text: "Benchmarks", link: "/reference/benchmarks" },
          ],
        },
      ],
    },

    socialLinks: [
      { icon: "github", link: "https://github.com/muhammad-fiaz/httpx.zig" },
    ],

    footer: {
      message: "Released under the MIT License.",
      copyright: "Copyright (c) 2026 Muhammad Fiaz",
    },

    search: {
      provider: "local",
    },

    editLink: {
      pattern: "https://github.com/muhammad-fiaz/httpx.zig/edit/main/docs/:path",
      text: "Edit this page on GitHub",
    },

    lastUpdated: {
      text: "Last updated",
      formatOptions: {
        dateStyle: "medium",
        timeStyle: "short",
      },
    },
  },
});
