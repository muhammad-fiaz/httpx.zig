import { getCollection } from 'astro:content';
import { llms, loader } from 'fumadocs-core/source';
import { toFumadocsSource } from '@fumadocs/astro/source';
import { canonicalUrl, docsBaseRoute } from './shared';
import { iconsPlugin } from './icons';

export const source = loader({
  source: toFumadocsSource(await getCollection('docs'), await getCollection('meta')),
  baseUrl: docsBaseRoute,
  plugins: [iconsPlugin()],
});

export const docsLlms = llms(source, {
  renderName: (node) => {
    if (node.type === 'root') return 'httpx.zig Documentation';
    return typeof node.name === 'string' ? node.name : 'Documentation';
  },
  renderDescription: (node) => {
    if (node.type === 'root') {
      return 'Authoritative reference for httpx.zig (v0.2.7, Zig 0.17.0+): HTTP/1.0, HTTP/1.1, HTTP/2, HTTP/3, QUIC, TLS 1.3, FTP/FTPS, Client, Server, Router, REST/OpenAPI, GraphQL, WebSockets, SSE, Templates, Parsers, and Testing.';
    }
    return typeof node.description === 'string' ? node.description : '';
  },
  section: (folder) => folder.index !== undefined,
  renderPage: async (page) => {
    const canonical = canonicalUrl(page.url);
    const desc = page.data.description ? `> ${page.data.description}\n\n` : '';
    return `# ${page.data.title} (${canonical})\n\n${desc}${await page.data.getText('processed')}`;
  },
});
