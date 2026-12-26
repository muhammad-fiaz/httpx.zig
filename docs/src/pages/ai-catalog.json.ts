import type { APIRoute } from 'astro';
import { source } from '@/lib/source';
import {
  appDescription,
  appName,
  author,
  canonicalUrl,
  minZigVersion,
  repositoryUrl,
  siteOrigin,
  siteUrl,
  softwareVersion,
  withBase,
  zigVersion,
} from '@/lib/shared';

export const prerender = true;

export function buildAiCatalogPayload() {
  const pages = source.getPages().map((page) => {
    const section = page.slugs[0] ?? 'overview';
    return {
      title: page.data.title,
      description: page.data.description ?? '',
      section,
      url: canonicalUrl(page.url),
      markdownUrl: `${siteOrigin}${withBase(page.url)}.md`,
      ...(page.data.lastModified ? { lastModified: page.data.lastModified.toISOString() } : {}),
    };
  });

  const sections = Array.from(new Set(pages.map((p) => p.section)));

  return {
    schema: 'https://muhammad-fiaz.github.io/httpx.zig/ai-catalog.json',
    project: {
      name: appName,
      version: softwareVersion,
      zigVersion,
      minZigVersion,
      license: 'MIT',
      repository: repositoryUrl,
      homepage: `${siteUrl}/`,
      description: appDescription,
      author: {
        name: author.name,
        url: author.url,
        github: author.github,
      },
    },
    resources: {
      llmsTxt: `${siteUrl}/llms.txt`,
      llmsFullTxt: `${siteUrl}/llms-full.txt`,
      aiCatalog: `${siteUrl}/ai-catalog.json`,
      searchIndex: `${siteUrl}/api/search`,
      sitemap: `${siteUrl}/sitemap.xml`,
      rss: `${siteUrl}/rss.xml`,
    },
    sections,
    pageCount: pages.length,
    pages,
  };
}

export const GET: APIRoute = () => {
  return new Response(JSON.stringify(buildAiCatalogPayload(), null, 2), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
  });
};
