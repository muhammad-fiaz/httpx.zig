import type { APIRoute } from 'astro';
import { source } from '@/lib/source';
import { canonicalUrl } from '@/lib/shared';

export const prerender = true;

function escapeXml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

const topLevelSections = new Set([
  'getting-started',
  'fundamentals',
  'client',
  'server',
  'protocols',
  'networking',
  'parsing',
  'compression',
  'security',
  'observability',
  'examples',
  'api',
  'reference',
  'contributing',
]);

export const GET: APIRoute = () => {
  const urls = [
    { loc: canonicalUrl('/'), lastmod: undefined as Date | undefined, priority: '1.0' },
    ...source.getPages().map((page) => {
      const isDocsIndex = page.slugs.length === 0;
      const isSectionIndex = page.slugs.length === 1 && topLevelSections.has(page.slugs[0]);
      return {
        loc: canonicalUrl(page.url),
        lastmod: page.data.lastModified,
        priority: isDocsIndex ? '0.95' : isSectionIndex ? '0.9' : '0.8',
      };
    }),
  ];

  const body = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls
  .map(
    (entry) => `  <url>
    <loc>${escapeXml(entry.loc)}</loc>${
      entry.lastmod ? `\n    <lastmod>${entry.lastmod.toISOString()}</lastmod>` : ''
    }
    <changefreq>weekly</changefreq>
    <priority>${entry.priority}</priority>
  </url>`,
  )
  .join('\n')}
</urlset>
`;

  return new Response(body, {
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
    },
  });
};
