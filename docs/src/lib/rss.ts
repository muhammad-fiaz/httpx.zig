import { Feed } from 'feed';
import { source } from '@/lib/source';
import {
  appDescription,
  appName,
  author,
  canonicalUrl,
  siteUrl,
} from '@/lib/shared';

export function getRSS() {
  const feed = new Feed({
    title: `${appName} Documentation`,
    id: canonicalUrl('/docs/'),
    link: canonicalUrl('/docs/'),
    language: 'en',
    description: appDescription,
    image: `${siteUrl}/og/home/image.webp`,
    favicon: `${siteUrl}/favicon.ico`,
    copyright: `© ${new Date().getFullYear()} ${author.name}. MIT License.`,
    updated: new Date(),
    feedLinks: {
      rss: `${siteUrl}/rss.xml`,
    },
    author: {
      name: author.name,
      link: author.url,
    },
  });

  const pages = [...source.getPages()].sort((a, b) => a.url.localeCompare(b.url));

  for (const page of pages) {
    const link = canonicalUrl(page.url);
    feed.addItem({
      id: link,
      title: page.data.title,
      description: page.data.description ?? appDescription,
      link,
      date: page.data.lastModified ?? new Date(),
      author: [{ name: author.name, link: author.url }],
      category: [{ name: 'Documentation' }],
    });
  }

  return feed.rss2();
}
