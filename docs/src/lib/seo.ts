import {
  appDescription,
  appName,
  author,
  canonicalUrl,
  repositoryUrl,
  siteUrl,
  softwareVersion,
  withBase,
} from './shared';

export interface PageMetadataInput {
  /** Page title shown in the browser tab and social cards. */
  title: string;
  /** Search and social description, 50-160 characters. */
  description?: string;
  /** Site-relative path without the `/httpx.zig` base path, such as `/docs/client/`. */
  pathname: string;
  /** Page-specific keywords merged with the site defaults. */
  keywords?: string[];
  /** Use `website` for landing pages and `article` for documentation pages. */
  type?: 'website' | 'article';
  /** Set to `true` for 404 pages and other pages that must stay out of search indexes. */
  noindex?: boolean;
  /** Absolute image URL for Open Graph and Twitter cards. */
  image?: string;
}

export function buildHomeJsonLd() {
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'WebSite',
        '@id': `${siteUrl}/#website`,
        name: appName,
        url: `${siteUrl}/`,
        description: appDescription,
        inLanguage: 'en-US',
        publisher: {
          '@type': 'Person',
          name: author.name,
          url: author.url,
          sameAs: [author.github, author.linkedin, author.x, author.sponsor],
        },
      },
      {
        '@type': 'SoftwareSourceCode',
        '@id': `${siteUrl}/#software`,
        name: appName,
        description: appDescription,
        codeRepository: repositoryUrl,
        programmingLanguage: 'Zig',
        runtimePlatform:
          'Cross-platform native (Linux, Windows, macOS, FreeBSD, NetBSD, OpenBSD, DragonFly)',
        softwareVersion,
        license: 'https://opensource.org/licenses/MIT',
        url: `${siteUrl}/`,
        author: {
          '@type': 'Person',
          name: author.name,
          url: author.url,
          sameAs: [author.github, author.linkedin, author.x, author.sponsor],
        },
        publisher: {
          '@type': 'Person',
          name: author.name,
          url: author.url,
          sameAs: [author.github, author.linkedin, author.x, author.sponsor],
        },
      },
    ],
  };
}

export function buildDocsJsonLd({
  title,
  description,
  url,
  image,
  breadcrumbs,
  keywords,
  lastModified,
}: {
  title: string;
  description: string;
  url: string;
  image?: string;
  breadcrumbs: { name: string; item: string }[];
  keywords?: string[];
  lastModified?: Date;
}) {
  return {
    '@context': 'https://schema.org',
    '@graph': [
      {
        '@type': 'TechArticle',
        headline: title,
        description,
        url: canonicalUrl(url),
        ...(image ? { image } : {}),
        mainEntityOfPage: {
          '@type': 'WebPage',
          '@id': canonicalUrl(url),
        },
        inLanguage: 'en-US',
        ...(keywords && keywords.length > 0 ? { keywords: keywords.join(', ') } : {}),
        ...(lastModified ? { dateModified: lastModified.toISOString() } : {}),
        author: {
          '@type': 'Person',
          name: author.name,
          url: author.url,
          sameAs: [author.github, author.linkedin, author.x, author.sponsor],
        },
        publisher: {
          '@type': 'Person',
          name: author.name,
          url: author.url,
          sameAs: [author.github, author.linkedin, author.x, author.sponsor],
        },
        isPartOf: {
          '@type': 'WebSite',
          '@id': `${siteUrl}/#website`,
          name: appName,
          url: `${siteUrl}/`,
        },
      },
      {
        '@type': 'BreadcrumbList',
        itemListElement: breadcrumbs.map((crumb, index) => ({
          '@type': 'ListItem',
          position: index + 1,
          name: crumb.name,
          item: canonicalUrl(crumb.item),
        })),
      },
    ],
  };
}

export function buildDocsBreadcrumbs(page: {
  data: { title: string };
  slugs: string[];
}) {
  const breadcrumbs: { name: string; item: string }[] = [
    { name: 'Home', item: withBase('/') },
    { name: 'Documentation', item: withBase('/docs/') },
  ];
  let acc = '/docs';
  for (let i = 0; i < page.slugs.length; i++) {
    const slug = page.slugs[i];
    acc += `/${slug}`;
    const isLast = i === page.slugs.length - 1;
    breadcrumbs.push({
      name: isLast
        ? page.data.title
        : slug.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
      item: `${withBase(acc)}/`,
    });
  }
  return breadcrumbs;
}
