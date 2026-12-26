// @ts-check
import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import fumadocs from '@fumadocs/astro';
import { rehypeCodeDefaultOptions } from 'fumadocs-core/mdx-plugins';
import { transformerTwoslash } from 'fumadocs-twoslash';
import { createFileSystemTypesCache } from 'fumadocs-twoslash/cache-fs';
import { createFileSystemGeneratorCache, createGenerator } from 'fumadocs-typescript';
import { remarkMdxMermaid } from '@fumadocs/satteri/remark-mdx-mermaid';
import { remarkMdxFiles } from '@fumadocs/satteri/remark-mdx-files';
import { remarkAutoTypeTable } from '@fumadocs/satteri/remark-auto-type-table';

const typeGenerator = createGenerator({
  cache: createFileSystemGeneratorCache('.cache/fumadocs-typescript'),
});

export default defineConfig({
  site: 'https://muhammad-fiaz.github.io',
  base: '/httpx.zig',
  trailingSlash: 'ignore',
  build: {
    format: 'directory',
  },
  redirects: {
    '/docs/reference/feature-comparison': '/httpx.zig/docs/reference/feature-coverage/',
  },
  integrations: [
    fumadocs({
      components: './src/components/mdx.tsx',
      lastModified: true,
      extractLinkReferences: true,
      mdastPlugins: [
        remarkMdxMermaid(),
        remarkMdxFiles(),
        remarkAutoTypeTable({ generator: typeGenerator }),
      ],
      rehypeCodeOptions: {
        themes: {
          light: 'github-light',
          dark: 'github-dark',
        },
        langAlias: {
          zon: 'zig',
        },
        transformers: [
          ...(rehypeCodeDefaultOptions.transformers ?? []),
          transformerTwoslash({
            typesCache: createFileSystemTypesCache(),
          }),
        ],
      },
    }),
  ],
  vite: {
    plugins: [tailwindcss()],
  },
});
