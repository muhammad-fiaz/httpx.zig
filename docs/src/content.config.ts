import { defineCollection, z } from 'astro:content';
import { metaLoader, pageLoader } from '@fumadocs/astro/loaders';
import { pageSchema } from 'fumadocs-core/source/schema';

export const collections = {
  docs: defineCollection({
    loader: pageLoader(),
    schema: pageSchema.extend({
      keywords: z.array(z.string()).optional(),
    }),
  }),
  meta: defineCollection({ loader: metaLoader() }),
};
