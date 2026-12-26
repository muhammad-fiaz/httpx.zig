import type { APIRoute } from 'astro';
import { buildAiCatalogPayload } from '../ai-catalog.json';

export const prerender = true;

export const GET: APIRoute = () => {
  return new Response(JSON.stringify(buildAiCatalogPayload(), null, 2), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
    },
  });
};
