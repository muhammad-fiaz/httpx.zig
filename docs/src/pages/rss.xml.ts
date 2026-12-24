import type { APIRoute } from 'astro';
import { getRSS } from '@/lib/rss';

export const prerender = true;

export const GET: APIRoute = () =>
  new Response(getRSS(), {
    headers: {
      'Content-Type': 'application/rss+xml; charset=utf-8',
    },
  });
