import type { APIRoute } from 'astro';
import { generateOGImage } from 'fumadocs-ui/og/takumi';
import { appDescription, appName } from '@/lib/shared';

export const prerender = true;

export const GET: APIRoute = () =>
  generateOGImage({
    title: `${appName} | Http Client & Server Library for Zig`,
    description: appDescription,
    site: appName,
    format: 'webp',
  });
