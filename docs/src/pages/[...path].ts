import type { APIRoute, GetStaticPaths } from 'astro';
import { docsLlms } from '@/lib/source';
import { basePath, withBase } from '@/lib/shared';

export const prerender = true;

export const getStaticPaths = (async () => {
  const paths: { params: { path: string } }[] = [];
  for (const file of await docsLlms.files()) {
    const relative =
      file.startsWith(`${basePath}/`) || file === basePath
        ? file.slice(basePath.length)
        : file;
    paths.push({ params: { path: decodeURI(relative.replace(/^\//, '')) } });
  }
  return paths;
}) satisfies GetStaticPaths;

export const GET: APIRoute = async ({ params }) => {
  const logicalPath = `/${params.path}`;
  const servePath =
    logicalPath === '/llms.txt' || logicalPath === '/llms-full.txt'
      ? logicalPath
      : withBase(logicalPath);
  return (await docsLlms.serve(servePath)) ?? new Response(null, { status: 404 });
};
