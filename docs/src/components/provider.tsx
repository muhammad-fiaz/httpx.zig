import { navigate } from 'astro:transitions/client';
import type { ReactNode } from 'react';
import { RootProvider } from 'fumadocs-ui/provider/astro';
import SearchDialog from '@/components/search';
import { withBase } from '@/lib/shared';

const searchQuickLinks: [string, string][] = [
  ['Getting Started', withBase('/docs/getting-started/')],
  ['HTTP Client', withBase('/docs/client/')],
  ['HTTP Server', withBase('/docs/server/')],
  ['HTTP/2', withBase('/docs/protocols/http2/')],
  ['HTTP/3 & QUIC', withBase('/docs/protocols/http3-and-quic/')],
  ['RPC Suite', withBase('/docs/protocols/rpc/')],
  ['API Reference', withBase('/docs/api/')],
  ['Configuration', withBase('/docs/reference/configuration/')],
  ['Benchmarks', withBase('/docs/reference/benchmarks/')],
  ['Examples', withBase('/docs/examples/')],
];

export interface ProviderProps {
  /** `Astro.url.pathname` */
  pathname: string;
  /** `Astro.params` */
  params: Record<string, string | undefined>;
  children?: ReactNode;
}

export function Provider({ pathname, params, children }: ProviderProps) {
  return (
    <RootProvider
      pathname={pathname}
      params={params}
      navigate={navigate}
      search={{ SearchDialog, links: searchQuickLinks }}
      theme={{
        defaultTheme: 'system',
        enableSystem: true,
      }}
    >
      {children}
    </RootProvider>
  );
}
