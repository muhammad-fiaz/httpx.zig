import { type SerializedPageTree, useFumadocsLoader } from 'fumadocs-core/source/client';
import type { TOCItemType } from 'fumadocs-core/toc';
import { DocsLayout } from 'fumadocs-ui/layouts/docs';
import {
  DocsDescription,
  DocsPage,
  DocsTitle,
  EditOnGitHub,
  MarkdownCopyButton,
  PageLastUpdate,
  ViewOptionsPopover,
} from 'fumadocs-ui/layouts/docs/page';
import { Heart } from 'lucide-react';
import { Provider, type ProviderProps } from '@/components/provider';
import { baseOptions } from '@/lib/layout.shared';
import { author } from '@/lib/shared';

export interface DocsProps extends ProviderProps {
  tree: SerializedPageTree;
  title: string;
  description?: string;
  toc: TOCItemType[];
  markdownUrl: string;
  githubUrl: string;
  lastModified?: Date;
}

/** The React island for documentation pages; the MDX content is passed as children. */
export function Docs({
  tree,
  title,
  description,
  toc,
  markdownUrl,
  githubUrl,
  lastModified,
  children,
  ...props
}: DocsProps) {
  const data = useFumadocsLoader({ tree });

  return (
    <Provider {...props}>
      <DocsLayout
        {...baseOptions()}
        links={[]}
        tree={data.tree}
        sidebar={{
          collapsible: true,
          prefetch: false,
        }}
      >
        <DocsPage toc={toc} full={false}>
          <DocsTitle>{title}</DocsTitle>
          <DocsDescription className="mb-0">{description}</DocsDescription>
          <div className="flex flex-row gap-2 items-center border-b pb-6">
            <MarkdownCopyButton markdownUrl={markdownUrl} />
            <ViewOptionsPopover markdownUrl={markdownUrl} githubUrl={githubUrl} />
          </div>
          {children}
          <div className="mt-8 flex flex-wrap items-center justify-between gap-3 border-t pt-6">
            <div className="flex flex-wrap items-center gap-3">
              <EditOnGitHub href={githubUrl} />
              <a
                href={author.sponsor}
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex items-center gap-1.5 rounded-lg border border-fd-border bg-fd-secondary/60 px-2.5 py-1.5 text-xs font-medium text-fd-secondary-foreground transition-colors hover:bg-fd-accent hover:text-fd-accent-foreground"
              >
                <Heart className="size-3.5 text-rose-500" aria-hidden="true" />
                <span>Sponsor</span>
              </a>
            </div>
            {lastModified && <PageLastUpdate date={lastModified} />}
          </div>
        </DocsPage>
      </DocsLayout>
    </Provider>
  );
}
