import defaultMdxComponents from 'fumadocs-ui/mdx';
import { DocsBody } from 'fumadocs-ui/layouts/docs/page';
import * as Twoslash from 'fumadocs-twoslash/ui';
import { Accordion, Accordions } from 'fumadocs-ui/components/accordion';
import { Banner } from 'fumadocs-ui/components/banner';
import { Callout } from 'fumadocs-ui/components/callout';
import { Card, Cards } from 'fumadocs-ui/components/card';
import { CodeBlock as FumadocsCodeBlock, Pre } from 'fumadocs-ui/components/codeblock';
import { File, Files, Folder } from 'fumadocs-ui/components/files';
import { ImageZoom } from 'fumadocs-ui/components/image-zoom';
import { InlineTOC } from 'fumadocs-ui/components/inline-toc';
import type { ComponentProps } from 'react';
import { Step as FumadocsStep, Steps } from 'fumadocs-ui/components/steps';
import { Tab, Tabs } from 'fumadocs-ui/components/tabs';
import { TypeTable } from 'fumadocs-ui/components/type-table';
import type { MDXComponents } from 'mdx/types';
import { FeatureMatrix } from '@/components/FeatureMatrix';
import { Mermaid } from '@/components/Mermaid';

function CodeBlock({
  tabIndex: _tabIndex,
  ...props
}: ComponentProps<typeof FumadocsCodeBlock>) {
  return <FumadocsCodeBlock {...props} tabIndex={undefined} />;
}
function Step({
  title,
  children,
  ...props
}: ComponentProps<typeof FumadocsStep> & { title?: string }) {
  return (
    <FumadocsStep {...props}>
      {title ? <h3>{title}</h3> : null}
      {children}
    </FumadocsStep>
  );
}

export function getMDXComponents(components?: MDXComponents) {
  return {
    ...defaultMdxComponents,
    ...Twoslash,
    Accordion,
    Accordions,
    Banner,
    Callout,
    Card,
    Cards,
    CodeBlock,
    File,
    Files,
    Folder,
    FeatureMatrix,
    ImageZoom,
    InlineTOC,
    Mermaid,
    Pre,
    pre: ({ ref: _ref, tabIndex: _tabIndex, ...props }: ComponentProps<typeof Pre>) => (
      <CodeBlock {...(props as ComponentProps<typeof CodeBlock>)}>
        <Pre>{props.children}</Pre>
      </CodeBlock>
    ),
    Step,
    Steps,
    Tab,
    Tabs,
    TypeTable,
    img: (props) => <ImageZoom {...(props as Parameters<typeof ImageZoom>[0])} />,
    ...components,
  } satisfies MDXComponents;
}

export const useMDXComponents = getMDXComponents;

// Fumadocs Astro renders the page content inside this wrapper for prose styles.
export default getMDXComponents({ wrapper: DocsBody });

declare global {
  type MDXProvidedComponents = ReturnType<typeof getMDXComponents>;
}
