import { Terminal } from 'lucide-react';
import {
  CodeBlock,
  CodeBlockActions,
  CodeBlockCopyButton,
  CodeBlockHeader,
  CodeBlockTitle,
} from '@/components/ui/code-block';

export function HighlightedCodeBlock({
  code,
  html,
  title,
  className = '',
}: {
  code: string;
  html: string;
  title?: string;
  className?: string;
}) {
  return (
    <CodeBlock
      className={`min-w-0 border-fd-border bg-fd-card/70 text-fd-foreground ${className}`.trim()}
    >
      <CodeBlockHeader className="border-b border-fd-border/70 bg-fd-card/60 pb-2.5">
        {title ? <CodeBlockTitle>{title}</CodeBlockTitle> : <span />}
        <CodeBlockActions>
          <CodeBlockCopyButton value={code} />
        </CodeBlockActions>
      </CodeBlockHeader>
      <div
        className="httpx-code min-w-0 overflow-x-auto"
        dangerouslySetInnerHTML={{ __html: html }}
      />
    </CodeBlock>
  );
}

export function InstallCommandBar({ command }: { command: string }) {
  return (
    <div className="flex min-w-0 items-center justify-between gap-2 rounded-xl border border-fd-border bg-fd-card/70 px-3.5 py-2 font-mono text-xs text-fd-muted-foreground">
      <div className="flex min-w-0 items-center gap-2.5">
        <Terminal className="size-4 shrink-0 text-[var(--httpx-gold)]" aria-hidden="true" />
        <code className="min-w-0 overflow-x-auto whitespace-nowrap text-fd-foreground">
          {command}
        </code>
      </div>
      <CodeBlockCopyButton value={command} className="shrink-0" />
    </div>
  );
}
