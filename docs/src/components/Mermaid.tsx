'use client';

import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { RotateCcw, ZoomIn, ZoomOut } from 'lucide-react';
import { renderMermaidSVG } from 'beautiful-mermaid';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

const lightTheme = {
  darkMode: false,
  background: '#ffffff',
  fontFamily: 'Inter, ui-sans-serif, system-ui, sans-serif',
  fontSize: '14px',
  primaryColor: '#fff7ed',
  primaryTextColor: '#1f2937',
  primaryBorderColor: '#d97706',
  secondaryColor: '#eff6ff',
  secondaryTextColor: '#1e3a8a',
  secondaryBorderColor: '#93c5fd',
  tertiaryColor: '#f8fafc',
  tertiaryTextColor: '#334155',
  tertiaryBorderColor: '#cbd5e1',
  lineColor: '#64748b',
  textColor: '#334155',
  mainBkg: '#ffffff',
  nodeBorder: '#cbd5e1',
  clusterBkg: '#f8fafc',
  clusterBorder: '#cbd5e1',
  edgeLabelBackground: '#ffffff',
  actorBkg: '#ffffff',
  actorBorder: '#cbd5e1',
  actorTextColor: '#1f2937',
  actorLineColor: '#cbd5e1',
  signalColor: '#475569',
  signalTextColor: '#334155',
  labelBoxBkgColor: '#fff7ed',
  labelBoxBorderColor: '#f59e0b',
  labelTextColor: '#7c2d12',
  loopTextColor: '#334155',
  noteBkgColor: '#fffbeb',
  noteBorderColor: '#f59e0b',
  noteTextColor: '#78350f',
  activationBkgColor: '#eff6ff',
  activationBorderColor: '#93c5fd',
  sequenceNumberColor: '#ffffff',
  titleColor: '#0f172a',
  classText: '#334155',
};

const darkTheme = {
  darkMode: true,
  background: '#0a0a0a',
  fontFamily: 'Inter, ui-sans-serif, system-ui, sans-serif',
  fontSize: '14px',
  primaryColor: '#1f1f1f',
  primaryTextColor: '#fafafa',
  primaryBorderColor: '#f7a41d',
  secondaryColor: '#171717',
  secondaryTextColor: '#e5e5e5',
  secondaryBorderColor: '#333333',
  tertiaryColor: '#141414',
  tertiaryTextColor: '#e5e5e5',
  tertiaryBorderColor: '#333333',
  lineColor: '#a3a3a3',
  textColor: '#e5e5e5',
  mainBkg: '#171717',
  nodeBorder: '#404040',
  clusterBkg: '#141414',
  clusterBorder: '#333333',
  edgeLabelBackground: '#171717',
  actorBkg: '#171717',
  actorBorder: '#404040',
  actorTextColor: '#fafafa',
  actorLineColor: '#525252',
  signalColor: '#d4d4d4',
  signalTextColor: '#e5e5e5',
  labelBoxBkgColor: '#1f1f1f',
  labelBoxBorderColor: '#f7a41d',
  labelTextColor: '#fde68a',
  loopTextColor: '#e5e5e5',
  noteBkgColor: '#1f1f1f',
  noteBorderColor: '#f7a41d',
  noteTextColor: '#fde68a',
  activationBkgColor: '#1f1f1f',
  activationBorderColor: '#f7a41d',
  sequenceNumberColor: '#0a0a0a',
  titleColor: '#fafafa',
  classText: '#e5e5e5',
};

export function Mermaid({ chart, title }: { chart: string; title?: string }) {
  const reactId = useId().replace(/:/g, '');
  const [svg, setSvg] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [fitScale, setFitScale] = useState(1);
  const viewportRef = useRef<HTMLDivElement>(null);
  const svgHostRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{
    active: boolean;
    startX: number;
    startY: number;
    origX: number;
    origY: number;
  }>({
    active: false,
    startX: 0,
    startY: 0,
    origX: 0,
    origY: 0,
  });

  const sanitizeSvg = (raw: string) =>
    raw
      .replace(/\srole="[^"]*"/g, '')
      .replace(/<svg\b([^>]*)>/i, (_m, attrs: string) => {
        const hasViewBox = /\bviewBox=/i.test(attrs);
        const wMatch = attrs.match(/\bwidth="([0-9.]+)(?:px)?"/i);
        const hMatch = attrs.match(/\bheight="([0-9.]+)(?:px)?"/i);
        const extraViewBox =
          !hasViewBox && wMatch && hMatch
            ? ` viewBox="0 0 ${wMatch[1]} ${hMatch[1]}"`
            : '';
        return `<svg${attrs}${extraViewBox} preserveAspectRatio="xMidYMid meet">`;
      });

  useEffect(() => {
    let cancelled = false;

    async function renderChart() {
      const cleanChart = chart.replaceAll('\\n', '\n').trim();

      const isDark = document.documentElement.classList.contains('dark');

      try {
        const beautifulSvg = renderMermaidSVG(cleanChart, isDark
          ? {
              bg: '#0a0a0a',
              fg: '#fafafa',
              surface: '#171717',
              border: '#404040',
              line: '#a3a3a3',
              muted: '#a3a3a3',
              accent: '#f7a41d',
              font: 'Inter, ui-sans-serif, system-ui, sans-serif',
              padding: 24,
              transparent: false,
            }
          : {
              bg: '#ffffff',
              fg: '#171717',
              surface: '#f5f5f5',
              border: '#d4d4d4',
              line: '#525252',
              muted: '#737373',
              accent: '#b45309',
              font: 'Inter, ui-sans-serif, system-ui, sans-serif',
              padding: 24,
              transparent: false,
            });
        if (!cancelled) {
          setSvg(sanitizeSvg(beautifulSvg));
          setFailed(false);
        }
        return;
      } catch {
        // Fall back to official Mermaid for diagram kinds/syntax outside beautiful-mermaid
      }

      try {
        const mermaid = (await import('mermaid')).default;
        const isDark = document.documentElement.classList.contains('dark');

        mermaid.initialize({
          startOnLoad: false,
          securityLevel: 'strict',
          theme: 'base',
          fontFamily: 'Inter, ui-sans-serif, system-ui, sans-serif',
          themeVariables: isDark ? darkTheme : lightTheme,
          flowchart: {
            curve: 'basis',
            padding: 18,
            nodeSpacing: 36,
            rankSpacing: 48,
            useMaxWidth: false,
          },
          sequence: {
            useMaxWidth: false,
            actorMargin: 48,
            messageMargin: 36,
            boxMargin: 10,
            mirrorActors: false,
            bottomMarginAdj: 8,
            wrap: true,
          },
          state: {
            useMaxWidth: false,
          },
          class: {
            useMaxWidth: false,
          },
          er: {
            useMaxWidth: false,
          },
        });

        const { svg: rendered } = await mermaid.render(
          `httpx-mermaid-${reactId}-${isDark ? 'dark' : 'light'}-${Date.now()}`,
          cleanChart,
        );

        if (!cancelled) {
          setSvg(sanitizeSvg(rendered));
          setFailed(false);
        }
      } catch {
        if (!cancelled) {
          setFailed(true);
        }
      }
    }

    void renderChart();

    const observer = new MutationObserver(() => {
      void renderChart();
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['class'],
    });

    return () => {
      cancelled = true;
      observer.disconnect();
    };
  }, [chart, reactId]);

  useLayoutEffect(() => {
    const viewport = viewportRef.current;
    const host = svgHostRef.current;
    if (!viewport || !host || !svg) return;

    const computeFit = () => {
      const svgEl = host.querySelector('svg');
      if (!svgEl) return;

      const vb = svgEl.viewBox?.baseVal;
      let natW = vb && vb.width > 0 ? vb.width : Number(svgEl.getAttribute('width')) || 0;
      let natH = vb && vb.height > 0 ? vb.height : Number(svgEl.getAttribute('height')) || 0;

      if (natW <= 0 || natH <= 0) {
        const rect = svgEl.getBoundingClientRect();
        natW = rect.width || 600;
        natH = rect.height || 300;
      }

      svgEl.style.width = `${natW}px`;
      svgEl.style.height = `${natH}px`;
      svgEl.style.maxWidth = 'none';
      svgEl.style.maxHeight = 'none';

      const availW = Math.max(120, viewport.clientWidth - 24);
      const availH = Math.max(120, viewport.clientHeight - 24);
      const scale = Math.min(1, availW / natW, availH / natH);
      setFitScale(Number(scale.toFixed(4)));
    };

    computeFit();
    const ro = new ResizeObserver(computeFit);
    ro.observe(viewport);
    return () => ro.disconnect();
  }, [svg]);

  const header = (
    <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/40 px-3 py-2 text-xs font-medium text-muted-foreground sm:px-4">
      <span className="truncate text-foreground">{title ?? 'Diagram'}</span>
      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          type="button"
          variant="outline"
          size="icon-sm"
          onClick={() => {
            setZoom((z) => {
              const next = Math.max(0.5, Number((z - 0.15).toFixed(2)));
              if (next <= 1) setPan({ x: 0, y: 0 });
              return next;
            });
          }}
          aria-label="Zoom out diagram"
        >
          <ZoomOut className="size-3.5" aria-hidden="true" />
        </Button>
        <Badge variant="secondary" className="min-w-12 justify-center font-mono text-[11px] tabular-nums">
          {Math.round(zoom * 100)}%
        </Badge>
        <Button
          type="button"
          variant="outline"
          size="icon-sm"
          onClick={() => setZoom((z) => Math.min(3, Number((z + 0.15).toFixed(2))))}
          aria-label="Zoom in diagram"
        >
          <ZoomIn className="size-3.5" aria-hidden="true" />
        </Button>
        <Button
          type="button"
          variant="outline"
          size="icon-sm"
          onClick={() => {
            setZoom(1);
            setPan({ x: 0, y: 0 });
          }}
          aria-label="Reset diagram zoom"
        >
          <RotateCcw className="size-3.5" aria-hidden="true" />
        </Button>
      </div>
    </div>
  );

  if (failed) {
    return (
      <figure className="httpx-mermaid my-6 overflow-hidden rounded-xl border border-fd-border bg-fd-card">
        {header}
        <div className="p-4 sm:p-5">
          <p className="mb-3 text-xs font-medium text-fd-muted-foreground">
            Diagram source:
          </p>
          <pre className="overflow-x-auto rounded-lg bg-fd-muted/50 p-4 font-mono text-xs leading-relaxed text-fd-muted-foreground">
            <code>{chart.trim()}</code>
          </pre>
        </div>
      </figure>
    );
  }

  if (!svg) {
    return (
      <figure
        className="httpx-mermaid my-6 overflow-hidden rounded-xl border border-fd-border bg-fd-card"
        aria-busy="true"
      >
        {header}
        <div className="flex h-80 items-center justify-center p-6 text-sm text-fd-muted-foreground sm:h-105">
          Rendering diagram...
        </div>
      </figure>
    );
  }

  const effectiveScale = fitScale * zoom;

  return (
    <figure className="httpx-mermaid my-6 w-full max-w-full min-w-0 overflow-hidden rounded-xl border border-fd-border bg-fd-background">
      {header}
      <div
        ref={viewportRef}
        className="httpx-mermaid-canvas relative flex h-80 w-full max-w-full min-w-0 select-none items-center justify-center overflow-hidden bg-fd-background p-3 sm:h-105 sm:p-4"
        style={{
          cursor: zoom > 1 ? 'grab' : 'default',
          touchAction: zoom > 1 ? 'none' : 'pan-y',
        }}
        onPointerDown={(e) => {
          if (zoom <= 1) return;
          dragRef.current = {
            active: true,
            startX: e.clientX,
            startY: e.clientY,
            origX: pan.x,
            origY: pan.y,
          };
          e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={(e) => {
          if (!dragRef.current.active) return;
          setPan({
            x: dragRef.current.origX + (e.clientX - dragRef.current.startX),
            y: dragRef.current.origY + (e.clientY - dragRef.current.startY),
          });
        }}
        onPointerUp={(e) => {
          dragRef.current.active = false;
          if (e.currentTarget.hasPointerCapture(e.pointerId)) {
            e.currentTarget.releasePointerCapture(e.pointerId);
          }
        }}
        onPointerCancel={() => {
          dragRef.current.active = false;
        }}
      >
        <div
          ref={svgHostRef}
          className="httpx-mermaid-zoom flex shrink-0 items-center justify-center transition-transform duration-150 ease-out"
          style={{
            transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${effectiveScale})`,
            transformOrigin: 'center center',
          }}
          dangerouslySetInnerHTML={{ __html: svg }}
        />
      </div>
    </figure>
  );
}
