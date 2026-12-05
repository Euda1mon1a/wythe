'use client';

import { useEffect, useRef, useState } from 'react';
import type { ChronicleTimeline } from '@/api/atlas';
import type { NormalizedTimelineItem } from '@/lib/wytheCameraChoreography';
import { createChronicleTraceScene } from '@/lib/chronicleTraceScene';

interface Props {
  items: NormalizedTimelineItem[];
  active: number;
  timeline: Pick<ChronicleTimeline, 'timeline_id' | 'input_mode'>;
  onStep?: (step: {index: number}) => void;
  graphics?: boolean;
  primary?: boolean;
  workspace?: boolean;
  fullscreen?: boolean;
  onToggleFullscreen?: () => void;
  onPlay?: () => void;
  onFollow?: () => void;
  following?: boolean;
  onExit?: () => void;
  playing?: boolean;
}

const modeLabel = { live:'Live input', ended:'Watch ended', replay:'Recorded input', source:'Source analysis' };
const evidenceLabel = { observed:'Observed in run', source:'From source code', unobserved:'No observation' };

export default function ChronicleRunTrace({
  items, active, timeline, onStep, graphics = true, primary = false, workspace = false, fullscreen = false,
  onToggleFullscreen, onPlay, onFollow, following, onExit, playing,
}: Props) {
  const host = useRef<HTMLDivElement>(null);
  const section = useRef<HTMLElement>(null);
  useEffect(() => {
    if (primary) section.current?.scrollIntoView({ block:'start', behavior:'instant' });
  }, [primary, timeline.timeline_id]);
  const scene = useRef<ReturnType<typeof createChronicleTraceScene> | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const index = Math.max(0, Math.min(active, items.length - 1));
  const shape = JSON.stringify(items.map(({phaseKey, tier, title}) => ({phaseKey, tier, title})));
  const currentIndex = useRef(index);
  useEffect(() => { currentIndex.current = index; scene.current?.move(index); }, [index]);
  useEffect(() => {
    const mount = host.current;
    if (!mount || !graphics || !items.length) return;
    const canvas = document.createElement('canvas');
    canvas.className = 'block h-full w-full';
    mount.replaceChildren(canvas);
    try {
      scene.current = createChronicleTraceScene(canvas, JSON.parse(shape), currentIndex.current, workspace);
      setUnavailable(false);
    } catch {
      setUnavailable(true);
    }
    return () => {
      scene.current?.dispose();
      scene.current = null;
      canvas.remove();
    };
  }, [timeline.timeline_id, shape, graphics, items.length, workspace]);
  const stage = items[index];
  if (!stage) return null;
  const observedCount = items.filter(item => item.evidence === 'observed').length;
  const fillWindow = workspace && fullscreen;
  const canvasHeight = workspace
    ? (fillWindow ? 'h-[43dvh] md:h-full' : 'h-[40dvh] min-h-56 md:h-[clamp(18rem,52vh,36rem)]')
    : (primary ? 'h-44 md:h-56' : 'h-28');
  return (
    <section ref={section} aria-label="Follow a solve"
      className={`border border-slate-700 bg-slate-950 text-left text-slate-100 ${fillWindow
        ? 'fixed inset-0 z-[45] flex flex-col overflow-auto' : 'mb-3 overflow-hidden rounded-lg'}`}>
      <header className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
        <div className="flex flex-wrap items-baseline gap-x-3">
          <h3 className="font-sans text-base font-semibold">Follow a solve</h3>
          {workspace && <span className="font-mono text-xs text-slate-400">
            {items.length} {items.length === 1 ? 'stage' : 'stages'}{items.some(item => item.evidence) && ` · ${observedCount} observed`}
          </span>}
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {timeline.input_mode && <span className="text-sky-200">{modeLabel[timeline.input_mode]}</span>}
          {timeline.input_mode === 'live' && onFollow && <button type="button" onClick={onFollow} className="rounded border border-slate-600 px-2 py-1">{following ? 'Pause live follow' : 'Resume live follow'}</button>}
          {onPlay && timeline.input_mode !== 'live' && <button type="button" onClick={onPlay} aria-label={playing ? 'Pause run replay' : 'Play run replay'} className="rounded border border-slate-600 px-2 py-1">{playing ? 'Pause' : 'Play'}</button>}
          {onToggleFullscreen && <button type="button" onClick={onToggleFullscreen} aria-pressed={fullscreen}
            aria-label={fullscreen ? 'Exit fullscreen run view' : 'Expand run view to fullscreen'}
            className="rounded border border-slate-600 px-2 py-1">{fullscreen ? 'Exit fullscreen' : 'Fullscreen'}</button>}
          {onExit && <button type="button" onClick={onExit} aria-label="Close run trace" className="rounded border border-slate-600 px-2 py-1">Close</button>}
        </div>
      </header>
      <div className={primary
        ? `grid md:grid-cols-[minmax(0,1fr)_minmax(15rem,28%)] ${fillWindow ? 'md:min-h-0 md:flex-1' : ''}` : ''}>
        {graphics && <div role="img" aria-label={`3D path through ${items.length} run stages`} ref={host}
          style={{background: 'radial-gradient(ellipse at center, #1b3148, #0c1828 80%)'}}
          className={unavailable ? 'hidden' : canvasHeight} />}
        {unavailable && <p role="status" className="self-center p-4 text-sm text-slate-300">
          3D is unavailable in this browser. Select a stage below to inspect its evidence.
        </p>}
        <div className="flex flex-col justify-center gap-1 px-3 py-2">
          <p className="font-mono text-[10px] text-slate-400">Stage {index + 1} of {items.length}</p>
          <h4 className="font-sans text-base font-semibold text-amber-200">{stage.title}</h4>
          {stage.evidence && <span className="font-mono text-[11px] text-teal-300">{evidenceLabel[stage.evidence]}</span>}
          <p className="font-sans text-xs leading-relaxed text-slate-200">{stage.caption}</p>
          {workspace && onStep && <div className="flex gap-2 py-1 text-xs">
            <button type="button" aria-label="Previous run stage" disabled={index === 0} onClick={() => onStep({index: index - 1})}
              className="rounded border border-slate-600 px-2 py-1 disabled:opacity-40">Previous</button>
            <button type="button" aria-label="Next run stage" disabled={index === items.length - 1} onClick={() => onStep({index: index + 1})}
              className="rounded border border-slate-600 px-2 py-1 disabled:opacity-40">Next</button>
          </div>}
          {stage.substeps.length > 0 && <details className="mt-1 text-xs text-slate-300"><summary className="cursor-pointer">Evidence</summary>
            <ul className="max-h-24 list-disc overflow-y-auto pl-4">{stage.substeps.map((step,i) => <li key={i}>{step}</li>)}</ul>
          </details>}
        </div>
      </div>
      <ol aria-label="Run stages" className="flex max-h-24 flex-wrap gap-1 overflow-y-auto px-2 py-1.5">
        {items.map((item, i) => (
          <li key={item.phaseKey ?? i}>
            <button type="button" aria-current={i === index ? 'step' : undefined}
              onClick={() => onStep?.({index:i})} disabled={!onStep}
              className={`rounded border px-1.5 py-0.5 font-sans text-[11px] focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-300 ${i === index ? 'border-amber-300 bg-amber-950 text-amber-200' : 'border-slate-700 text-slate-300'}`}>
              {item.title}
            </button>
          </li>
        ))}
      </ol>
    </section>
  );
}
