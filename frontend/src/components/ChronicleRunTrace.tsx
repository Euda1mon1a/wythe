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
  onPlay?: () => void;
  onFollow?: () => void;
  following?: boolean;
  onExit?: () => void;
  playing?: boolean;
}

const modeLabel = { live:'Live input', ended:'Watch ended', replay:'Recorded input', source:'Source analysis' };
const evidenceLabel = { observed:'Observed in run', source:'From source code', unobserved:'No observation' };

export default function ChronicleRunTrace({ items, active, timeline, onStep, graphics = true, primary = false, onPlay, onFollow, following, onExit, playing }: Props) {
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
      scene.current = createChronicleTraceScene(canvas, JSON.parse(shape), currentIndex.current);
      setUnavailable(false);
    } catch {
      setUnavailable(true);
    }
    return () => {
      scene.current?.dispose();
      scene.current = null;
      canvas.remove();
    };
  }, [timeline.timeline_id, shape, graphics, items.length]);
  const stage = items[index];
  if (!stage) return null;
  return (
    <section ref={section} aria-label="Follow a solve" className="mb-3 overflow-hidden rounded-lg border border-slate-700 bg-slate-950 text-left text-slate-100">
      <header className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
        <h3 className="font-sans text-base font-semibold">Follow a solve</h3>
        <div className="flex items-center gap-2 font-mono text-xs">
          {timeline.input_mode && <span className="text-sky-200">{modeLabel[timeline.input_mode]}</span>}
          {timeline.input_mode === 'live' && onFollow && <button type="button" onClick={onFollow} className="rounded border border-slate-600 px-2 py-1">{following ? 'Pause live follow' : 'Resume live follow'}</button>}
          {onPlay && timeline.input_mode !== 'live' && <button type="button" onClick={onPlay} aria-label={playing ? 'Pause run replay' : 'Play run replay'} className="rounded border border-slate-600 px-2 py-1">{playing ? 'Pause' : 'Play'}</button>}
          {onExit && <button type="button" onClick={onExit} aria-label="Close run trace" className="rounded border border-slate-600 px-2 py-1">Close</button>}
        </div>
      </header>
      <div className={primary ? 'grid md:grid-cols-[minmax(0,2fr)_minmax(13rem,1fr)]' : ''}>
        {graphics && <div aria-hidden="true" ref={host} style={{background: "radial-gradient(ellipse at center, #1b3148, #0c1828 80%)"}} className={unavailable ? 'hidden' : `${primary ? 'h-44 md:h-56' : 'h-28'}`} />}
        <div className="flex flex-col justify-center gap-1 px-3 py-2">
          <p className="font-mono text-[10px] text-slate-400">Stage {index + 1} of {items.length}</p>
          <h4 className="font-sans text-base font-semibold text-amber-200">{stage.title}</h4>
          {stage.evidence && <span className="font-mono text-[11px] text-teal-300">{evidenceLabel[stage.evidence]}</span>}
          <p className="font-sans text-xs leading-relaxed text-slate-200">{stage.caption}</p>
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
