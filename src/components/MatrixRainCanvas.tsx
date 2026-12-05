import { useEffect, useRef } from 'react';

export type MatrixRainIntensity = 'off' | 'ambient' | 'overdrive' | 'pulse';

interface MatrixRainCanvasProps {
  active?: boolean;
  mode?: MatrixRainIntensity;
  variant?: 'card' | 'backdrop' | 'fullscreen';
}

const BIT_GLYPHS = '00001111010101010123456789ABCDEF';
const FRAME_INTERVAL_MS = 1000 / 24;
const FADE_OUT_MS = 520;

export function MatrixRainCanvas({
  active = false,
  mode,
  variant = 'card',
}: MatrixRainCanvasProps) {
  const effectiveMode: MatrixRainIntensity = mode ?? (active ? 'overdrive' : 'off');
  const isEnabled = effectiveMode !== 'off';

  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const dropsRef = useRef<number[]>([]);
  const colSeedRef = useRef<number[]>([]);
  const columnsRef = useRef(0);
  const wasEnabledRef = useRef(false);
  const modeRef = useRef<MatrixRainIntensity>(effectiveMode);

  modeRef.current = effectiveMode;

  useEffect(() => {
    const container = containerRef.current;
    const canvas = canvasRef.current;
    if (!container || !canvas) return;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let rafId = 0;
    let stopTimeoutId = 0;
    let lastFrameTime = 0;
    let width = 0;
    let height = 0;
    const fontSize = variant === 'card' ? 12 : 13;
    const columnWidth = fontSize + 5;

    const syncSize = () => {
      const rect = container.getBoundingClientRect();
      const nextWidth = Math.max(1, Math.floor(rect.width));
      const nextHeight = Math.max(1, Math.floor(rect.height));
      if (nextWidth === width && nextHeight === height) return;

      width = nextWidth;
      height = nextHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const nextColumns = Math.max(1, Math.floor(width / columnWidth));
      if (nextColumns !== columnsRef.current || dropsRef.current.length !== nextColumns) {
        const nextDrops: number[] = [];
        const nextSeeds: number[] = [];
        const maxRows = Math.max(8, Math.ceil(height / fontSize));
        for (let c = 0; c < nextColumns; c++) {
          nextDrops[c] =
            c < dropsRef.current.length
              ? dropsRef.current[c]
              : -Math.floor(Math.random() * maxRows);
          nextSeeds[c] =
            c < colSeedRef.current.length ? colSeedRef.current[c] : Math.random();
        }
        dropsRef.current = nextDrops;
        colSeedRef.current = nextSeeds;
        columnsRef.current = nextColumns;
      }
    };

    const drawStaticSnapshot = () => {
      syncSize();
      ctx.clearRect(0, 0, width, height);
      ctx.font = `500 ${fontSize}px "JetBrains Mono", ui-monospace, monospace`;
      ctx.textBaseline = 'top';
      const currentMode = modeRef.current;

      const rows = Math.ceil(height / fontSize);
      for (let c = 0; c < columnsRef.current; c++) {
        for (let r = 0; r < rows; r += 3) {
          if ((c + r) % 2 === 0) {
            const glyph = BIT_GLYPHS[(c * 7 + r * 3) % BIT_GLYPHS.length];
            if (currentMode === 'pulse') {
              ctx.fillStyle = c % 3 === 0 ? '#F59E0B' : '#EF4444';
            } else if (currentMode === 'overdrive' && r % 6 === 0) {
              ctx.fillStyle = '#A7F3D0';
            } else {
              ctx.fillStyle = '#10B981';
            }
            ctx.fillText(glyph, c * columnWidth, r * fontSize);
          }
        }
      }
    };

    const drawFrame = (now: number) => {
      if (now - lastFrameTime >= FRAME_INTERVAL_MS) {
        lastFrameTime = now;
        const currentMode = modeRef.current;

        // Ambient Idle is slow & calm; Overdrive accelerates speed & density; Pulse flashes crimson/amber
        const fadeAlpha =
          currentMode === 'overdrive' ? 0.16 : currentMode === 'pulse' ? 0.15 : 0.10;
        const stepSpeed =
          currentMode === 'overdrive' ? 1.05 : currentMode === 'pulse' ? 0.85 : 0.36;
        const activeThreshold =
          currentMode === 'overdrive' ? 1.0 : currentMode === 'pulse' ? 0.88 : 0.55;
        const respawnChance =
          currentMode === 'overdrive' ? 0.86 : currentMode === 'pulse' ? 0.89 : 0.96;

        // Fade existing alpha trails transparently so Light and Dark modes stay crisp
        ctx.globalCompositeOperation = 'destination-out';
        ctx.fillStyle = `rgba(0, 0, 0, ${fadeAlpha})`;
        ctx.fillRect(0, 0, width, height);

        ctx.globalCompositeOperation = 'source-over';
        ctx.font = `500 ${fontSize}px "JetBrains Mono", ui-monospace, monospace`;
        ctx.textBaseline = 'top';

        const drops = dropsRef.current;
        const seeds = colSeedRef.current;

        for (let c = 0; c < columnsRef.current; c++) {
          if (seeds[c] > activeThreshold) {
            continue;
          }

          const prevRow = Math.floor(drops[c]);
          drops[c] += stepSpeed;
          const currRow = Math.floor(drops[c]);

          // Emit glyph when column advances to a new discrete character cell
          if (currRow !== prevRow) {
            const yPx = currRow * fontSize;
            const prevYPx = prevRow * fontSize;

            // Repaint previous head cell in trail color so only the newest leading character glows
            if (
              (currentMode === 'overdrive' || currentMode === 'pulse') &&
              prevYPx >= 0 &&
              prevYPx <= height
            ) {
              const trailGlyph = BIT_GLYPHS[Math.floor(Math.random() * BIT_GLYPHS.length)];
              ctx.fillStyle =
                currentMode === 'pulse'
                  ? c % 3 === 0
                    ? '#F59E0B'
                    : '#EF4444'
                  : '#10B981';
              ctx.fillText(trailGlyph, c * columnWidth, prevYPx);
            }

            if (yPx >= -fontSize && yPx <= height + fontSize) {
              const glyph = BIT_GLYPHS[Math.floor(Math.random() * BIT_GLYPHS.length)];
              if (currentMode === 'pulse') {
                ctx.fillStyle = c % 4 === 0 ? '#FDE68A' : '#FCA5A5';
              } else if (currentMode === 'overdrive') {
                ctx.fillStyle = '#A7F3D0';
              } else {
                ctx.fillStyle = '#10B981';
              }
              ctx.fillText(glyph, c * columnWidth, yPx);
            }

            if (yPx > height && Math.random() > respawnChance) {
              drops[c] = -Math.floor(Math.random() * 8);
              seeds[c] = Math.random();
            }
          }
        }
      }
      rafId = window.requestAnimationFrame(drawFrame);
    };

    const observer = new ResizeObserver(() => {
      if (isEnabled) {
        syncSize();
        if (reducedMotion) {
          drawStaticSnapshot();
        }
      }
    });
    observer.observe(container);

    if (isEnabled) {
      wasEnabledRef.current = true;
      syncSize();
      if (reducedMotion) {
        drawStaticSnapshot();
      } else {
        rafId = window.requestAnimationFrame(drawFrame);
      }
    } else if (wasEnabledRef.current) {
      wasEnabledRef.current = false;
      if (reducedMotion) {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
      } else {
        syncSize();
        rafId = window.requestAnimationFrame(drawFrame);
        stopTimeoutId = window.setTimeout(() => {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
          ctx.clearRect(0, 0, width, height);
        }, FADE_OUT_MS);
      }
    }

    return () => {
      observer.disconnect();
      if (rafId) window.cancelAnimationFrame(rafId);
      if (stopTimeoutId) window.clearTimeout(stopTimeoutId);
    };
  }, [isEnabled, variant]);

  // Repaint static snapshot if reduced motion changes mode while remaining enabled
  useEffect(() => {
    if (!isEnabled) return;
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      const canvas = canvasRef.current;
      const container = containerRef.current;
      const ctx = canvas?.getContext('2d');
      if (canvas && container && ctx) {
        const rect = container.getBoundingClientRect();
        const width = Math.max(1, Math.floor(rect.width));
        const height = Math.max(1, Math.floor(rect.height));
        const fontSize = variant === 'card' ? 12 : 13;
        const columnWidth = fontSize + 5;
        ctx.clearRect(0, 0, width, height);
        ctx.font = `500 ${fontSize}px "JetBrains Mono", ui-monospace, monospace`;
        ctx.textBaseline = 'top';
        const rows = Math.ceil(height / fontSize);
        for (let c = 0; c < columnsRef.current; c++) {
          for (let r = 0; r < rows; r += 3) {
            if ((c + r) % 2 === 0) {
              const glyph = BIT_GLYPHS[(c * 7 + r * 3) % BIT_GLYPHS.length];
              if (effectiveMode === 'pulse') {
                ctx.fillStyle = c % 3 === 0 ? '#F59E0B' : '#EF4444';
              } else if (effectiveMode === 'overdrive' && r % 6 === 0) {
                ctx.fillStyle = '#A7F3D0';
              } else {
                ctx.fillStyle = '#10B981';
              }
              ctx.fillText(glyph, c * columnWidth, r * fontSize);
            }
          }
        }
      }
    }
  }, [effectiveMode, isEnabled, variant]);

  let opacityClass = 'opacity-0';
  if (effectiveMode === 'ambient') {
    opacityClass = 'opacity-[0.10]';
  } else if (effectiveMode === 'overdrive') {
    opacityClass = variant === 'card' ? 'opacity-[0.22]' : 'opacity-[0.19]';
  } else if (effectiveMode === 'pulse') {
    opacityClass = 'opacity-[0.18]';
  }

  const positionClass = variant === 'fullscreen' ? 'fixed inset-0' : 'absolute inset-0';

  return (
    <div
      ref={containerRef}
      aria-hidden="true"
      className={`${positionClass} pointer-events-none select-none overflow-hidden z-0 transition-opacity duration-500 ease-out ${opacityClass}`}
    >
      <canvas ref={canvasRef} className="block w-full h-full" />
    </div>
  );
}
