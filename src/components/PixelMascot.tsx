import { useEffect, useState } from 'react';

interface PixelMascotProps {
  variant?: 'luigi' | 'mario';
  isScanning?: boolean;
}

const PALETTES = {
  luigi: {
    cap: '#10B981',
    capHighlight: '#34D399',
    capShadow: '#047857',
    shirt: '#059669',
    shirtShadow: '#065F46',
    overalls: '#2563EB',
    overallsShadow: '#1D4ED8',
    hair: '#451A03',
    skin: '#FDBA74',
    skinShadow: '#FB923C',
    glove: '#F8FAFC',
    button: '#FACC15',
    boot: '#78350F',
    badge: '#ECFDF5',
  },
  mario: {
    cap: '#EF4444',
    capHighlight: '#F87171',
    capShadow: '#B91C1C',
    shirt: '#DC2626',
    shirtShadow: '#991B1B',
    overalls: '#2563EB',
    overallsShadow: '#1D4ED8',
    hair: '#451A03',
    skin: '#FDBA74',
    skinShadow: '#FB923C',
    glove: '#F8FAFC',
    button: '#FACC15',
    boot: '#78350F',
    badge: '#FEF2F2',
  },
} as const;

interface RunPose {
  bodyY: number;
  frontLegPoints: string;
  frontBootPoints: string;
  backLegPoints: string;
  backBootPoints: string;
  frontArmPoints: string;
  frontGloveX: number;
  frontGloveY: number;
  backArmPoints: string;
  backGloveX: number;
  backGloveY: number;
}

const RUN_POSES: readonly RunPose[] = [
  // Frame 0: Full stride forward
  {
    bodyY: 0,
    backLegPoints: '26,23 23,28 21,29 24,23',
    backBootPoints: '19,28 23,28 23,31 18,31',
    frontLegPoints: '28,23 33,27 34,29 31,29 29,25',
    frontBootPoints: '31,29 36,28 36,31 31,31',
    backArmPoints: '29,16 34,15 35,17 30,18',
    backGloveX: 34,
    backGloveY: 15,
    frontArmPoints: '25,16 20,19 21,21 26,18',
    frontGloveX: 19,
    frontGloveY: 19,
  },
  // Frame 1: Passing push-off (body slightly elevated)
  {
    bodyY: -1.5,
    backLegPoints: '26,23 25,28 27,29 28,24',
    backBootPoints: '25,29 29,29 29,31 25,31',
    frontLegPoints: '28,23 30,27 28,29 26,28',
    frontBootPoints: '26,28 30,27 30,30 26,30',
    backArmPoints: '29,16 32,18 31,20 28,18',
    backGloveX: 31,
    backGloveY: 18,
    frontArmPoints: '25,16 24,20 26,21 27,17',
    frontGloveX: 24,
    frontGloveY: 19,
  },
  // Frame 2: Opposite wide stride
  {
    bodyY: 0,
    backLegPoints: '27,23 32,27 33,29 30,29 28,25',
    backBootPoints: '30,29 35,28 35,31 30,31',
    frontLegPoints: '26,23 22,27 21,29 24,29 27,24',
    frontBootPoints: '19,28 24,29 23,31 18,31',
    backArmPoints: '29,16 24,19 25,21 30,18',
    backGloveX: 23,
    backGloveY: 19,
    frontArmPoints: '25,16 31,15 32,17 26,18',
    frontGloveX: 32,
    frontGloveY: 15,
  },
  // Frame 3: Airborne / recovery frame
  {
    bodyY: -1,
    backLegPoints: '27,23 29,27 27,29 25,27',
    backBootPoints: '25,28 29,28 29,30 25,30',
    frontLegPoints: '26,23 25,28 27,29 28,24',
    frontBootPoints: '25,29 29,29 29,31 25,31',
    backArmPoints: '29,16 31,17 30,19 28,18',
    backGloveX: 30,
    backGloveY: 17,
    frontArmPoints: '25,16 22,18 23,20 26,18',
    frontGloveX: 21,
    frontGloveY: 18,
  },
];

export function PixelMascot({
  variant = 'luigi',
  isScanning = false,
}: PixelMascotProps) {
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return;
    }

    // Authentic retro low-poly FPS stepping (~7.5 FPS ambient, ~11 FPS during scans)
    const intervalMs = isScanning ? 90 : 135;
    const timer = window.setInterval(() => {
      setTick((prev) => (prev + 1) % 256);
    }, intervalMs);

    return () => window.clearInterval(timer);
  }, [isScanning]);

  const palette = PALETTES[variant];
  const pose = RUN_POSES[tick % RUN_POSES.length];

  // Parallax stepped offsets wrapping seamlessly across width 64
  const cloudOffset = -((tick * 1) % 64);
  const pipeOffset = -((tick * 3) % 64);
  const groundOffset = -((tick * 3) % 16);

  return (
    <div
      className={`relative w-11 h-7 sm:w-14 sm:h-8 rounded overflow-hidden border shrink-0 transition-colors ${
        isScanning
          ? 'border-emerald-500 shadow-[0_0_8px_rgba(16,185,129,0.45)]'
          : 'border-emerald-500/45 dark:border-emerald-600/60'
      }`}
    >
      <svg
        viewBox="0 0 64 36"
        preserveAspectRatio="xMidYMid slice"
        aria-hidden="true"
        className="block w-full h-full"
      >
        <defs>
          <linearGradient id="mario-sky-grad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#0EA5E9" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#10B981" stopOpacity="0.14" />
          </linearGradient>
        </defs>

        {/* Retro sky backdrop */}
        <rect x="0" y="0" width="64" height="36" fill="#0F172A" />
        <rect x="0" y="0" width="64" height="36" fill="url(#mario-sky-grad)" />

        {/* Parallax Layer 1: Low-poly Mario-style clouds (wrapping seamlessly) */}
        <g transform={`translate(${cloudOffset}, 0)`}>
          {[0, 64].map((baseX) => (
            <g key={baseX} opacity="0.9">
              {/* Cloud A */}
              <polygon
                points={`${baseX + 4},10 ${baseX + 8},6 ${baseX + 13},6 ${baseX + 16},8 ${baseX + 19},10`}
                fill="#E2E8F0"
              />
              <polygon
                points={`${baseX + 4},10 ${baseX + 19},10 ${baseX + 17},12 ${baseX + 6},12`}
                fill="#CBD5E1"
              />
              {/* Cloud B */}
              <polygon
                points={`${baseX + 36},13 ${baseX + 40},8 ${baseX + 46},8 ${baseX + 49},10 ${baseX + 52},13`}
                fill="#F1F5F9"
              />
              <polygon
                points={`${baseX + 36},13 ${baseX + 52},13 ${baseX + 50},15 ${baseX + 38},15`}
                fill="#CBD5E1"
              />
            </g>
          ))}
        </g>

        {/* Parallax Layer 2: Distant low-poly hill + Green Warp Pipes */}
        <g transform={`translate(${pipeOffset}, 0)`}>
          {[0, 64].map((baseX) => (
            <g key={baseX}>
              {/* Low-poly Mario hill */}
              <polygon
                points={`${baseX + 2},31 ${baseX + 12},19 ${baseX + 22},31`}
                fill="#065F46"
              />
              <polygon
                points={`${baseX + 12},19 ${baseX + 22},31 ${baseX + 14},31`}
                fill="#047857"
              />

              {/* Tall Warp Pipe */}
              <rect x={baseX + 28} y={21} width={9} height={10} fill="#16A34A" />
              <rect x={baseX + 29} y={21} width={2} height={10} fill="#4ADE80" />
              <rect x={baseX + 35} y={21} width={2} height={10} fill="#15803D" />
              <rect x={baseX + 27} y={18} width={11} height={3.5} fill="#22C55E" />
              <rect x={baseX + 28} y={18.5} width={2} height={2.5} fill="#86EFAC" />
              <rect x={baseX + 36} y={18} width={2} height={3.5} fill="#15803D" />

              {/* Short Warp Pipe */}
              <rect x={baseX + 52} y={24} width={8} height={7} fill="#16A34A" />
              <rect x={baseX + 53} y={24} width={2} height={7} fill="#4ADE80" />
              <rect x={baseX + 58} y={24} width={2} height={7} fill="#15803D" />
              <rect x={baseX + 51} y={21.5} width={10} height={3} fill="#22C55E" />
              <rect x={baseX + 52} y={22} width={2} height={2} fill="#86EFAC" />
            </g>
          ))}
        </g>

        {/* Ground Track (retro brick floor scrolling at pipe speed) */}
        <rect x="0" y="31" width="64" height="5" fill="#92400E" />
        <rect x="0" y="31" width="64" height="1.5" fill="#10B981" />
        <g transform={`translate(${groundOffset}, 0)`}>
          {[0, 16, 32, 48, 64].map((x) => (
            <g key={x}>
              <rect x={x + 2} y="33" width="6" height="2" fill="#B45309" />
              <rect x={x + 10} y="33" width="5" height="2" fill="#78350F" />
            </g>
          ))}
        </g>

        {/* Low-Poly Luigi / Mario Character Running Forward (Facing Right) */}
        <g transform={`translate(0, ${pose.bodyY})`}>
          {/* Back Arm & Glove */}
          <polygon points={pose.backArmPoints} fill={palette.shirtShadow} />
          <rect
            x={pose.backGloveX}
            y={pose.backGloveY}
            width="3"
            height="2.5"
            rx="0.5"
            fill={palette.glove}
          />

          {/* Back Leg & Boot */}
          <polygon points={pose.backLegPoints} fill={palette.overallsShadow} />
          <polygon points={pose.backBootPoints} fill={palette.boot} />

          {/* Torso: Low-poly shirt + blue overalls */}
          <polygon points="24,15 30,15 31,19 23,19" fill={palette.shirt} />
          <polygon points="24,17 30,17 30,24 24,24" fill={palette.overalls} />
          <polygon points="24,17 26.5,17 26.5,24 24,24" fill={palette.overallsShadow} />
          <rect x="25" y="18" width="1.3" height="1.3" fill={palette.button} />
          <rect x="28" y="18" width="1.3" height="1.3" fill={palette.button} />

          {/* Head: Low-poly angular profile facing right */}
          <polygon points="23,9 30,9 31,14 29,15 24,15 22,12" fill={palette.skin} />
          {/* Nose */}
          <polygon points="30,11 32.5,11.5 32.5,13 30,13" fill={palette.skinShadow} />
          {/* Hair & Sideburn */}
          <polygon points="22,9 25,9 24.5,13.5 22,12.5" fill={palette.hair} />
          {/* Eye */}
          <rect x="28" y="10.5" width="1.3" height="2" fill="#0F172A" />
          {/* Mustache */}
          <polygon points="27,13.5 31.5,13.5 31,14.7 27,14.5" fill={palette.hair} />

          {/* Cap: Low-poly crown + brim */}
          <polygon points="22,9 24,5.5 29.5,5.5 31,8.5" fill={palette.cap} />
          <polygon points="24,5.5 27.5,5.5 28.5,8.5 24,8.5" fill={palette.capHighlight} />
          {/* Cap Brim */}
          <polygon points="27,8 33,8.5 32.5,9.6 26.5,9.5" fill={palette.capShadow} />
          {/* Emblem Badge */}
          <rect x="27.2" y="6.2" width="2" height="1.7" fill={palette.badge} />

          {/* Front Leg & Boot */}
          <polygon points={pose.frontLegPoints} fill={palette.overalls} />
          <polygon points={pose.frontBootPoints} fill={palette.boot} />

          {/* Front Arm & Glove */}
          <polygon points={pose.frontArmPoints} fill={palette.shirt} />
          <rect
            x={pose.frontGloveX}
            y={pose.frontGloveY}
            width="3"
            height="2.5"
            rx="0.5"
            fill={palette.glove}
          />
        </g>
      </svg>
    </div>
  );
}
