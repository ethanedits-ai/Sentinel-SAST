interface PixelMascotProps {
  variant?: 'luigi' | 'mario';
  isScanning?: boolean;
}

const PALETTES = {
  luigi: {
    cap: '#10B981',
    capDark: '#047857',
    shirt: '#059669',
    badge: '#ECFDF5',
    overalls: '#2563EB',
    hair: '#451A03',
    skin: '#FDBA74',
    eye: '#0F172A',
    glove: '#F8FAFC',
    button: '#FACC15',
  },
  mario: {
    cap: '#EF4444',
    capDark: '#B91C1C',
    shirt: '#DC2626',
    badge: '#FEF2F2',
    overalls: '#2563EB',
    hair: '#451A03',
    skin: '#FDBA74',
    eye: '#0F172A',
    glove: '#F8FAFC',
    button: '#FACC15',
  },
} as const;

const SPRITE_ROWS = [
  '.....CCCCCC.....',
  '....CCCCCCCC....',
  '...CCCCBBCCCC...',
  '...CCDDDDDDDD...',
  '...HHSSSSESSS...',
  '..HHSHSSSESSSS..',
  '..HHSHHSSHHHH...',
  '....SSSSSSSS....',
  '...TTOOOOOOTT...',
  '..TTTOOOOOOTTT..',
  '.GGTTTOOOOTTTGG.',
  '.GGTOYOOOOYOTGG.',
  '....OOOOOOOO....',
  '...OOOO..OOOO...',
  '..HHHH....HHHH..',
  '.HHHHH....HHHHH.',
] as const;

export function PixelMascot({
  variant = 'luigi',
  isScanning = false,
}: PixelMascotProps) {
  const palette = PALETTES[variant];

  const colorMap: Record<string, string> = {
    C: palette.cap,
    D: palette.capDark,
    T: palette.shirt,
    B: palette.badge,
    O: palette.overalls,
    H: palette.hair,
    S: palette.skin,
    E: palette.eye,
    G: palette.glove,
    Y: palette.button,
  };

  return (
    <svg
      viewBox="0 0 16 16"
      shapeRendering="crispEdges"
      aria-hidden="true"
      className={`w-6 h-6 sm:w-7 sm:h-7 shrink-0 transition-transform duration-150 ease-out will-change-transform ${
        isScanning
          ? 'scale-105 drop-shadow-[0_0_6px_rgba(16,185,129,0.65)]'
          : 'dark:drop-shadow-[0_0_5px_rgba(16,185,129,0.35)]'
      }`}
    >
      {SPRITE_ROWS.map((row, y) =>
        Array.from(row).map((cell, x) => {
          if (cell === '.') return null;
          const fill = colorMap[cell];
          if (!fill) return null;
          return <rect key={`${x}-${y}`} x={x} y={y} width={1} height={1} fill={fill} />;
        })
      )}
    </svg>
  );
}
