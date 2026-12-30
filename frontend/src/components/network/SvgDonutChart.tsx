import React from 'react';

interface SvgDonutChartProps {
  data: Record<string, number>;
  size?: number;
}

const PROTOCOL_COLORS: Record<string, string> = {
  TLS: '#22d3ee', // Cyan
  HTTP: '#38bdf8', // Light blue
  DNS: '#a855f7', // Purple
  SSH: '#34d399', // Emerald
  SMB: '#f59e0b', // Amber
  RDP: '#ec4899', // Pink
  OTHER: '#64748b', // Slate
};

export const SvgDonutChart: React.FC<SvgDonutChartProps> = ({
  data,
  size = 180,
}) => {
  const entries = Object.entries(data);
  const total = entries.reduce((acc, [_, val]) => acc + val, 0);

  if (total === 0 || entries.length === 0) {
    return (
      <div
        role="status"
        className="flex flex-col items-center justify-center h-44 px-4 text-center bg-slate-950/40 rounded-lg border border-dashed border-slate-800 space-y-1.5"
      >
        <span className="text-slate-300 font-mono text-xs font-medium">No protocol telemetry recorded</span>
        <span className="text-slate-500 text-[11px] leading-relaxed">
          Connect a passive adapter in Pipeline Health to observe L4/L7 protocol distribution.
        </span>
      </div>
    );
  }

  const strokeWidth = 24;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  let accumulatedAngle = 0;

  const formatBytes = (b: number) => {
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  };

  return (
    <div className="flex flex-col sm:flex-row items-center justify-between gap-4">
      {/* Donut SVG */}
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="rotate-[-90deg]">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="transparent"
            stroke="#1e293b"
            strokeWidth={strokeWidth}
          />
          {entries.map(([proto, val], idx) => {
            const ratio = val / total;
            const strokeDasharray = `${circumference * ratio} ${circumference * (1 - ratio)}`;
            const strokeDashoffset = -accumulatedAngle * circumference;
            accumulatedAngle += ratio;
            const color = PROTOCOL_COLORS[proto.toUpperCase()] || PROTOCOL_COLORS.OTHER;

            return (
              <circle
                key={idx}
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="transparent"
                stroke={color}
                strokeWidth={strokeWidth}
                strokeDasharray={strokeDasharray}
                strokeDashoffset={strokeDashoffset}
                strokeLinecap="butt"
              />
            );
          })}
        </svg>

        {/* Center Text */}
        <div className="absolute inset-0 flex flex-col items-center justify-center text-center pointer-events-none">
          <span className="text-[10px] uppercase tracking-wider text-slate-500 font-mono">Total</span>
          <span className="text-sm font-bold text-slate-100 font-mono">{formatBytes(total)}</span>
        </div>
      </div>

      {/* Legend */}
      <div className="flex-1 space-y-1.5 text-xs font-mono w-full">
        {entries.slice(0, 5).map(([proto, val], idx) => {
          const color = PROTOCOL_COLORS[proto.toUpperCase()] || PROTOCOL_COLORS.OTHER;
          const pct = ((val / total) * 100).toFixed(1);
          return (
            <div key={idx} className="flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: color }}></span>
                <span className="text-slate-300 font-semibold">{proto.toUpperCase()}</span>
              </div>
              <div className="text-slate-400">
                <span className="text-slate-200">{pct}%</span>{' '}
                <span className="text-[11px] text-slate-500">({formatBytes(val)})</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
