import React, { useState } from 'react';
import { NetworkTimeSeriesPoint } from './types';

interface SvgTimeSeriesChartProps {
  data: NetworkTimeSeriesPoint[];
  height?: number;
}

export const SvgTimeSeriesChart: React.FC<SvgTimeSeriesChartProps> = ({
  data,
  height = 200,
}) => {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  if (!data || data.length === 0) {
    return (
      <div className="flex items-center justify-center h-48 bg-slate-900/40 rounded-lg border border-slate-800 text-slate-500 font-mono text-xs">
        No time-series telemetry recorded for selected window
      </div>
    );
  }

  const width = 640;
  const padding = { top: 20, right: 20, bottom: 30, left: 50 };
  const chartWidth = width - padding.left - padding.right;
  const chartHeight = height - padding.top - padding.bottom;

  // Max calculation
  const maxBytes = Math.max(
    ...data.map((d) => Math.max(d.inbound_bytes, d.outbound_bytes, d.internal_bytes)),
    1000
  );

  const getX = (idx: number) => padding.left + (idx / Math.max(1, data.length - 1)) * chartWidth;
  const getY = (val: number) => padding.top + chartHeight - (val / maxBytes) * chartHeight;

  // Generate SVG path strings
  const inboundPoints = data.map((d, i) => `${getX(i)},${getY(d.inbound_bytes)}`).join(' ');
  const outboundPoints = data.map((d, i) => `${getX(i)},${getY(d.outbound_bytes)}`).join(' ');
  const internalPoints = data.map((d, i) => `${getX(i)},${getY(d.internal_bytes)}`).join(' ');

  const inboundArea = `${getX(0)},${padding.top + chartHeight} ${inboundPoints} ${getX(data.length - 1)},${padding.top + chartHeight}`;
  const outboundArea = `${getX(0)},${padding.top + chartHeight} ${outboundPoints} ${getX(data.length - 1)},${padding.top + chartHeight}`;

  const formatBytes = (b: number) => {
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB`;
    if (b >= 1024) return `${(b / 1024).toFixed(0)} KB`;
    return `${b} B`;
  };

  return (
    <div className="w-full relative select-none">
      <div className="flex items-center justify-between mb-2 text-xs font-mono text-slate-400">
        <div className="flex items-center space-x-4">
          <span className="flex items-center">
            <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 mr-1.5"></span>
            Outbound Flow
          </span>
          <span className="flex items-center">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400 mr-1.5"></span>
            Inbound Flow
          </span>
          <span className="flex items-center">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-400 mr-1.5"></span>
            Internal East-West
          </span>
        </div>
        <span className="text-slate-500">Peak: {formatBytes(maxBytes)}</span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-auto overflow-visible"
        onMouseLeave={() => setHoveredIdx(null)}
      >
        <defs>
          <linearGradient id="outboundGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.25" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.0" />
          </linearGradient>
          <linearGradient id="inboundGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#34d399" stopOpacity="0.20" />
            <stop offset="100%" stopColor="#34d399" stopOpacity="0.0" />
          </linearGradient>
        </defs>

        {/* Grid Lines */}
        {[0, 0.25, 0.5, 0.75, 1].map((pct, idx) => {
          const y = padding.top + chartHeight * (1 - pct);
          return (
            <g key={idx}>
              <line
                x1={padding.left}
                y1={y}
                x2={padding.left + chartWidth}
                y2={y}
                stroke="#334155"
                strokeDasharray="3 3"
                strokeWidth="0.8"
              />
              <text
                x={padding.left - 6}
                y={y + 3}
                fill="#64748b"
                fontSize="9"
                fontFamily="monospace"
                textAnchor="end"
              >
                {formatBytes(maxBytes * pct)}
              </text>
            </g>
          );
        })}

        {/* Areas */}
        <polygon points={outboundArea} fill="url(#outboundGrad)" />
        <polygon points={inboundArea} fill="url(#inboundGrad)" />

        {/* Lines */}
        <polyline
          fill="none"
          stroke="#22d3ee"
          strokeWidth="2"
          strokeLinejoin="round"
          points={outboundPoints}
        />
        <polyline
          fill="none"
          stroke="#34d399"
          strokeWidth="1.8"
          strokeLinejoin="round"
          points={inboundPoints}
        />
        <polyline
          fill="none"
          stroke="#fbbf24"
          strokeWidth="1.5"
          strokeDasharray="4 2"
          strokeLinejoin="round"
          points={internalPoints}
        />

        {/* Time X-Axis Labels */}
        {data.map((d, idx) => {
          if (idx % 4 !== 0 && idx !== data.length - 1) return null;
          const x = getX(idx);
          return (
            <text
              key={idx}
              x={x}
              y={height - 8}
              fill="#64748b"
              fontSize="9"
              fontFamily="monospace"
              textAnchor="middle"
            >
              {d.timestamp}
            </text>
          );
        })}

        {/* Hover Target Line */}
        {data.map((_, idx) => (
          <rect
            key={idx}
            x={getX(idx) - chartWidth / (data.length * 2)}
            y={padding.top}
            width={chartWidth / data.length}
            height={chartHeight}
            fill="transparent"
            className="cursor-pointer"
            onMouseEnter={() => setHoveredIdx(idx)}
          />
        ))}

        {hoveredIdx !== null && (
          <g>
            <line
              x1={getX(hoveredIdx)}
              y1={padding.top}
              x2={getX(hoveredIdx)}
              y2={padding.top + chartHeight}
              stroke="#94a3b8"
              strokeWidth="1"
            />
            <circle
              cx={getX(hoveredIdx)}
              cy={getY(data[hoveredIdx].outbound_bytes)}
              r="3.5"
              fill="#22d3ee"
            />
            <circle
              cx={getX(hoveredIdx)}
              cy={getY(data[hoveredIdx].inbound_bytes)}
              r="3.5"
              fill="#34d399"
            />
          </g>
        )}
      </svg>

      {/* Tooltip Overlay */}
      {hoveredIdx !== null && data[hoveredIdx] && (
        <div
          className="absolute z-10 bg-slate-900 border border-slate-700 px-2.5 py-1.5 rounded shadow-lg text-[11px] font-mono pointer-events-none transform -translate-x-1/2 -translate-y-full"
          style={{
            left: `${(getX(hoveredIdx) / width) * 100}%`,
            top: `${(padding.top / height) * 100}%`,
          }}
        >
          <div className="text-slate-300 font-semibold mb-1">
            {data[hoveredIdx].timestamp}
          </div>
          <div className="text-cyan-400">
            Outbound: {formatBytes(data[hoveredIdx].outbound_bytes)}
          </div>
          <div className="text-emerald-400">
            Inbound: {formatBytes(data[hoveredIdx].inbound_bytes)}
          </div>
          <div className="text-amber-400">
            Internal: {formatBytes(data[hoveredIdx].internal_bytes)}
          </div>
        </div>
      )}
    </div>
  );
};
