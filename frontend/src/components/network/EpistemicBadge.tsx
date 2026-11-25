import React from 'react';

export type EpistemicCategory = 'FACT' | 'INFERENCE' | 'HYPOTHESIS';

interface EpistemicBadgeProps {
  category: EpistemicCategory;
  label?: string;
  className?: string;
}

export const EpistemicBadge: React.FC<EpistemicBadgeProps> = ({
  category,
  label,
  className = '',
}) => {
  if (category === 'FACT') {
    return (
      <span
        className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30 ${className}`}
        title="Observed telemetry fact verified by direct adapter inspection"
      >
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 mr-1.5 animate-pulse"></span>
        {label || 'OBSERVED FACT'}
      </span>
    );
  }

  if (category === 'INFERENCE') {
    return (
      <span
        className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30 ${className}`}
        title="Derived relationship inferred through correlation algorithms"
      >
        <span className="w-1.5 h-1.5 rounded-sm bg-cyan-400 mr-1.5"></span>
        {label || 'INFERRED RELATION'}
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-purple-500/20 text-purple-300 border border-dashed border-purple-400/50 ${className}`}
      title="Machine-generated analytical hypothesis requiring human verification"
    >
      <span className="w-1.5 h-1.5 rotate-45 bg-purple-400 mr-1.5"></span>
      {label || 'AI HYPOTHESIS'}
    </span>
  );
};
