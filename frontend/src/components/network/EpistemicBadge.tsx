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
        className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-emerald-500/10 text-emerald-300 border border-emerald-500/30 ${className}`}
        title="Observed telemetry fact verified by direct adapter inspection"
      >
        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 mr-1.5"></span>
        {label || 'OBSERVED FACT'}
      </span>
    );
  }

  if (category === 'INFERENCE') {
    return (
      <span
        className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 ${className}`}
        title="Derived relationship inferred through correlation algorithms"
      >
        <span className="w-1.5 h-1.5 rounded-sm bg-cyan-400 mr-1.5"></span>
        {label || 'INFERRED RELATION'}
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono font-medium bg-amber-500/10 text-amber-300 border border-amber-500/30 ${className}`}
      title="Machine-generated analytical hypothesis requiring human verification"
    >
      <span className="w-1.5 h-1.5 rounded-sm bg-amber-400 mr-1.5"></span>
      {label || 'AI HYPOTHESIS'}
    </span>
  );
};
