import React, { useMemo } from 'react';

/**
 * Circular SVG arc gauge showing threat percentage.
 * The arc fills and glows red as the threat ratio rises.
 */
export default function ThreatGauge({ threats = 0, total = 1, label = 'THREAT INDEX' }) {
  const SIZE = 160;
  const STROKE_WIDTH = 10;
  const RADIUS = (SIZE - STROKE_WIDTH) / 2;
  const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

  // Use 270° arc (3/4 circle)
  const ARC_LENGTH = CIRCUMFERENCE * 0.75;

  const percentage = total > 0 ? Math.min((threats / total) * 100, 100) : 0;
  const fillLength = (percentage / 100) * ARC_LENGTH;

  // Color interpolation: green -> yellow -> red
  const getColor = (pct) => {
    if (pct < 2) return '#00e676';
    if (pct < 10) return '#ffd600';
    if (pct < 30) return '#ff9100';
    return '#ff1744';
  };

  const color = useMemo(() => getColor(percentage), [percentage]);

  // Rotation to start from bottom-left, going clockwise
  const rotation = 135;

  return (
    <div className="threat-gauge-container">
      <svg
        width={SIZE}
        height={SIZE}
        viewBox={`0 0 ${SIZE} ${SIZE}`}
        className="threat-gauge-svg"
      >
        {/* Glow filter */}
        <defs>
          <filter id="gauge-glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feFlood floodColor={color} floodOpacity="0.3" result="color" />
            <feComposite in="color" in2="blur" operator="in" result="shadow" />
            <feMerge>
              <feMergeNode in="shadow" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <linearGradient id="gauge-gradient" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#00e676" />
            <stop offset="50%" stopColor="#ffd600" />
            <stop offset="100%" stopColor="#ff1744" />
          </linearGradient>
        </defs>

        {/* Background track */}
        <circle
          cx={SIZE / 2}
          cy={SIZE / 2}
          r={RADIUS}
          fill="none"
          stroke="rgba(255, 255, 255, 0.04)"
          strokeWidth={STROKE_WIDTH}
          strokeDasharray={`${ARC_LENGTH} ${CIRCUMFERENCE}`}
          strokeLinecap="round"
          transform={`rotate(${rotation} ${SIZE / 2} ${SIZE / 2})`}
        />

        {/* Tick marks */}
        {Array.from({ length: 13 }, (_, i) => {
          const angle = (rotation + (i / 12) * 270) * (Math.PI / 180);
          const outerR = RADIUS + STROKE_WIDTH / 2 + 4;
          const innerR = RADIUS + STROKE_WIDTH / 2 + 1;
          const x1 = SIZE / 2 + Math.cos(angle) * innerR;
          const y1 = SIZE / 2 + Math.sin(angle) * innerR;
          const x2 = SIZE / 2 + Math.cos(angle) * outerR;
          const y2 = SIZE / 2 + Math.sin(angle) * outerR;
          return (
            <line
              key={i}
              x1={x1} y1={y1} x2={x2} y2={y2}
              stroke="rgba(255, 255, 255, 0.08)"
              strokeWidth={i % 3 === 0 ? 1.5 : 0.5}
            />
          );
        })}

        {/* Filled arc */}
        <circle
          cx={SIZE / 2}
          cy={SIZE / 2}
          r={RADIUS}
          fill="none"
          stroke={color}
          strokeWidth={STROKE_WIDTH}
          strokeDasharray={`${fillLength} ${CIRCUMFERENCE}`}
          strokeLinecap="round"
          transform={`rotate(${rotation} ${SIZE / 2} ${SIZE / 2})`}
          filter={percentage > 5 ? 'url(#gauge-glow)' : undefined}
          style={{
            transition: 'stroke-dasharray 0.8s cubic-bezier(0.16, 1, 0.3, 1), stroke 0.5s ease'
          }}
        />

        {/* Center value */}
        <text
          x={SIZE / 2}
          y={SIZE / 2 - 8}
          textAnchor="middle"
          dominantBaseline="middle"
          fill={color}
          fontSize="28"
          fontFamily="'Outfit', sans-serif"
          fontWeight="800"
          letterSpacing="-1"
          style={{ filter: percentage > 10 ? `drop-shadow(0 0 8px ${color})` : 'none' }}
        >
          {threats}
        </text>

        <text
          x={SIZE / 2}
          y={SIZE / 2 + 14}
          textAnchor="middle"
          dominantBaseline="middle"
          fill="rgba(148, 163, 184, 0.7)"
          fontSize="9"
          fontFamily="'JetBrains Mono', monospace"
          fontWeight="600"
          letterSpacing="1.5"
        >
          {percentage.toFixed(1)}%
        </text>
      </svg>

      <span className="threat-gauge-label">{label}</span>
    </div>
  );
}
