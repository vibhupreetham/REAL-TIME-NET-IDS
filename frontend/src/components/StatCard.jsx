import React from 'react';
import { useCountUp } from '../hooks/useCountUp';

/**
 * Inline SVG sparkline - renders a tiny area chart from an array of numbers.
 */
function Sparkline({ data, color = '#4facfe', width = 80, height = 24 }) {
  if (!data || data.length < 2) {
    return <svg width={width} height={height} className="stat-card-sparkline" />;
  }

  const max = Math.max(...data, 1);
  const points = data.map((val, i) => {
    const x = (i / (data.length - 1)) * width;
    const y = height - (val / max) * height * 0.85;
    return `${x},${y}`;
  });

  const linePath = `M${points.join(' L')}`;
  const areaPath = `${linePath} L${width},${height} L0,${height} Z`;

  return (
    <svg width={width} height={height} className="stat-card-sparkline" style={{ overflow: 'visible' }}>
      <defs>
        <linearGradient id={`spark-grad-${color.replace('#', '')}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.3" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path
        d={areaPath}
        fill={`url(#spark-grad-${color.replace('#', '')})`}
      />
      <path
        d={linePath}
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      {/* Latest point dot */}
      {data.length > 0 && (
        <circle
          cx={width}
          cy={height - (data[data.length - 1] / max) * height * 0.85}
          r="2"
          fill={color}
          style={{ filter: `drop-shadow(0 0 4px ${color})` }}
        />
      )}
    </svg>
  );
}

/**
 * Premium stat card with count-up animation, severity accent, and inline sparkline.
 * 
 * @param {string} label - Card label text
 * @param {number} value - Current numeric value
 * @param {string} subtitle - Bottom line description
 * @param {React.ReactNode} icon - Lucide icon component
 * @param {string} accentColor - Hex color for accents
 * @param {number[]} sparklineData - Array of numbers for the sparkline
 * @param {string} format - 'number' or 'custom'
 * @param {string} displayValue - Custom formatted string (overrides count-up)
 */
export default function StatCard({
  label,
  value,
  subtitle,
  icon,
  accentColor = '#4facfe',
  sparklineData = [],
  format = 'number',
  displayValue
}) {
  const animatedValue = useCountUp(typeof value === 'number' ? value : 0);

  const formattedValue = displayValue
    ? displayValue
    : format === 'number'
      ? animatedValue.toLocaleString()
      : String(value);

  return (
    <div className="cyber-card stat-card">
      {/* Subtle top accent line */}
      <div
        style={{
          position: 'absolute',
          top: 0,
          left: '20%',
          right: '20%',
          height: '1px',
          background: `linear-gradient(90deg, transparent, ${accentColor}33, transparent)`
        }}
      />

      <div className="stat-card-header">
        <span className="stat-card-label">{label}</span>
        <div
          className="stat-card-icon"
          style={{
            background: `${accentColor}12`,
            border: `1px solid ${accentColor}25`
          }}
        >
          {icon}
        </div>
      </div>

      <div className="stat-card-body">
        <div
          className="stat-card-value"
          style={value > 0 && accentColor === '#ff1744' ? { color: accentColor, textShadow: `0 0 20px ${accentColor}55` } : {}}
        >
          {formattedValue}
        </div>

        <div className="stat-card-footer">
          <span className="stat-card-subtitle">
            {subtitle}
          </span>
          {sparklineData.length > 1 && (
            <Sparkline data={sparklineData} color={accentColor} />
          )}
        </div>
      </div>
    </div>
  );
}
