import React from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip
} from 'recharts';

/**
 * Custom glassmorphic tooltip for the throughput chart.
 */
function CustomTooltip({ active, payload, label }) {
  if (!active || !payload) return null;

  return (
    <div style={{
      background: 'rgba(5, 7, 14, 0.95)',
      backdropFilter: 'blur(12px)',
      border: '1px solid rgba(255,255,255,0.06)',
      borderRadius: '12px',
      padding: '10px 14px',
      boxShadow: '0 10px 30px rgba(0,0,0,0.5)'
    }}>
      <p style={{
        color: '#64748b',
        fontSize: '9px',
        fontWeight: 700,
        fontFamily: "'JetBrains Mono', monospace",
        letterSpacing: '1px',
        marginBottom: '6px',
        textTransform: 'uppercase'
      }}>
        {label}
      </p>
      {payload.map((entry, i) => (
        <p key={i} style={{
          color: entry.color,
          fontSize: '11px',
          fontFamily: "'JetBrains Mono', monospace",
          fontWeight: 600,
          padding: '2px 0',
          display: 'flex',
          alignItems: 'center',
          gap: '6px'
        }}>
          <span style={{
            width: 6,
            height: 6,
            borderRadius: '50%',
            background: entry.color,
            display: 'inline-block',
            boxShadow: `0 0 6px ${entry.color}`
          }} />
          {entry.name}: {entry.value}
        </p>
      ))}
    </div>
  );
}

/**
 * Real-time ingestion throughput area chart.
 */
export default function ThroughputChart({ data }) {
  return (
    <div className="cyber-card" style={{ padding: '20px' }}>
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        marginBottom: '20px'
      }}>
        <div>
          <h3 style={{
            fontFamily: "'Outfit', sans-serif",
            fontSize: '14px',
            fontWeight: 700,
            color: '#f0f2f8',
            letterSpacing: '-0.3px'
          }}>
            Ingestion Throughput
          </h3>
          <p style={{
            fontSize: '11px',
            color: '#475569',
            marginTop: '2px'
          }}>
            Live packets/sec and threat detections
          </p>
        </div>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: '16px',
          fontSize: '9px',
          fontFamily: "'JetBrains Mono', monospace",
          fontWeight: 700,
          color: '#475569',
          letterSpacing: '0.5px'
        }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: '5px' }}>
            <span style={{
              width: 7,
              height: 7,
              borderRadius: '50%',
              background: '#4facfe',
              display: 'inline-block',
              boxShadow: '0 0 8px #4facfe'
            }} />
            FLOWS
          </span>
          <span style={{ display: 'flex', alignItems: 'center', gap: '5px' }}>
            <span style={{
              width: 7,
              height: 7,
              borderRadius: '50%',
              background: '#ff1744',
              display: 'inline-block',
              boxShadow: '0 0 8px #ff1744'
            }} />
            THREATS
          </span>
        </div>
      </div>

      <div style={{ height: 240, width: '100%' }}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 10, right: 10, left: -25, bottom: 0 }}>
            <defs>
              <linearGradient id="throughput-flow-grad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#4facfe" stopOpacity={0.2} />
                <stop offset="95%" stopColor="#4facfe" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="throughput-threat-grad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ff1744" stopOpacity={0.2} />
                <stop offset="95%" stopColor="#ff1744" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="2 6" stroke="rgba(255,255,255,0.02)" />
            <XAxis
              dataKey="time"
              stroke="#1e293b"
              fontSize={8}
              tickLine={false}
              axisLine={false}
              fontFamily="'JetBrains Mono', monospace"
            />
            <YAxis
              stroke="#1e293b"
              fontSize={8}
              tickLine={false}
              axisLine={false}
              fontFamily="'JetBrains Mono', monospace"
            />
            <Tooltip content={<CustomTooltip />} />
            <Area
              type="monotone"
              dataKey="flows"
              stroke="#4facfe"
              strokeWidth={2}
              fillOpacity={1}
              fill="url(#throughput-flow-grad)"
              name="Live Flows"
              dot={false}
              activeDot={{ r: 4, fill: '#4facfe', stroke: '#030408', strokeWidth: 2 }}
            />
            <Area
              type="monotone"
              dataKey="anomalies"
              stroke="#ff1744"
              strokeWidth={2}
              fillOpacity={1}
              fill="url(#throughput-threat-grad)"
              name="Threats"
              dot={false}
              activeDot={{ r: 4, fill: '#ff1744', stroke: '#030408', strokeWidth: 2 }}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
