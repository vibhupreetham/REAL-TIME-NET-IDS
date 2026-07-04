import React from 'react';
import { ShieldCheck } from 'lucide-react';

/**
 * Horizontal bar chart showing threat type distribution with animated bars.
 */
export default function ThreatDistribution({ alerts = [], totalAnomalies = 0 }) {
  // Compute distribution
  const distribution = { 'DoS': 0, 'Portscan': 0, 'Brute Force': 0 };
  alerts.forEach(item => {
    const prediction = item.prediction || item.classification || 'BENIGN';
    if (prediction !== 'BENIGN') {
      distribution[prediction] = (distribution[prediction] || 0) + 1;
    }
  });

  const entries = Object.entries(distribution).map(([name, count]) => ({
    name,
    count,
    percentage: totalAnomalies > 0 ? (count / totalAnomalies) * 100 : 0
  }));

  const maxCount = Math.max(...entries.map(e => e.count), 1);
  const hasThreats = entries.some(e => e.count > 0);

  const getBarColor = (name) => {
    if (name === 'DoS') return '#ff1744';
    if (name === 'Portscan') return '#ff9100';
    return '#ffd600';
  };

  return (
    <div className="cyber-card" style={{ padding: '20px', display: 'flex', flexDirection: 'column', minHeight: '100%' }}>
      <div>
        <h3 style={{
          fontFamily: "'Outfit', sans-serif",
          fontSize: '14px',
          fontWeight: 700,
          color: '#f0f2f8',
          letterSpacing: '-0.3px'
        }}>
          Threat Taxonomy
        </h3>
        <p style={{ fontSize: '11px', color: '#475569', marginTop: '2px' }}>
          ML multi-class attack categorization
        </p>
      </div>

      {hasThreats ? (
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center', gap: '14px', padding: '20px 0' }}>
          {entries.map((entry, i) => {
            const barWidth = (entry.count / maxCount) * 100;
            const color = getBarColor(entry.name);

            return (
              <div key={entry.name} style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                {/* Label */}
                <span style={{
                  width: '90px',
                  fontSize: '10px',
                  fontFamily: "'JetBrains Mono', monospace",
                  fontWeight: 600,
                  color: '#94a3b8',
                  textAlign: 'right',
                  flexShrink: 0
                }}>
                  {entry.name}
                </span>

                {/* Bar container */}
                <div style={{
                  flex: 1,
                  height: '10px',
                  background: 'rgba(255,255,255,0.03)',
                  borderRadius: '5px',
                  overflow: 'hidden',
                  position: 'relative'
                }}>
                  <div style={{
                    width: `${barWidth}%`,
                    height: '100%',
                    background: `linear-gradient(90deg, ${color}cc, ${color})`,
                    borderRadius: '5px',
                    boxShadow: `0 0 12px ${color}40`,
                    transition: 'width 0.6s cubic-bezier(0.16, 1, 0.3, 1)',
                    position: 'relative'
                  }}>
                    {/* Shine effect */}
                    <div style={{
                      position: 'absolute',
                      top: 0,
                      left: 0,
                      right: 0,
                      height: '50%',
                      background: 'linear-gradient(180deg, rgba(255,255,255,0.15), transparent)',
                      borderRadius: '5px 5px 0 0'
                    }} />
                  </div>
                </div>

                {/* Count */}
                <span style={{
                  width: '50px',
                  fontSize: '11px',
                  fontFamily: "'JetBrains Mono', monospace",
                  fontWeight: 700,
                  color: color,
                  textAlign: 'right',
                  flexShrink: 0,
                  textShadow: `0 0 8px ${color}40`
                }}>
                  {entry.count}
                </span>
              </div>
            );
          })}
        </div>
      ) : (
        <div style={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          alignItems: 'center',
          gap: '12px',
          padding: '30px'
        }}>
          <div style={{
            padding: '14px',
            background: 'rgba(0, 230, 118, 0.04)',
            border: '1px solid rgba(0, 230, 118, 0.08)',
            borderRadius: '50%'
          }}>
            <ShieldCheck size={28} color="rgba(0, 230, 118, 0.3)" />
          </div>
          <span style={{
            fontSize: '9px',
            fontFamily: "'JetBrains Mono', monospace",
            fontWeight: 600,
            color: '#475569',
            letterSpacing: '1.5px',
            textTransform: 'uppercase',
            textAlign: 'center'
          }}>
            ALL SYSTEMS NOMINAL
          </span>
        </div>
      )}

      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        paddingTop: '12px',
        borderTop: '1px solid rgba(255,255,255,0.04)',
        fontSize: '10px',
        fontFamily: "'JetBrains Mono', monospace"
      }}>
        <span style={{ color: '#475569', textTransform: 'uppercase' }}>Total Isolated:</span>
        <span style={{ color: '#00f2fe', fontWeight: 700 }}>{totalAnomalies}</span>
      </div>
    </div>
  );
}
