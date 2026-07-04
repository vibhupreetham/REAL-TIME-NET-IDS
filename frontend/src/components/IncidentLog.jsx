import React, { useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  ChevronDown,
  ChevronUp,
  Activity,
  Terminal
} from 'lucide-react';

/**
 * Get badge class name for a prediction label.
 */
function getBadgeClass(prediction) {
  if (prediction === 'DoS') return 'badge badge-dos';
  if (prediction === 'Portscan') return 'badge badge-portscan';
  if (prediction === 'Brute Force') return 'badge badge-bruteforce';
  return 'badge badge-benign';
}

/**
 * Get severity row class.
 */
function getSeverityClass(prediction) {
  if (prediction === 'DoS') return 'severity-high';
  if (prediction === 'Portscan') return 'severity-medium';
  if (prediction === 'Brute Force') return 'severity-low';
  return 'severity-benign';
}

/**
 * Mini anomaly score bar visualization.
 */
function ScoreBar({ score }) {
  // Lower scores are more anomalous
  const normalizedWidth = Math.min(Math.max((1 - score) * 100, 0), 100);
  const color = score < 0.04 ? '#ff1744' : score < 0.08 ? '#ff9100' : '#00e676';

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
      <div style={{
        width: '50px',
        height: '4px',
        background: 'rgba(255,255,255,0.04)',
        borderRadius: '2px',
        overflow: 'hidden'
      }}>
        <div style={{
          width: `${normalizedWidth}%`,
          height: '100%',
          background: color,
          borderRadius: '2px',
          boxShadow: `0 0 6px ${color}40`,
          transition: 'width 0.3s ease'
        }} />
      </div>
      <span style={{
        fontSize: '10px',
        fontFamily: "'JetBrains Mono', monospace",
        fontWeight: 600,
        color: color
      }}>
        {typeof score === 'number' ? score.toFixed(4) : '—'}
      </span>
    </div>
  );
}

/**
 * Expanded detail pane for an incident row.
 */
function IncidentDetail({ alert }) {
  const features = [
    { label: 'Flow Duration', key: 'duration' },
    { label: 'Fwd Packets', key: 'fwd_packets' },
    { label: 'Bwd Packets', key: 'bwd_packets' },
    { label: 'Fwd Bytes', key: 'fwd_bytes' },
    { label: 'Bwd Bytes', key: 'bwd_bytes' },
  ];

  const prediction = alert.prediction || alert.classification || 'BENIGN';

  return (
    <div className="incident-detail-inner">
      <div className="incident-detail-section">
        <h4>Flow Metadata</h4>
        <div className="incident-detail-grid">
          <div className="incident-detail-item">
            <span>Source</span>
            <span>{alert.src_ip}:{alert.src_port}</span>
          </div>
          <div className="incident-detail-item">
            <span>Destination</span>
            <span>{alert.dst_ip}:{alert.dst_port}</span>
          </div>
          <div className="incident-detail-item">
            <span>Protocol</span>
            <span>{alert.protocol}</span>
          </div>
          <div className="incident-detail-item">
            <span>Classification</span>
            <span style={{ color: prediction !== 'BENIGN' ? '#ff1744' : '#00e676' }}>{prediction}</span>
          </div>
        </div>
      </div>

      <div className="incident-detail-section">
        <h4>Feature Vector</h4>
        <div className="incident-detail-grid">
          {features.map(f => (
            <div key={f.key} className="incident-detail-item">
              <span>{f.label}</span>
              <span>
                {typeof alert[f.key] === 'number'
                  ? alert[f.key] > 1000
                    ? `${(alert[f.key] / 1000).toFixed(1)}K`
                    : alert[f.key].toFixed(1)
                  : '—'
                }
              </span>
            </div>
          ))}
        </div>
      </div>

      <div className="incident-detail-section" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center' }}>
        <h4>Anomaly Score</h4>
        <div style={{
          width: '60px',
          height: '60px',
          borderRadius: '50%',
          background: `conic-gradient(${
            (alert.anomaly_score || 0) < 0.04 ? '#ff1744' : '#00e676'
          } ${(1 - (alert.anomaly_score || 0.5)) * 360}deg, rgba(255,255,255,0.04) 0deg)`,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center'
        }}>
          <div style={{
            width: '48px',
            height: '48px',
            borderRadius: '50%',
            background: '#080b14',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: '10px',
            fontFamily: "'JetBrains Mono', monospace",
            fontWeight: 700,
            color: (alert.anomaly_score || 0) < 0.04 ? '#ff1744' : '#00e676'
          }}>
            {typeof alert.anomaly_score === 'number' ? alert.anomaly_score.toFixed(3) : '—'}
          </div>
        </div>
      </div>
    </div>
  );
}

/**
 * Premium incident log table with expandable rows.
 */
export default function IncidentLog({ alerts = [] }) {
  const [expandedIndex, setExpandedIndex] = useState(null);

  const toggleRow = (index) => {
    setExpandedIndex(prev => prev === index ? null : index);
  };

  return (
    <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column' }}>
      {/* Header */}
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        padding: '18px 20px',
        borderBottom: '1px solid rgba(255,255,255,0.04)'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <div style={{
            padding: '6px',
            background: 'rgba(0, 242, 254, 0.08)',
            border: '1px solid rgba(0, 242, 254, 0.15)',
            borderRadius: '10px'
          }}>
            <Terminal size={16} color="#00f2fe" />
          </div>
          <div>
            <h3 style={{
              fontFamily: "'Outfit', sans-serif",
              fontSize: '14px',
              fontWeight: 700,
              color: '#f0f2f8',
              letterSpacing: '-0.3px'
            }}>
              Security Incident Logger
            </h3>
            <p style={{ fontSize: '11px', color: '#475569', marginTop: '1px' }}>
              Live pipeline decisions • Click rows to inspect
            </p>
          </div>
        </div>
        <span style={{
          fontSize: '9px',
          fontFamily: "'JetBrains Mono', monospace",
          fontWeight: 600,
          background: 'rgba(255,255,255,0.03)',
          border: '1px solid rgba(255,255,255,0.06)',
          padding: '3px 8px',
          borderRadius: '6px',
          color: '#475569',
          letterSpacing: '0.5px'
        }}>
          BUFFER: {alerts.length}/50
        </span>
      </div>

      {/* Table */}
      <div style={{ flex: 1, overflowX: 'auto', overflowY: 'auto', maxHeight: '500px' }}>
        <table className="incident-table" style={{ minWidth: '850px' }}>
          <thead>
            <tr>
              <th style={{ width: '30px' }}></th>
              <th>Time</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Protocol</th>
              <th>Score</th>
              <th>Classification</th>
              <th style={{ textAlign: 'right' }}>Status</th>
            </tr>
          </thead>
          <tbody>
            {alerts.length > 0 ? (
              alerts.map((alert, index) => {
                const prediction = alert.prediction || alert.classification || 'BENIGN';
                const isBenign = prediction === 'BENIGN';
                const isExpanded = expandedIndex === index;

                return (
                  <React.Fragment key={index}>
                    <tr
                      className={`incident-row ${getSeverityClass(prediction)} alert-row-animate`}
                      onClick={() => toggleRow(index)}
                      style={{ cursor: 'pointer' }}
                    >
                      {/* Expand chevron */}
                      <td style={{ width: '30px', textAlign: 'center', padding: '10px 6px' }}>
                        {isExpanded
                          ? <ChevronUp size={12} color="#475569" />
                          : <ChevronDown size={12} color="#334155" />
                        }
                      </td>

                      {/* Timestamp */}
                      <td style={{ color: '#64748b', fontSize: '10px' }}>
                        {new Date(alert.timestamp * 1000).toLocaleTimeString([], { hour12: false })}
                      </td>

                      {/* Source */}
                      <td>
                        <span style={{ color: '#94a3b8' }}>{alert.src_ip}</span>
                        <span style={{ color: '#334155' }}>:</span>
                        <span style={{ color: '#00f2fe' }}>{alert.src_port}</span>
                      </td>

                      {/* Destination */}
                      <td>
                        <span style={{ color: '#94a3b8' }}>{alert.dst_ip}</span>
                        <span style={{ color: '#334155' }}>:</span>
                        <span style={{ color: '#4facfe' }}>{alert.dst_port}</span>
                      </td>

                      {/* Protocol */}
                      <td>
                        <span className="badge badge-protocol">
                          {alert.protocol === 6 ? 'TCP' : alert.protocol === 17 ? 'UDP' : alert.protocol || '—'}
                        </span>
                      </td>

                      {/* Score */}
                      <td>
                        <ScoreBar score={alert.anomaly_score} />
                      </td>

                      {/* Classification badge */}
                      <td>
                        <span className={getBadgeClass(prediction)}>
                          {prediction}
                        </span>
                      </td>

                      {/* Status */}
                      <td style={{ textAlign: 'right' }}>
                        <span style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: '5px',
                          fontSize: '9px',
                          fontFamily: "'JetBrains Mono', monospace",
                          fontWeight: 700,
                          letterSpacing: '0.5px'
                        }}>
                          {isBenign ? (
                            <>
                              <ShieldCheck size={13} color="#00e676" />
                              <span style={{ color: '#00e676' }}>CLEAR</span>
                            </>
                          ) : (
                            <>
                              <ShieldAlert size={13} color="#ff1744" style={{ animation: 'orb-breathe 1.5s ease-in-out infinite' }} />
                              <span style={{ color: '#ff1744' }}>ALERT</span>
                            </>
                          )}
                        </span>
                      </td>
                    </tr>

                    {/* Expanded detail row */}
                    {isExpanded && (
                      <tr>
                        <td colSpan="8" style={{ padding: 0 }}>
                          <div className="incident-detail">
                            <IncidentDetail alert={alert} />
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            ) : (
              <tr>
                <td colSpan="8" style={{
                  padding: '60px 20px',
                  textAlign: 'center'
                }}>
                  <Activity
                    size={32}
                    color="rgba(0, 242, 254, 0.2)"
                    style={{ margin: '0 auto 12px', display: 'block', animation: 'orb-breathe 2s ease-in-out infinite' }}
                  />
                  <span style={{
                    fontSize: '10px',
                    fontFamily: "'JetBrains Mono', monospace",
                    fontWeight: 600,
                    color: '#334155',
                    letterSpacing: '1px',
                    textTransform: 'uppercase'
                  }}>
                    AWAITING LIVE SOCKET INGESTION...
                  </span>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
