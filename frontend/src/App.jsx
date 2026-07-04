import React, { useState, useCallback } from 'react';
import {
  Activity,
  ShieldAlert,
  Clock,
  Server,
  RefreshCw,
  Database
} from 'lucide-react';

// Hooks
import { useWebSocket } from './hooks/useWebSocket';

// Components
import ParticleBackground from './components/ParticleBackground';
import Sidebar from './components/Sidebar';
import ConnectionOrb from './components/ConnectionOrb';
import StatCard from './components/StatCard';
import ThreatGauge from './components/ThreatGauge';
import WorldMap from './components/WorldMap';
import ThroughputChart from './components/ThroughputChart';
import ThreatDistribution from './components/ThreatDistribution';
import IncidentLog from './components/IncidentLog';

function App() {
  // Sidebar state
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [activeSection, setActiveSection] = useState('dashboard');

  // Retrain state
  const [isRetraining, setIsRetraining] = useState(false);
  const [toastMessage, setToastMessage] = useState('');

  // WebSocket hook for all live data
  const { connected, alerts, stats, chartData, sparklineData, triggerRetrain } = useWebSocket();

  // Uptime formatter
  const formatUptime = (seconds) => {
    const hrs = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = Math.floor(seconds % 60);
    return `${hrs > 0 ? hrs + 'h ' : ''}${mins > 0 ? mins + 'm ' : ''}${secs}s`;
  };

  // Handle retrain
  const handleRetrain = useCallback(async () => {
    setIsRetraining(true);
    setToastMessage('Retraining & hot-reloading models on full 2.83M rows...');
    try {
      const ok = await triggerRetrain();
      setToastMessage(ok
        ? 'Models retrained and reloaded successfully!'
        : 'Retraining failed. Check backend logs.'
      );
    } catch {
      setToastMessage('Error contacting retraining API.');
    } finally {
      setTimeout(() => {
        setIsRetraining(false);
        setToastMessage('');
      }, 3500);
    }
  }, [triggerRetrain]);

  // Compute anomaly sparkline data from alerts
  const anomalySparkline = (() => {
    const last20 = alerts.slice(0, 20);
    return last20.map(a => {
      const p = a.prediction || a.classification || 'BENIGN';
      return p !== 'BENIGN' ? 1 : 0;
    }).reverse();
  })();

  return (
    <>
      {/* Animated background layers */}
      <ParticleBackground />
      <div className="ambient-glow" />

      <div className="app-layout">
        {/* Sidebar Navigation */}
        <Sidebar
          activeSection={activeSection}
          onNavigate={setActiveSection}
          collapsed={sidebarCollapsed}
          onToggle={() => setSidebarCollapsed(prev => !prev)}
        />

        {/* Main Content */}
        <main className={`main-content ${sidebarCollapsed ? 'sidebar-collapsed' : ''}`}>
          {/* Header Bar */}
          <header style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: '24px',
            paddingBottom: '20px',
            borderBottom: '1px solid rgba(255,255,255,0.04)',
            flexWrap: 'wrap',
            gap: '12px'
          }}>
            <div>
              <h1 style={{
                fontFamily: "'Outfit', sans-serif",
                fontSize: '22px',
                fontWeight: 800,
                letterSpacing: '-0.5px',
                background: 'linear-gradient(to right, #ffffff, #a0b4d0)',
                WebkitBackgroundClip: 'text',
                WebkitTextFillColor: 'transparent'
              }}>
                {activeSection === 'dashboard' && 'Live Dashboard'}
                {activeSection === 'map' && 'Global Threat Map'}
                {activeSection === 'logs' && 'Incident Logs'}
                {activeSection === 'config' && 'Pipeline Configuration'}
              </h1>
              <p style={{ fontSize: '12px', color: '#475569', marginTop: '2px' }}>
                {activeSection === 'dashboard' && 'Real-time network telemetry and threat intelligence'}
                {activeSection === 'map' && 'Visualizing attack surfaces across network topology'}
                {activeSection === 'logs' && 'Raw ML pipeline decisions and flow analysis'}
                {activeSection === 'config' && 'Model parameters and capture engine settings'}
              </p>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
              <ConnectionOrb connected={connected} />
              <button
                onClick={handleRetrain}
                disabled={isRetraining}
                className="btn-cyber"
                style={{ display: 'flex', alignItems: 'center', gap: '6px', padding: '10px 18px' }}
              >
                <RefreshCw size={13} style={isRetraining ? { animation: 'orb-breathe 1s linear infinite' } : {}} />
                {isRetraining ? 'RETRAINING...' : 'RETRAIN PIPELINE'}
              </button>
            </div>
          </header>

          {/* DASHBOARD VIEW */}
          {activeSection === 'dashboard' && (
            <>
              {/* Stats Grid */}
              <div className="grid-stats fade-in-up">
                <StatCard
                  label="FLOWS INGESTED"
                  value={stats.flows_processed}
                  subtitle={
                    <><span style={{ width: 5, height: 5, borderRadius: '50%', background: '#00e676', display: 'inline-block', animation: 'orb-breathe 2s ease-in-out infinite' }} /> Analyzing live frames</>
                  }
                  icon={<Activity size={16} color="#4facfe" />}
                  accentColor="#4facfe"
                  sparklineData={sparklineData}
                />
                <StatCard
                  label="THREATS ISOLATED"
                  value={stats.anomalies_detected}
                  subtitle={`Rate: ${stats.flows_processed > 0 ? ((stats.anomalies_detected / stats.flows_processed) * 100).toFixed(3) : '0.000'}%`}
                  icon={<ShieldAlert size={16} color="#ff1744" />}
                  accentColor="#ff1744"
                  sparklineData={anomalySparkline}
                />
                <StatCard
                  label="NODE UPTIME"
                  value={stats.uptime_seconds}
                  displayValue={formatUptime(stats.uptime_seconds)}
                  subtitle="Status: ACTIVE"
                  icon={<Clock size={16} color="#9b51e0" />}
                  accentColor="#9b51e0"
                />
                <StatCard
                  label="CAPTURE MODE"
                  value={0}
                  displayValue={stats.interface || 'Simulation'}
                  subtitle={stats.live_mode ? 'Physical Sniff Interface' : 'Mock Traffic Generator'}
                  icon={<Server size={16} color="#00f2fe" />}
                  accentColor="#00f2fe"
                />
              </div>

              {/* Charts Row */}
              <div className="grid-charts fade-in-up" style={{ animationDelay: '0.1s' }}>
                <ThroughputChart data={chartData} />
                <ThreatDistribution alerts={alerts} totalAnomalies={stats.anomalies_detected} />
              </div>

              {/* Map & Gauge Row */}
              <div className="grid-map-gauge fade-in-up" style={{ animationDelay: '0.2s' }}>
                <div className="cyber-card">
                  <div style={{ padding: '18px 20px 0' }}>
                    <h3 style={{
                      fontFamily: "'Outfit', sans-serif",
                      fontSize: '14px',
                      fontWeight: 700,
                      color: '#f0f2f8',
                      letterSpacing: '-0.3px'
                    }}>
                      Network Attack Surface
                    </h3>
                    <p style={{ fontSize: '11px', color: '#475569', marginTop: '2px' }}>
                      Geo-approximated flow origins and destinations
                    </p>
                  </div>
                  <WorldMap alerts={alerts} />
                </div>
                <div className="cyber-card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <ThreatGauge
                    threats={stats.anomalies_detected}
                    total={stats.flows_processed}
                  />
                </div>
              </div>

              {/* Incident Log */}
              <div className="fade-in-up" style={{ marginTop: '16px', animationDelay: '0.3s' }}>
                <IncidentLog alerts={alerts} />
              </div>
            </>
          )}

          {/* MAP VIEW */}
          {activeSection === 'map' && (
            <div className="fade-in-up">
              <div className="cyber-card" style={{ padding: '24px' }}>
                <h3 style={{
                  fontFamily: "'Outfit', sans-serif",
                  fontSize: '16px',
                  fontWeight: 700,
                  color: '#f0f2f8',
                  marginBottom: '4px'
                }}>
                  Global Network Attack Surface
                </h3>
                <p style={{ fontSize: '12px', color: '#475569', marginBottom: '16px' }}>
                  Live visualization of traffic flow origins and attack destinations
                </p>
                <WorldMap alerts={alerts} />
              </div>

              <div className="grid-stats" style={{ marginTop: '16px' }}>
                <StatCard
                  label="ACTIVE FLOWS"
                  value={alerts.length}
                  subtitle="Visible on map"
                  icon={<Activity size={16} color="#4facfe" />}
                  accentColor="#4facfe"
                />
                <StatCard
                  label="ATTACK VECTORS"
                  value={alerts.filter(a => (a.prediction || a.classification) !== 'BENIGN').length}
                  subtitle="Active threats"
                  icon={<ShieldAlert size={16} color="#ff1744" />}
                  accentColor="#ff1744"
                />
                <StatCard
                  label="UNIQUE SOURCES"
                  value={new Set(alerts.map(a => a.src_ip)).size}
                  subtitle="Distinct source IPs"
                  icon={<Server size={16} color="#00f2fe" />}
                  accentColor="#00f2fe"
                />
                <StatCard
                  label="UNIQUE TARGETS"
                  value={new Set(alerts.map(a => a.dst_ip)).size}
                  subtitle="Distinct destination IPs"
                  icon={<Database size={16} color="#9b51e0" />}
                  accentColor="#9b51e0"
                />
              </div>
            </div>
          )}

          {/* LOGS VIEW */}
          {activeSection === 'logs' && (
            <div className="fade-in-up">
              <IncidentLog alerts={alerts} />
            </div>
          )}

          {/* CONFIG VIEW */}
          {activeSection === 'config' && (
            <div className="fade-in-up">
              <div className="cyber-card" style={{ padding: '24px' }}>
                <h3 style={{
                  fontFamily: "'Outfit', sans-serif",
                  fontSize: '16px',
                  fontWeight: 700,
                  color: '#f0f2f8',
                  marginBottom: '16px'
                }}>
                  Pipeline Configuration
                </h3>

                <div style={{
                  display: 'grid',
                  gridTemplateColumns: '1fr 1fr',
                  gap: '16px'
                }}>
                  {[
                    { label: 'Stage 1 Model', value: 'IsolationForest' },
                    { label: 'Stage 2 Model', value: 'XGBoost (Gradient Boosted Trees)' },
                    { label: 'Anomaly Threshold', value: '0.08 (Safety Buffer)' },
                    { label: 'Feature Schema', value: '78-Feature CIC-IDS2017' },
                    { label: 'Scaler', value: 'RobustScaler (Fitted on Train Split)' },
                    { label: 'Training Split', value: '80% Train / 20% Holdout' },
                    { label: 'Dataset Scale', value: '2,827,876 Rows' },
                    { label: 'Batch Inference', value: 'Vectorized (~3µs/flow)' },
                    { label: 'Capture Engine', value: stats.live_mode ? 'Scapy/NFStream' : 'Simulation' },
                    { label: 'WebSocket Clients', value: `${stats.active_sessions} Connected` },
                  ].map(item => (
                    <div
                      key={item.label}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        padding: '12px 16px',
                        background: 'rgba(255,255,255,0.015)',
                        border: '1px solid rgba(255,255,255,0.04)',
                        borderRadius: '10px'
                      }}
                    >
                      <span style={{
                        fontSize: '11px',
                        fontFamily: "'JetBrains Mono', monospace",
                        color: '#64748b',
                        fontWeight: 500
                      }}>
                        {item.label}
                      </span>
                      <span style={{
                        fontSize: '11px',
                        fontFamily: "'JetBrains Mono', monospace",
                        color: '#00f2fe',
                        fontWeight: 700
                      }}>
                        {item.value}
                      </span>
                    </div>
                  ))}
                </div>

                <div style={{ marginTop: '20px', paddingTop: '16px', borderTop: '1px solid rgba(255,255,255,0.04)' }}>
                  <button
                    onClick={handleRetrain}
                    disabled={isRetraining}
                    className="btn-cyber"
                    style={{ display: 'flex', alignItems: 'center', gap: '8px', padding: '12px 24px' }}
                  >
                    <RefreshCw size={14} style={isRetraining ? { animation: 'orb-breathe 1s linear infinite' } : {}} />
                    {isRetraining ? 'RETRAINING IN PROGRESS...' : 'RETRAIN & HOT-RELOAD PIPELINE'}
                  </button>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>

      {/* Toast Notifications */}
      {toastMessage && (
        <div className="toast-container">
          <div className="toast">
            <Database size={16} color="#00f2fe" style={{ flexShrink: 0, animation: 'orb-breathe 1.5s ease-in-out infinite' }} />
            <span className="toast-text">{toastMessage}</span>
            <div className="toast-progress" />
          </div>
        </div>
      )}
    </>
  );
}

export default App;
