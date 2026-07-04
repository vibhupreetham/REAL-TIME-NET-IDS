import React, { useState, useEffect, useRef } from 'react';
import { 
  ResponsiveContainer, 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  BarChart, 
  Bar, 
  Cell 
} from 'recharts';
import { 
  Activity, 
  ShieldAlert, 
  ShieldCheck, 
  Terminal, 
  Server, 
  Clock, 
  RefreshCw, 
  Layers, 
  ArrowUpRight, 
  Wifi, 
  WifiOff, 
  TrendingUp, 
  Database,
  Lock,
  Eye,
  AlertTriangle
} from 'lucide-react';

function App() {
  // Connection state
  const [wsConnected, setWsConnected] = useState(false);

  // Stats states
  const [stats, setStats] = useState({
    status: "loading",
    live_mode: false,
    interface: "Simulation",
    uptime_seconds: 0,
    flows_processed: 0,
    anomalies_detected: 0,
    active_sessions: 0
  });

  // Alert logger list
  const [alerts, setAlerts] = useState([]);
  
  // Retrain button status
  const [isRetraining, setIsRetraining] = useState(false);
  const [trainStatusText, setTrainStatusText] = useState("");

  // Live Chart stats tracking (15-second slide window)
  const [chartData, setChartData] = useState(
    Array.from({ length: 15 }, (_, i) => ({
      time: `-${15 - i}s`,
      flows: 0,
      anomalies: 0
    }))
  );

  const currentSecondStats = useRef({ flows: 0, anomalies: 0 });
  const wsRef = useRef(null);

  // Uptime formatting utility
  const formatUptime = (seconds) => {
    const hrs = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = Math.floor(seconds % 60);
    return `${hrs > 0 ? hrs + 'h ' : ''}${mins > 0 ? mins + 'm ' : ''}${secs}s`;
  };

  // Fetch initial telemetry history
  useEffect(() => {
    const fetchHistory = async () => {
      try {
        const response = await fetch('http://localhost:8000/api/history');
        if (response.ok) {
          const data = await response.json();
          setAlerts(data);
        }
      } catch (err) {
        console.error("Could not fetch alerts history on load:", err);
      }
    };
    fetchHistory();
  }, []);

  // Poll server status endpoints to sync counts and sessions
  useEffect(() => {
    const fetchStatus = async () => {
      try {
        const response = await fetch('http://localhost:8000/api/status');
        if (response.ok) {
          const data = await response.json();
          setStats(data);
        }
      } catch (err) {
        console.error("Status check failed:", err);
      }
    };

    fetchStatus();
    const interval = setInterval(fetchStatus, 4000);
    return () => clearInterval(interval);
  }, []);

  // Slide-graph 1-second interval update tick
  useEffect(() => {
    const tick = setInterval(() => {
      const now = new Date();
      const timeStr = now.toLocaleTimeString([], { hour12: false });
      
      setChartData(prev => {
        const nextData = [
          ...prev.slice(1),
          {
            time: timeStr,
            flows: currentSecondStats.current.flows,
            anomalies: currentSecondStats.current.anomalies
          }
        ];
        currentSecondStats.current = { flows: 0, anomalies: 0 };
        return nextData;
      });
    }, 1000);

    return () => clearInterval(tick);
  }, []);

  // WebSocket Live Connection Engine (Loop-free, single mount hook)
  useEffect(() => {
    let reconnectTimer = null;
    let attempt = 0;

    const connectWS = () => {
      const wsUrl = 'ws://localhost:8000/ws';
      console.log(`Connecting WebSocket to ${wsUrl}...`);
      const socket = new WebSocket(wsUrl);
      wsRef.current = socket;

      socket.onopen = () => {
        console.log("WebSocket connected successfully.");
        setWsConnected(true);
        attempt = 0; // reset local retry counter on success
      };

      socket.onmessage = (event) => {
        try {
          const message = JSON.parse(event.data);
          const alert = message.data || message;
          
          currentSecondStats.current.flows += 1;
          const prediction = alert.prediction || alert.classification || "BENIGN";
          const isAnomaly = prediction !== "BENIGN";
          if (isAnomaly) {
            currentSecondStats.current.anomalies += 1;
          }

          setAlerts(prev => [alert, ...prev.slice(0, 29)]);

          setStats(prev => ({
            ...prev,
            flows_processed: prev.flows_processed + 1,
            anomalies_detected: isAnomaly ? prev.anomalies_detected + 1 : prev.anomalies_detected
          }));

        } catch (e) {
          console.error("Error parsing websocket message payload:", e);
        }
      };

      socket.onclose = () => {
        console.log("WebSocket connection closed.");
        setWsConnected(false);
        const nextDelay = Math.min(10000, Math.pow(2, attempt) * 1000);
        attempt += 1;
        reconnectTimer = setTimeout(connectWS, nextDelay);
      };

      socket.onerror = (err) => {
        console.error("WebSocket encountered an error:", err);
      };
    };

    connectWS();
    return () => {
      if (wsRef.current) {
        wsRef.current.onclose = null; // prevent connection retries during unmount
        wsRef.current.close();
      }
      if (reconnectTimer) clearTimeout(reconnectTimer);
    };
  }, []);

  // Request model retraining
  const handleRetrain = async () => {
    setIsRetraining(true);
    setTrainStatusText("Retraining & hot-reloading models on full 2.83M rows...");
    try {
      const response = await fetch('http://localhost:8000/api/train', { method: 'POST' });
      if (response.ok) {
        setTrainStatusText("Models retrained and reloaded successfully!");
      } else {
        setTrainStatusText("Retraining failed. Check backend logs.");
      }
    } catch (err) {
      console.error(err);
      setTrainStatusText("Error contacting retraining API.");
    } finally {
      setTimeout(() => {
        setIsRetraining(false);
        setTrainStatusText("");
      }, 3500);
    }
  };

  // Compile active threats distribution counts from cached logs
  const getDistributionData = () => {
    const distribution = { "DoS": 0, "Portscan": 0, "Brute Force": 0 };
    alerts.forEach(item => {
      const prediction = item.prediction || item.classification || "BENIGN";
      if (prediction !== "BENIGN") {
        distribution[prediction] = (distribution[prediction] || 0) + 1;
      }
    });
    return Object.keys(distribution).map(key => ({
      name: key,
      count: distribution[key]
    }));
  };

  const threatData = getDistributionData();
  const activeThreatsTotal = threatData.reduce((sum, item) => sum + item.count, 0);

  const getThreatColor = (threat) => {
    if (threat === "DoS") return "var(--severity-high)";
    if (threat === "Portscan") return "var(--severity-medium)";
    if (threat === "Brute Force") return "var(--severity-low)";
    return "var(--severity-benign)";
  };

  return (
    <div className="flex flex-col min-h-screen text-slate-200 p-4 lg:p-8 max-w-[1600px] mx-auto w-full">
      {/* HEADER SECTION */}
      <header className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 mb-8 pb-5 border-b border-white/5">
        <div>
          <div className="flex items-center gap-3">
            <div className="p-2 bg-[#00f2fe]/10 border border-[#00f2fe]/20 rounded-xl shadow-[0_0_15px_rgba(0,242,254,0.15)]">
              <Layers className="h-7 w-7 text-[#00f2fe]" />
            </div>
            <div>
              <h1 className="text-2xl lg:text-3xl font-extrabold tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-white via-slate-100 to-slate-400 font-display">
                NETGUARD <span className="text-[#00f2fe] font-medium tracking-normal">CONSOLE</span>
              </h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Intrusion Detection System • Live Packet Capture & Multi-Stage ML Core
              </p>
            </div>
          </div>
        </div>

        {/* CONTROLS */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2.5 bg-black/40 border border-white/5 rounded-xl px-4 py-2 text-[11px] shadow-inner">
            <span className={`pulse-status ${!wsConnected ? 'disconnected' : ''}`}></span>
            <span className="font-semibold tracking-wider text-slate-300 uppercase font-mono">
              {wsConnected ? 'CAPTURE_ONLINE' : 'LINK_DISCONNECTED'}
            </span>
          </div>

          <button
            onClick={handleRetrain}
            disabled={isRetraining}
            className="btn-cyber flex items-center gap-2 px-5 py-2.5 text-xs font-semibold rounded-lg"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isRetraining ? 'animate-spin' : ''}`} />
            {isRetraining ? 'RETRAINING SYSTEM...' : 'RETRAIN PIPELINE'}
          </button>
        </div>
      </header>

      {/* TOAST NOTIFICATION */}
      {trainStatusText && (
        <div className="fixed bottom-6 right-6 cyber-card px-6 py-4 border-l-4 border-[#00f2fe] flex items-center gap-3 animate-bounce z-50 shadow-2xl">
          <Database className="h-5 w-5 text-[#00f2fe] animate-pulse" />
          <span className="text-xs font-medium text-slate-300 font-mono">{trainStatusText}</span>
        </div>
      )}

      {/* METRICS METERS MATRIX */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5 mb-8">
        {/* METER 1: INGESTION */}
        <div className="cyber-card p-5 flex flex-col justify-between h-[130px]">
          <div className="flex justify-between items-start">
            <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono">FLOWS_INGESTED</span>
            <span className="p-1 bg-[#4facfe]/10 border border-[#4facfe]/20 rounded text-[#4facfe]">
              <Activity className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2">
            <h2 className="text-3xl font-extrabold text-slate-50 font-display tracking-tight leading-none">
              {stats.flows_processed.toLocaleString()}
            </h2>
            <div className="flex items-center gap-1.5 text-[10px] text-slate-500 mt-2">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-ping"></span>
              <span>Analyzing live network frames</span>
            </div>
          </div>
        </div>

        {/* METER 2: THREATS */}
        <div className="cyber-card p-5 flex flex-col justify-between h-[130px]">
          <div className="flex justify-between items-start">
            <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono">ISOLATED_THREATS</span>
            <span className="p-1 bg-[#ff1744]/10 border border-[#ff1744]/20 rounded text-[#ff1744]">
              <ShieldAlert className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2">
            <h2 className={`text-3xl font-extrabold font-display tracking-tight leading-none ${stats.anomalies_detected > 0 ? 'text-[#ff1744] glow-text-red' : 'text-slate-200'}`}>
              {stats.anomalies_detected.toLocaleString()}
            </h2>
            <div className="text-[10px] text-slate-500 mt-2 font-mono">
              Rate: {stats.flows_processed > 0 
                ? `${((stats.anomalies_detected / stats.flows_processed) * 100).toFixed(3)}%` 
                : '0.00%'}
            </div>
          </div>
        </div>

        {/* METER 3: UPTIME */}
        <div className="cyber-card p-5 flex flex-col justify-between h-[130px]">
          <div className="flex justify-between items-start">
            <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono">NODE_UPTIME</span>
            <span className="p-1 bg-indigo-400/10 border border-indigo-400/20 rounded text-indigo-400">
              <Clock className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2">
            <h2 className="text-3xl font-extrabold text-slate-50 font-display tracking-tight leading-none font-mono">
              {formatUptime(stats.uptime_seconds)}
            </h2>
            <div className="text-[10px] text-slate-500 mt-2 font-mono">
              Status: ACTIVE
            </div>
          </div>
        </div>

        {/* METER 4: HARDWARE INTERFACE */}
        <div className="cyber-card p-5 flex flex-col justify-between h-[130px]">
          <div className="flex justify-between items-start">
            <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest font-mono">MONITOR_TARGET</span>
            <span className="p-1 bg-[#00f2fe]/10 border border-[#00f2fe]/20 rounded text-[#00f2fe]">
              <Server className="h-4 w-4" />
            </span>
          </div>
          <div className="mt-2">
            <h2 className="text-2xl font-extrabold text-slate-100 font-display truncate leading-none">
              {stats.interface}
            </h2>
            <div className="text-[10px] text-slate-500 mt-2 font-mono truncate">
              {stats.live_mode ? "Physical Sniff Interface" : "Mock Traffic Generator"}
            </div>
          </div>
        </div>
      </section>

      {/* GRAPH VISUALIZATIONS SECTION */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">
        {/* CHART 1: INGESTION THROUGHPUT */}
        <div className="cyber-card p-5 lg:col-span-2 flex flex-col">
          <div className="flex justify-between items-center mb-6">
            <div>
              <h3 className="text-sm font-bold text-slate-100 font-display">Real-Time Ingestion Throughput</h3>
              <p className="text-[11px] text-slate-400 mt-0.5">Flow packets/sec and ML threat lines plotted dynamically</p>
            </div>
            <div className="flex items-center gap-4 text-[10px] font-mono font-semibold text-slate-400">
              <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-[#4facfe] shadow-[0_0_8px_#4facfe]"></span> PACKETS_SEC</span>
              <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-[#ff1744] shadow-[0_0_8px_#ff1744]"></span> ALERTS_SEC</span>
            </div>
          </div>

          <div className="h-[250px] w-full mt-auto">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={chartData} margin={{ top: 10, right: 10, left: -25, bottom: 0 }}>
                <defs>
                  <linearGradient id="colorFlows" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#4facfe" stopOpacity={0.15}/>
                    <stop offset="95%" stopColor="#4facfe" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ff1744" stopOpacity={0.15}/>
                    <stop offset="95%" stopColor="#ff1744" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="2 4" stroke="rgba(255,255,255,0.02)" />
                <XAxis dataKey="time" stroke="#334155" fontSize={9} tickLine={false} fontClassName="font-mono" />
                <YAxis stroke="#334155" fontSize={9} tickLine={false} fontClassName="font-mono" />
                <Tooltip 
                  contentStyle={{ backgroundColor: 'rgba(5, 7, 14, 0.95)', border: '1px solid rgba(255,255,255,0.06)', borderRadius: '12px', boxShadow: '0 10px 30px rgba(0,0,0,0.5)' }}
                  labelStyle={{ color: '#64748b', fontSize: '10px', fontWeight: 'bold', fontFamily: 'monospace' }}
                  itemStyle={{ fontSize: '11px', padding: '2px 0' }}
                />
                <Area type="monotone" dataKey="flows" stroke="#4facfe" strokeWidth={2} fillOpacity={1} fill="url(#colorFlows)" name="Live Flows" />
                <Area type="monotone" dataKey="anomalies" stroke="#ff1744" strokeWidth={2} fillOpacity={1} fill="url(#colorThreats)" name="Threats" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* CHART 2: THREAT DISTRIBUTION */}
        <div className="cyber-card p-5 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-100 font-display">Threat Taxonomy Classifier</h3>
            <p className="text-[11px] text-slate-400 mt-0.5">ML multi-class categorization of isolated alerts</p>
          </div>

          {activeThreatsTotal > 0 ? (
            <div className="h-[180px] w-full my-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatData} layout="vertical" margin={{ top: 0, right: 10, left: -10, bottom: 0 }}>
                  <XAxis type="number" stroke="#334155" fontSize={9} tickLine={false} hide />
                  <YAxis dataKey="name" type="category" stroke="#94a3b8" fontSize={10} axisLine={false} tickLine={false} width={80} fontClassName="font-mono" />
                  <Tooltip 
                    cursor={{ fill: 'rgba(255,255,255,0.01)' }}
                    contentStyle={{ backgroundColor: 'rgba(5, 7, 14, 0.95)', border: '1px solid rgba(255,255,255,0.06)', borderRadius: '12px' }}
                  />
                  <Bar dataKey="count" radius={6} barSize={10}>
                    {threatData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={getThreatColor(entry.name)} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="flex-1 flex flex-col justify-center items-center gap-3 p-6 text-slate-500">
              <div className="p-3 bg-emerald-500/5 border border-emerald-500/10 rounded-full">
                <ShieldCheck className="h-8 w-8 text-[#00e676]/30" />
              </div>
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 text-center">SYSTEM_SECURE_NOMINAL</span>
            </div>
          )}

          <div className="flex justify-between items-center text-xs pt-3 border-t border-white/5 font-mono">
            <span className="text-slate-400 uppercase text-[10px]">Threat_Count_Cache:</span>
            <span className="font-bold text-[#00f2fe]">{stats.anomalies_detected}</span>
          </div>
        </div>
      </section>

      {/* ALERT LOGGER TERMINAL SECTION */}
      <section className="cyber-card p-5 flex-1 flex flex-col min-h-[400px]">
        <div className="flex justify-between items-center mb-4 pb-4 border-b border-white/5">
          <div className="flex items-center gap-2.5">
            <div className="p-1.5 bg-[#00f2fe]/10 border border-[#00f2fe]/20 rounded-lg text-[#00f2fe]">
              <Terminal className="h-4 w-4" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100 font-display">Security Threat Incident Logger</h3>
              <p className="text-[11px] text-slate-400 mt-0.5">Raw pipeline logs mapped directly from the ML decision function</p>
            </div>
          </div>
          <span className="text-[9px] font-mono bg-white/5 border border-white/10 px-2 py-0.5 rounded text-slate-400">
            BUFFER_QUEUE: {alerts.length} / 100
          </span>
        </div>

        {/* LOG TERMINAL BOX */}
        <div className="flex-1 overflow-x-auto overflow-y-auto max-h-[500px]">
          <table className="w-full text-left border-collapse min-w-[800px] text-xs">
            <thead>
              <tr className="text-[#64748b] border-b border-white/5 uppercase tracking-widest text-[9px] font-bold font-mono">
                <th className="pb-3 pl-4">Timestamp</th>
                <th className="pb-3">Source Socket (IP:Port)</th>
                <th className="pb-3">Direction</th>
                <th className="pb-3">Destination Socket (IP:Port)</th>
                <th className="pb-3">Protocol</th>
                <th className="pb-3">Anomaly Score</th>
                <th className="pb-3">Incident Label</th>
                <th className="pb-3 pr-4 text-right">Console Verification</th>
              </tr>
            </thead>
            <tbody>
              {alerts.length > 0 ? (
                alerts.map((alert, index) => {
                  const prediction = alert.prediction || alert.classification || "BENIGN";
                  const isBenign = prediction === "BENIGN";
                  
                  let severityColor = "text-[#00e676] bg-[#00e676]/5 border-[#00e676]/15";
                  let rowBorderClass = "log-row-benign";
                  
                  if (!isBenign) {
                    if (prediction === "DoS") {
                      severityColor = "text-red-400 bg-red-400/5 border-red-500/15";
                      rowBorderClass = "log-row-high";
                    } else if (prediction === "Portscan") {
                      severityColor = "text-orange-400 bg-orange-400/5 border-orange-500/15";
                      rowBorderClass = "log-row-medium";
                    } else {
                      severityColor = "text-yellow-400 bg-yellow-400/5 border-yellow-500/15";
                      rowBorderClass = "log-row-low";
                    }
                  }
                      
                  return (
                    <tr 
                      key={index} 
                      className={`border-b border-white/5 hover:bg-white/[0.015] transition-all alert-row-animate ${rowBorderClass} ${
                        !isBenign ? "bg-[#ff1744]/[0.015]" : ""
                      }`}
                    >
                      {/* Timestamp */}
                      <td className="py-3.5 pl-4 font-mono text-[11px] text-slate-400">
                        {new Date(alert.timestamp * 1000).toLocaleTimeString([], { hour12: false })}
                      </td>
                      
                      {/* Source */}
                      <td className="py-3.5 font-mono text-[11px] text-slate-200">
                        <span className="text-slate-400">{alert.src_ip}</span>
                        <span className="text-slate-600">:</span>
                        <span className="text-[#00f2fe] font-medium">{alert.src_port}</span>
                      </td>

                      {/* Direction Arrow */}
                      <td className="py-3.5 font-mono text-slate-600 text-center">
                        <ArrowUpRight className={`h-3 w-3 ${isBenign ? 'text-slate-500' : 'text-red-400 animate-pulse'}`} />
                      </td>

                      {/* Destination */}
                      <td className="py-3.5 font-mono text-[11px] text-slate-200">
                        <span className="text-slate-400">{alert.dst_ip}</span>
                        <span className="text-slate-600">:</span>
                        <span className="text-[#4facfe] font-medium">{alert.dst_port}</span>
                      </td>

                      {/* Protocol */}
                      <td className="py-3.5 font-mono text-[10px] text-slate-400">
                        <span className="bg-white/5 border border-white/10 px-1.5 py-0.5 rounded uppercase">
                          {alert.protocol === 6 ? 'TCP' : alert.protocol === 17 ? 'UDP' : `Proto ${alert.protocol}`}
                        </span>
                      </td>

                      {/* Anomaly Score */}
                      <td className="py-3.5 font-mono">
                        <span className={alert.anomaly_score < 0.04 ? 'text-red-400 font-semibold' : 'text-slate-300'}>
                          {typeof alert.anomaly_score === 'number' ? alert.anomaly_score.toFixed(4) : '0.0000'}
                        </span>
                      </td>

                      {/* Prediction Label */}
                      <td className="py-3.5">
                        <span className={`px-2 py-0.5 rounded border text-[9px] font-bold font-mono uppercase ${severityColor}`}>
                          {prediction}
                        </span>
                      </td>

                      {/* Status */}
                      <td className="py-3.5 pr-4 text-right">
                        <span className="flex items-center gap-1.5 justify-end text-[10px] font-mono font-semibold">
                          {isBenign ? (
                            <>
                              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                              <span className="text-emerald-400 tracking-wider">VERIFIED</span>
                            </>
                          ) : (
                            <>
                              <ShieldAlert className="h-3.5 w-3.5 text-red-400 animate-pulse" />
                              <span className="text-red-400 tracking-wider">ALERT</span>
                            </>
                          )}
                        </span>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan="8" className="py-16 text-center text-slate-500 text-xs font-mono">
                    <Activity className="h-8 w-8 text-[#00f2fe]/30 animate-pulse mx-auto mb-3" />
                    <span>SYS_LISTENING_PORT_8000: WAITING FOR LIVE SOCKET INGESTION...</span>
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

export default App;
