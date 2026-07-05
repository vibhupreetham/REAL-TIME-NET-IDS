import { useState, useEffect, useRef, useCallback } from 'react';

const getDefaults = () => {
  if (typeof window === 'undefined') {
    return {
      apiBase: 'http://localhost:8000',
      wsUrl: 'ws://localhost:8000/ws'
    };
  }
  const { protocol, hostname, port } = window.location;
  // If running on Vite dev server (any port like 5173, 5174, etc.), fallback to port 8000 for backend
  const isDevServer = port && parseInt(port) >= 5173 && parseInt(port) <= 5180;
  const backendPort = isDevServer ? '8000' : port;
  const portStr = backendPort ? `:${backendPort}` : '';
  
  return {
    apiBase: `${protocol}//${hostname}${portStr}`,
    wsUrl: `${protocol === 'https:' ? 'wss:' : 'ws:'}//${hostname}${portStr}/ws`
  };
};

export function useWebSocket(
  wsUrl = getDefaults().wsUrl,
  apiBase = getDefaults().apiBase
) {
  const [connected, setConnected] = useState(false);
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({
    status: 'loading',
    live_mode: false,
    interface: 'Simulation',
    uptime_seconds: 0,
    flows_processed: 0,
    anomalies_detected: 0,
    active_sessions: 0
  });

  const CHART_WINDOW = 20;
  const [chartData, setChartData] = useState(
    Array.from({ length: CHART_WINDOW }, (_, i) => ({
      time: '',
      flows: 0,
      anomalies: 0
    }))
  );

  const currentSecondStats = useRef({ flows: 0, anomalies: 0 });
  const wsRef = useRef(null);
  const sparklineRef = useRef([]);

  // Fetch initial alert history
  useEffect(() => {
    const fetchHistory = async () => {
      try {
        const response = await fetch(`${apiBase}/api/history`);
        if (response.ok) {
          const data = await response.json();
          setAlerts(data);
        }
      } catch (err) {
        console.error('Could not fetch alert history:', err);
      }
    };
    fetchHistory();
  }, [apiBase]);

  // Poll server status
  useEffect(() => {
    const fetchStatus = async () => {
      try {
        const response = await fetch(`${apiBase}/api/status`);
        if (response.ok) {
          const data = await response.json();
          setStats(data);
        }
      } catch (err) {
        // silent
      }
    };

    fetchStatus();
    const interval = setInterval(fetchStatus, 4000);
    return () => clearInterval(interval);
  }, [apiBase]);

  // Chart tick - every second, push current counters and reset
  useEffect(() => {
    const tick = setInterval(() => {
      const now = new Date();
      const timeStr = now.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

      const flowsThisSec = currentSecondStats.current.flows;
      const anomaliesThisSec = currentSecondStats.current.anomalies;

      setChartData(prev => [
        ...prev.slice(1),
        {
          time: timeStr,
          flows: flowsThisSec,
          anomalies: anomaliesThisSec
        }
      ]);

      // Track sparkline data for stat cards (last 20 flow counts)
      sparklineRef.current = [...sparklineRef.current.slice(-(CHART_WINDOW - 1)), flowsThisSec];

      currentSecondStats.current = { flows: 0, anomalies: 0 };
    }, 1000);

    return () => clearInterval(tick);
  }, []);

  // WebSocket connection with exponential backoff
  useEffect(() => {
    let reconnectTimer = null;
    let attempt = 0;

    const connectWS = () => {
      const socket = new WebSocket(wsUrl);
      wsRef.current = socket;

      socket.onopen = () => {
        setConnected(true);
        attempt = 0;
      };

      socket.onmessage = (event) => {
        try {
          const message = JSON.parse(event.data);
          const alert = message.data || message;

          currentSecondStats.current.flows += 1;
          const prediction = alert.prediction || alert.classification || 'BENIGN';
          const isAnomaly = prediction !== 'BENIGN';
          if (isAnomaly) {
            currentSecondStats.current.anomalies += 1;
          }

          setAlerts(prev => [alert, ...prev.slice(0, 49)]);

          setStats(prev => ({
            ...prev,
            flows_processed: prev.flows_processed + 1,
            anomalies_detected: isAnomaly ? prev.anomalies_detected + 1 : prev.anomalies_detected
          }));
        } catch (e) {
          console.error('Error parsing WS message:', e);
        }
      };

      socket.onclose = () => {
        setConnected(false);
        const delay = Math.min(10000, Math.pow(2, attempt) * 1000);
        attempt += 1;
        reconnectTimer = setTimeout(connectWS, delay);
      };

      socket.onerror = () => {};
    };

    connectWS();

    return () => {
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
      }
      if (reconnectTimer) clearTimeout(reconnectTimer);
    };
  }, [wsUrl]);

  // Retrain handler
  const triggerRetrain = useCallback(async () => {
    const response = await fetch(`${apiBase}/api/train`, { method: 'POST' });
    return response.ok;
  }, [apiBase]);

  return {
    connected,
    alerts,
    stats,
    chartData,
    sparklineData: sparklineRef.current,
    triggerRetrain
  };
}
