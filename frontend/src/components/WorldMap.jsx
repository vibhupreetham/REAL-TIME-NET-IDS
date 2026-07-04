import React, { useMemo, useRef, useState, useEffect } from 'react';

/**
 * Simplified SVG world map with animated ping dots for attack visualization.
 * Private IPs are mapped to randomized but consistent city coordinates.
 */

// Simplified world map path (major continental outlines)
const WORLD_PATH = `M 50,80 Q 55,65 70,60 L 85,55 Q 95,50 105,52 L 120,55 Q 130,50 145,52 L 155,48 Q 165,45 175,50 L 185,55 Q 195,52 205,55 L 220,58 Q 235,55 250,58 L 260,55 Q 275,50 290,52 L 305,48 Q 320,45 335,50 L 350,55 Q 360,52 370,55 L 385,58 Q 400,60 410,58 L 420,55 Q 430,52 440,55 L 450,58 Q 465,55 480,58 L 500,60
M 80,95 Q 90,90 100,92 L 115,95 Q 130,98 140,95 L 150,90 Q 155,85 160,88 L 170,92
M 250,80 Q 260,75 275,78 L 290,82 Q 305,85 315,82 L 330,78 Q 340,75 350,78 L 365,82 Q 380,85 390,82 L 400,78
M 280,100 Q 290,95 305,98 L 320,102 Q 335,108 345,105 L 355,100 Q 360,95 370,98
M 350,115 Q 360,112 375,115 L 385,118 Q 390,120 395,118
M 420,70 Q 435,65 450,68 L 465,72 Q 475,75 485,72 L 495,68
M 440,90 Q 455,85 470,88 L 480,92 Q 485,95 490,93`;

// Map private IP ranges to fake city coordinates on our SVG map
const IP_CITY_MAP = {
  '192.168.1': [
    { x: 120, y: 58, city: 'New York' },
    { x: 95, y: 62, city: 'Chicago' },
    { x: 75, y: 55, city: 'San Francisco' },
    { x: 110, y: 65, city: 'Atlanta' },
    { x: 85, y: 50, city: 'Seattle' },
    { x: 105, y: 58, city: 'Denver' },
  ],
  '10.0.0': [
    { x: 290, y: 58, city: 'London' },
    { x: 305, y: 55, city: 'Berlin' },
    { x: 315, y: 62, city: 'Moscow' },
    { x: 350, y: 52, city: 'Tokyo' },
    { x: 340, y: 72, city: 'Mumbai' },
    { x: 280, y: 60, city: 'Paris' },
  ],
  '8.8.8': [
    { x: 370, y: 58, city: 'Shanghai' },
  ],
  'default': [
    { x: 265, y: 102, city: 'Lagos' },
    { x: 375, y: 115, city: 'Sydney' },
    { x: 100, y: 90, city: 'São Paulo' },
  ]
};

function getCoordForIP(ip) {
  if (!ip) return IP_CITY_MAP['default'][0];
  
  const prefix = ip.split('.').slice(0, 3).join('.');
  const lastOctet = parseInt(ip.split('.')[3] || '0', 10);
  
  const cities = IP_CITY_MAP[prefix] || IP_CITY_MAP['default'];
  return cities[lastOctet % cities.length];
}

/**
 * A single animated ping dot on the map.
 */
function PingDot({ x, y, isAttack, label, delay = 0 }) {
  const color = isAttack ? '#ff1744' : '#00f2fe';
  
  return (
    <g>
      {/* Outer pulse ring */}
      <circle
        cx={x}
        cy={y}
        r="3"
        fill="none"
        stroke={color}
        strokeWidth="0.5"
        opacity="0"
      >
        <animate
          attributeName="r"
          values="3;10;3"
          dur={isAttack ? '1.5s' : '2.5s'}
          repeatCount="indefinite"
          begin={`${delay}s`}
        />
        <animate
          attributeName="opacity"
          values="0.6;0;0.6"
          dur={isAttack ? '1.5s' : '2.5s'}
          repeatCount="indefinite"
          begin={`${delay}s`}
        />
      </circle>
      
      {/* Core dot */}
      <circle
        cx={x}
        cy={y}
        r={isAttack ? 2.5 : 1.5}
        fill={color}
        opacity={isAttack ? 0.9 : 0.6}
        style={{ filter: `drop-shadow(0 0 ${isAttack ? 4 : 2}px ${color})` }}
      >
        {isAttack && (
          <animate
            attributeName="r"
            values="2.5;3.5;2.5"
            dur="1s"
            repeatCount="indefinite"
          />
        )}
      </circle>

      {/* Label */}
      {label && (
        <text
          x={x + 6}
          y={y + 1}
          fill={color}
          fontSize="4"
          fontFamily="'JetBrains Mono', monospace"
          opacity="0.5"
        >
          {label}
        </text>
      )}
    </g>
  );
}

/**
 * Attack arc line between two points.
 */
function AttackArc({ from, to, color = '#ff1744' }) {
  // Calculate a curved path between two points
  const midX = (from.x + to.x) / 2;
  const midY = Math.min(from.y, to.y) - 15;
  
  return (
    <path
      d={`M${from.x},${from.y} Q${midX},${midY} ${to.x},${to.y}`}
      fill="none"
      stroke={color}
      strokeWidth="0.5"
      opacity="0.3"
      strokeDasharray="3,3"
    >
      <animate
        attributeName="stroke-dashoffset"
        values="0;6"
        dur="1s"
        repeatCount="indefinite"
      />
    </path>
  );
}

export default function WorldMap({ alerts = [] }) {
  // Compute active pings from recent alerts
  const mapData = useMemo(() => {
    const pings = [];
    const arcs = [];
    const seen = new Set();

    // Show last 15 unique flows
    const recent = alerts.slice(0, 15);

    recent.forEach((alert, i) => {
      const srcCoord = getCoordForIP(alert.src_ip);
      const dstCoord = getCoordForIP(alert.dst_ip);
      const prediction = alert.prediction || alert.classification || 'BENIGN';
      const isAttack = prediction !== 'BENIGN';

      const srcKey = `${srcCoord.x},${srcCoord.y}`;
      const dstKey = `${dstCoord.x},${dstCoord.y}`;

      if (!seen.has(srcKey)) {
        pings.push({
          ...srcCoord,
          isAttack: false,
          label: alert.src_ip,
          delay: i * 0.15
        });
        seen.add(srcKey);
      }

      if (!seen.has(dstKey)) {
        pings.push({
          ...dstCoord,
          isAttack,
          label: alert.dst_ip,
          delay: i * 0.15 + 0.05
        });
        seen.add(dstKey);
      }

      if (isAttack) {
        arcs.push({ from: srcCoord, to: dstCoord });
      }
    });

    return { pings, arcs };
  }, [alerts]);

  return (
    <div className="world-map-container">
      <svg viewBox="30 30 500 110" className="world-map-svg" preserveAspectRatio="xMidYMid meet">
        {/* Map grid lines */}
        {Array.from({ length: 11 }, (_, i) => (
          <line
            key={`h-${i}`}
            x1="30" y1={35 + i * 10}
            x2="530" y2={35 + i * 10}
            stroke="rgba(255,255,255,0.015)"
            strokeWidth="0.3"
          />
        ))}
        {Array.from({ length: 26 }, (_, i) => (
          <line
            key={`v-${i}`}
            x1={30 + i * 20} y1="30"
            x2={30 + i * 20} y2="140"
            stroke="rgba(255,255,255,0.015)"
            strokeWidth="0.3"
          />
        ))}

        {/* Continental outlines */}
        <path
          d={WORLD_PATH}
          fill="none"
          stroke="rgba(0, 242, 254, 0.12)"
          strokeWidth="0.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />

        {/* Attack arcs */}
        {mapData.arcs.map((arc, i) => (
          <AttackArc key={`arc-${i}`} from={arc.from} to={arc.to} />
        ))}

        {/* Ping dots */}
        {mapData.pings.map((ping, i) => (
          <PingDot
            key={`ping-${i}`}
            x={ping.x}
            y={ping.y}
            isAttack={ping.isAttack}
            label={null}
            delay={ping.delay}
          />
        ))}
      </svg>
    </div>
  );
}
