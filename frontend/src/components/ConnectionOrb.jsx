import React from 'react';

/**
 * Animated 3D-ish connection status orb with breathing animation and ripple ring.
 */
export default function ConnectionOrb({ connected }) {
  return (
    <div className="connection-orb-wrapper">
      <div className={`connection-orb ${!connected ? 'disconnected' : ''}`}>
        <div className="connection-orb-core" />
        <div className="connection-orb-ring" />
      </div>
      <span className="connection-orb-label">
        {connected ? 'LINK_ACTIVE' : 'LINK_DOWN'}
      </span>
    </div>
  );
}
