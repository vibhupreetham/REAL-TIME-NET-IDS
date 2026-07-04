import React, { useState } from 'react';
import {
  LayoutDashboard,
  Globe,
  ScrollText,
  Settings,
  ChevronLeft,
  ChevronRight,
  Shield
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'map', label: 'Threat Map', icon: Globe },
  { id: 'logs', label: 'Incident Logs', icon: ScrollText },
  { id: 'config', label: 'Pipeline Config', icon: Settings },
];

/**
 * Collapsible glassmorphic sidebar with icon-only compact mode.
 */
export default function Sidebar({ activeSection, onNavigate, collapsed, onToggle }) {
  return (
    <aside className={`sidebar ${collapsed ? 'collapsed' : ''}`}>
      {/* Brand */}
      <div className="sidebar-brand">
        <div className="sidebar-brand-icon">
          <Shield size={18} color="#00f2fe" />
        </div>
        <div className="sidebar-brand-text">
          <span className="sidebar-brand-title">NETGUARD</span>
          <span className="sidebar-brand-sub">Command Center</span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="sidebar-nav">
        {NAV_ITEMS.map(item => {
          const Icon = item.icon;
          return (
            <div
              key={item.id}
              className={`sidebar-nav-item ${activeSection === item.id ? 'active' : ''}`}
              onClick={() => onNavigate(item.id)}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => e.key === 'Enter' && onNavigate(item.id)}
            >
              <Icon className="sidebar-nav-icon" size={20} />
              <span className="sidebar-nav-label">{item.label}</span>
            </div>
          );
        })}
      </nav>

      {/* Toggle */}
      <div className="sidebar-toggle">
        <button
          className="sidebar-toggle-btn"
          onClick={onToggle}
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronRight size={16} /> : <ChevronLeft size={16} />}
        </button>
      </div>
    </aside>
  );
}
