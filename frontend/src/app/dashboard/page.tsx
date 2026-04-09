"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Activity, ShieldAlert, Monitor, Terminal, Map as MapIcon } from 'lucide-react';

export default function DashboardOverview() {
  const { token } = useAuth();
  const [stats, setStats] = useState({ endpoints: 0, scans: 0, high_findings: 0 });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchStats = async () => {
      if (!token) return;
      try {
        const headers = { Authorization: `Bearer ${token}` };
        const [epRes, scRes] = await Promise.all([
          fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/endpoints`, { headers }),
          fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans`, { headers })
        ]);
        
        const endpoints = epRes.ok ? await epRes.json() : [];
        const scans = scRes.ok ? await scRes.json() : [];
        
        setStats({
          endpoints: endpoints.length,
          scans: scans.length,
          high_findings: 0 // Mocked for simplicity on dashboard overview
        });
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    
    fetchStats();
  }, [token]);

  return (
    <div className="space-y-10 min-h-full font-sans tracking-tight">
      {/* Header section */}
      <div className="flex justify-between items-end pb-4 border-b-2 border-surface-light">
        <div>
          <h1 className="text-3xl font-black uppercase tracking-widest text-[#e0e3e5]">EIRA Cobalt HUD</h1>
          <p className="text-xs text-cyberblue uppercase tracking-[0.2em] mt-2">Tactical Cyber-Intelligence Interface</p>
        </div>
        <button className="bg-cyberblue hover:bg-cyberblue-dim text-[#00363d] px-6 py-3 uppercase font-black text-sm tracking-widest transition-all shadow-[0_0_24px_rgba(0,229,255,0.2)] hover:shadow-[0_0_32px_rgba(0,229,255,0.4)] flex items-center gap-2">
          <Activity size={18} />
          Trigger Scan
        </button>
      </div>

      {/* Primary Metrics Grid */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-surface-dark border-l-4 border-cyberblue px-6 py-8 relative overflow-hidden group">
          <div className="absolute -right-4 -top-4 opacity-5 group-hover:opacity-10 transition-opacity">
            <Monitor size={120} />
          </div>
          <div className="flex justify-between items-start mb-4 relative z-10">
            <h3 className="text-[#bac9cc] text-xs font-bold uppercase tracking-[0.1em]">Total Endpoints</h3>
            <Monitor size={20} className="text-cyberblue" />
          </div>
          <p className="text-5xl font-black text-[#e0e3e5] relative z-10 font-mono tracking-tighter shadow-none drop-shadow-[0_0_8px_rgba(0,229,255,0.3)]">
            {loading ? '...' : stats.endpoints}
          </p>
        </div>
        
        <div className="bg-surface-dark border-l-4 border-cyberblue px-6 py-8 relative overflow-hidden group">
          <div className="absolute -right-4 -top-4 opacity-5 group-hover:opacity-10 transition-opacity">
            <Activity size={120} />
          </div>
          <div className="flex justify-between items-start mb-4 relative z-10">
            <h3 className="text-[#bac9cc] text-xs font-bold uppercase tracking-[0.1em]">Active Scans</h3>
            <Activity size={20} className="text-cyberblue" />
          </div>
          <p className="text-5xl font-black text-[#e0e3e5] relative z-10 font-mono tracking-tighter shadow-none drop-shadow-[0_0_8px_rgba(0,229,255,0.3)]">
            {loading ? '...' : stats.scans}
          </p>
        </div>

        <div className="bg-surface-dark border-l-4 border-[#ffb4ab] px-6 py-8 relative overflow-hidden group">
          <div className="absolute -right-4 -top-4 opacity-5 group-hover:opacity-10 transition-opacity">
            <ShieldAlert size={120} />
          </div>
          <div className="flex justify-between items-start mb-4 relative z-10">
            <h3 className="text-[#bac9cc] text-xs font-bold uppercase tracking-[0.1em]">Critical Findings</h3>
            <ShieldAlert size={20} className="text-[#ffb4ab]" />
          </div>
          <p className="text-5xl font-black text-[#ffb4ab] relative z-10 font-mono tracking-tighter shadow-none drop-shadow-[0_0_8px_rgba(255,180,171,0.3)]">
            {loading ? '...' : (stats.high_findings === 0 ? '0' : `0${stats.high_findings}`)}
          </p>
        </div>
      </div>

      {/* Global Threat Map Visualization */}
      <div className="bg-surface-low border border-surface-light mt-8">
        <div className="px-6 py-4 border-b border-surface-light bg-surface-base flex justify-between items-center">
          <h3 className="text-xs font-bold uppercase tracking-[0.1em] text-[#e0e3e5] flex items-center gap-2">
            <MapIcon size={16} className="text-cyberblue" />
            Global Threat Map
          </h3>
          <span className="text-[10px] text-cyberblue font-mono uppercase bg-cyberblue/10 px-2 py-1 border border-cyberblue/30">Live Feed</span>
        </div>
        <div className="h-64 bg-surface-dark relative overflow-hidden flex items-center justify-center border-b-[1px] border-surface-light/50">
          {/* Mockup for map overlay: A grid with some cyberblue highlight dots */}
          <div className="absolute inset-0 opacity-10" style={{ backgroundImage: 'linear-gradient(#44484b 1px, transparent 1px), linear-gradient(90deg, #44484b 1px, transparent 1px)', backgroundSize: '40px 40px' }}></div>
          <div className="absolute w-3 h-3 bg-cyberblue rounded-full blur-[2px] top-1/4 left-1/3 animate-pulse"></div>
          <div className="absolute w-2 h-2 bg-[#ffb4ab] rounded-full blur-[1px] top-1/2 left-2/3 animate-ping"></div>
          <p className="text-surface-light font-black uppercase text-4xl tracking-widest absolute top-1/2 left-1/2 transform -translate-x-1/2 -translate-y-1/2 opacity-30 select-none">World_Map_Render</p>
        </div>
      </div>
      
      {/* Telemetry Log Feed */}
      <div className="bg-surface-base border border-surface-light mt-8">
        <div className="px-6 py-4 border-b border-surface-light flex justify-between items-center">
          <h3 className="text-xs font-bold uppercase tracking-[0.1em] text-[#e0e3e5] flex items-center gap-2">
            <Terminal size={16} className="text-[#bac9cc]" />
            Recent Telemetry
          </h3>
        </div>
        <div className="p-6 font-mono text-xs text-[#bac9cc] space-y-3 bg-surface-low/50">
          <div className="flex gap-4 items-start border-l-2 border-surface-light pl-4 hover:border-cyberblue transition-colors">
            <span className="text-cyberblue w-16 opacity-80">14:22:05</span>
            <span className="text-[#e0e3e5]">SEC-WRK-0429</span>
            <span>SCAN COMPLETE - Payload delivered successfully.</span>
          </div>
          <div className="flex gap-4 items-start border-l-2 border-surface-light pl-4 hover:border-[#ffb4ab] transition-colors">
            <span className="text-[#ffb4ab] w-16 opacity-80">14:20:12</span>
            <span className="text-[#e0e3e5]">10.0.0.22</span>
            <span className="text-[#ffb4ab]">UNAUTHORIZED_ACCESS_ATTEMPT - Port 5985 closed. Standard WinRM connection failed.</span>
          </div>
          <div className="flex gap-4 items-start border-l-2 border-surface-light pl-4 hover:border-cyberblue transition-colors">
            <span className="text-cyberblue w-16 opacity-80">13:45:00</span>
            <span className="text-[#e0e3e5]">192.168.1.104</span>
            <span>SYSTEM PROFILING - Discovery completed.</span>
          </div>
        </div>
      </div>
    </div>
  );
}
