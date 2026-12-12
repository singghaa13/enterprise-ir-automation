"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Activity, ShieldAlert, Monitor, Terminal, Map as MapIcon } from 'lucide-react';

export default function DashboardOverview() {
type Attack = {
  id: string;
  startX: number;
  startY: number;
  endX: number;
  endY: number;
  color: string;
};
  const { token } = useAuth();
  const [stats, setStats] = useState({ endpoints: 0, scans: 0, high_findings: 0 });
  const [loading, setLoading] = useState(true);
  const [mapNodes, setMapNodes] = useState<{id: number, x: number, y: number, color: string, pulsePattern: string}[]>([]);
  const [attacks, setAttacks] = useState<Attack[]>([]);

  // Engine for Attack Lines Spawning
  useEffect(() => {
    const interval = setInterval(() => {
      // 60% chance to spawn an attack every 800ms
      if (Math.random() > 0.4) {
        const startX = Math.floor(Math.random() * 80) + 10;
        const startY = Math.floor(Math.random() * 80) + 10;
        const endX = Math.floor(Math.random() * 80) + 10;
        const endY = Math.floor(Math.random() * 80) + 10;
        
        const newAttack: Attack = {
          id: Math.random().toString(36).substring(7),
          startX,
          startY,
          endX,
          endY,
          color: Math.random() > 0.8 ? '#ffb4ab' : '#00e5ff' 
        };
        
        setAttacks(prev => [...prev.slice(-15), newAttack]); // keep max 15 lines visually to restrict dom
        
        // Remove after 1.5s
        setTimeout(() => {
          setAttacks(prev => prev.filter(a => a.id !== newAttack.id));
        }, 1500);
      }
    }, 800);
    return () => clearInterval(interval);
  }, []);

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
        
        // Generate random map nodes to simulate live global telemetry based on stats
        const nodeCount = Math.max(endpoints.length + scans.length, 5); // At least 5 default sensors
        const generatedNodes = Array.from({ length: Math.min(nodeCount * 3, 40) }).map((_, i) => ({
          id: i,
          x: Math.floor(Math.random() * 80) + 10, // Keep within % bounds
          y: Math.floor(Math.random() * 80) + 10,
          color: Math.random() > 0.85 ? '#ffb4ab' : '#00e5ff', // Occasional critical highlight
          pulsePattern: Math.random() > 0.5 ? 'animate-pulse' : 'animate-ping'
        }));
        setMapNodes(generatedNodes);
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
        <div 
          className="h-64 bg-surface-dark relative overflow-hidden border-b-[1px] border-surface-light/50 bg-cover bg-center"
          style={{ backgroundImage: 'url("/world-map-hud.png")' }}
        >
          {/* Technical overlay grid */}
          <div className="absolute inset-0 opacity-20 hover:opacity-10 transition-opacity" style={{ backgroundImage: 'linear-gradient(#44484b 1px, transparent 1px), linear-gradient(90deg, #44484b 1px, transparent 1px)', backgroundSize: '40px 40px' }}></div>
          
          {/* Active Telemetry Overlay layer */}
          <div className="absolute inset-0 bg-[#00141a]/40 mix-blend-multiply pointer-events-none"></div>

          {/* Dynamic Nodes */}
          {mapNodes.map((node) => (
            <div 
              key={node.id}
              className={`absolute w-1.5 h-1.5 rounded-full ${node.pulsePattern}`}
              style={{
                top: `${node.y}%`,
                left: `${node.x}%`,
                backgroundColor: node.color,
                boxShadow: `0 0 8px ${node.color}`
              }}
            />
          ))}

          {/* Random targeting crosshair to make it look tactical */}
          {mapNodes.length > 0 && (
            <div 
              className="absolute border border-cyberblue/50 rounded-full w-12 h-12 flex items-center justify-center transition-all duration-1000 ease-in-out"
              style={{
                top: `calc(${mapNodes[0].y}% - 24px)`,
                left: `calc(${mapNodes[0].x}% - 24px)`,
              }}
            >
              <div className="w-1 h-1 bg-cyberblue rounded-full"></div>
              <div className="absolute top-0 w-[1px] h-[4px] bg-cyberblue"></div>
              <div className="absolute bottom-0 w-[1px] h-[4px] bg-cyberblue"></div>
              <div className="absolute left-0 w-[4px] h-[1px] bg-cyberblue"></div>
              <div className="absolute right-0 w-[4px] h-[1px] bg-cyberblue"></div>
            </div>
          )}

          {/* Animated Attack Lasers */}
          <svg className="absolute inset-0 w-full h-full pointer-events-none drop-shadow-[0_0_4px_rgba(0,229,255,0.8)]" viewBox="0 0 100 100" preserveAspectRatio="none">
            {attacks.map(attack => {
              // Calculate control point for a nice arc by bowing out halfway through
              const midX = (attack.startX + attack.endX) / 2;
              const midY = (attack.startY + attack.endY) / 2;
              // Add an off-axis curve logic
              const curveX = midX + (attack.startY - attack.endY) * 0.2;
              const curveY = midY + (attack.endX - attack.startX) * 0.2;
              const pathD = `M ${attack.startX} ${attack.startY} Q ${curveX} ${curveY} ${attack.endX} ${attack.endY}`;
              
              return (
                <path
                  key={attack.id}
                  d={pathD}
                  fill="transparent"
                  stroke={attack.color}
                  strokeWidth="0.3"
                  strokeDasharray="20 150"
                  strokeDashoffset="150"
                  className="animate-cyber-attack"
                  vectorEffect="non-scaling-stroke"
                />
              );
            })}
          </svg>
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
