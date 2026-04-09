"use client";
import React, { useState, useEffect } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Shield, Target, Plus, Command, Server, Activity, ShieldAlert } from 'lucide-react';

export default function EndpointManagement() {
  const { token } = useAuth();
  const [endpoints, setEndpoints] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchEndpoints = async () => {
      if (!token) return;
      try {
        const headers = { Authorization: `Bearer ${token}` };
        const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/endpoints`, { headers });
        if (res.ok) {
          const data = await res.json();
          setEndpoints(data);
        }
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    fetchEndpoints();
  }, [token]);

  return (
    <div className="space-y-8 min-h-full font-sans tracking-tight text-[#e0e3e5]">
      <div className="flex justify-between items-end border-b-2 border-surface-light pb-4 mt-6">
        <div>
          <h1 className="text-3xl font-black uppercase tracking-widest text-[#e0e3e5] font-mono">ENDPOINT_SECURITY_MONITOR</h1>
          <p className="text-xs text-cyberblue uppercase tracking-[0.2em] mt-2">
            {endpoints.length === 0 ? "00" : (endpoints.length < 10 ? `0${endpoints.length}` : endpoints.length)} ACTIVE NODES DETECTED
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-8">
        {/* Network Registry List */}
        <div className="lg:col-span-3 space-y-4">
          <div className="flex justify-between items-center mb-4">
            <h2 className="text-xs font-bold uppercase tracking-[0.1em] text-[#bac9cc] flex items-center gap-2">
              <Server size={16} className="text-cyberblue" />
              Connected Nodes
            </h2>
          </div>
          
          <div className="bg-surface-base border border-surface-light">
            {loading ? (
              <div className="p-8 text-center font-mono text-xs text-[#bac9cc] uppercase">Scanning network...</div>
            ) : endpoints.length === 0 ? (
              <div className="p-8 text-center font-mono text-xs text-cyberblue uppercase">No active hosts in registry.</div>
            ) : (
              <table className="w-full text-left text-sm whitespace-nowrap">
                <thead className="text-[10px] text-[#bac9cc] uppercase tracking-[0.15em] bg-background-hud border-b border-surface-light">
                  <tr>
                    <th className="px-6 py-4 font-bold">Hostname</th>
                    <th className="px-6 py-4 font-bold">IP Address</th>
                    <th className="px-6 py-4 font-bold">Status</th>
                    <th className="px-6 py-4 font-bold text-right">Target Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-surface-light/50 font-mono text-xs">
                  {endpoints.map((ep) => (
                    <tr key={ep.id} className="hover:bg-surface-low transition-colors group">
                      <td className="px-6 py-4 font-bold text-[#e0e3e5] flex items-center gap-2">
                        <div className="w-1.5 h-1.5 rounded-full bg-cyberblue animate-pulse"></div>
                        {ep.hostname || 'UNKNOWN_HOST'}
                      </td>
                      <td className="px-6 py-4 text-cyberblue">{ep.ip_address}</td>
                      <td className="px-6 py-4">
                        <span className="bg-cyberblue/10 text-cyberblue border border-cyberblue/30 px-2 py-1 text-[10px] uppercase font-bold tracking-widest">
                          ONLINE
                        </span>
                      </td>
                      <td className="px-6 py-4 text-right space-x-2">
                        <button className="text-[10px] font-bold uppercase tracking-widest text-cyberblue border border-cyberblue/40 px-4 py-2 hover:bg-cyberblue hover:text-[#00363d] transition-colors">
                          Trigger Scan
                        </button>
                        <button className="text-[10px] font-bold uppercase tracking-widest text-[#ffdad6] bg-[#93000a] px-4 py-2 hover:bg-red-600 transition-colors">
                          Isolate Host
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Secure Configuration Sidebar */}
        <div className="space-y-6">
          <div className="bg-surface-base border border-surface-light p-6 relative overflow-hidden">
            <div className="absolute top-0 left-0 w-full h-1 bg-cyberblue shadow-[0_0_8px_rgba(0,229,255,0.5)]" />
            
            <h2 className="text-xs font-bold uppercase tracking-[0.1em] text-[#bac9cc] flex items-center gap-2 mb-6">
              <Shield size={16} className="text-cyberblue" />
              Target Registration
            </h2>

            <form className="space-y-5" onSubmit={(e) => e.preventDefault()}>
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">Target IP / Host</label>
                <input 
                  type="text"
                  placeholder="192.168.1.100"
                  className="w-full bg-surface-low border-b-2 border-surface-light text-white font-mono text-sm px-4 py-3 focus:outline-none focus:border-cyberblue transition-colors placeholder-[#3b494c]"
                />
              </div>
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">WinRM User</label>
                <input 
                  type="text"
                  placeholder="Administrator"
                  className="w-full bg-surface-low border-b-2 border-surface-light text-white font-mono text-sm px-4 py-3 focus:outline-none focus:border-cyberblue transition-colors placeholder-[#3b494c]"
                />
              </div>
              <div className="pb-4">
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">Auth Token / Pass</label>
                <input 
                  type="password"
                  placeholder="••••••••••••••••"
                  className="w-full bg-surface-low border-b-2 border-surface-light text-white font-mono text-sm px-4 py-3 focus:outline-none focus:border-cyberblue transition-colors placeholder-[#3b494c]"
                />
              </div>
              
              <button 
                type="submit"
                className="w-full text-cyberblue border border-cyberblue/40 px-4 py-3 bg-surface-low hover:bg-cyberblue hover:text-[#00363d] uppercase font-bold text-xs tracking-widest transition-colors flex items-center justify-center gap-2"
              >
                <Plus size={14} />
                Register Node
              </button>
            </form>
          </div>

          <div className="bg-surface-base border border-[#93000a] p-6 relative">
             <div className="absolute top-0 left-0 w-full h-1 bg-[#ffb4ab]" />
             <h3 className="text-xs font-black uppercase tracking-widest text-[#ffb4ab] flex items-center gap-2 mb-3">
              <ShieldAlert size={16} />
              Global Override
            </h3>
            <p className="text-[10px] text-[#bac9cc] mb-5 leading-relaxed font-mono">
              Running a targeted Incident Response payload will orchestrate all active nodes. Requires manual authorization override.
            </p>
            <button className="w-full bg-[rgba(147,0,10,0.2)] text-[#ffb4ab] border border-[#ffb4ab]/50 hover:bg-[#93000a] hover:text-[#ffdad6] px-4 py-3 uppercase font-black text-[10px] tracking-widest transition-colors flex items-center justify-center gap-2">
              <Command size={14} />
              Execute Tactic
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
