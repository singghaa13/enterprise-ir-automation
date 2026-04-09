"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Shield, Plus, Command, Server, ShieldAlert } from 'lucide-react';

interface Endpoint {
  id: number;
  hostname: string;
  ip_address: string | null;
  description: string | null;
}

interface Scan {
  id: number;
  endpoint_id: number;
  status: string;
  timestamp: string;
}

export default function EndpointsPage() {
  const { token } = useAuth();
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [newHost, setNewHost] = useState('');
  const [newIp, setNewIp] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    if (!token) return;
    try {
      const headers = { Authorization: `Bearer ${token}` };
      const [epRes, scRes] = await Promise.all([
        fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/endpoints`, { headers }),
        fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans`, { headers })
      ]);
      if (epRes.ok) setEndpoints(await epRes.json());
      if (scRes.ok) setScans(await scRes.json());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, [token]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token) return;
    const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/endpoints/`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ 
        hostname: newHost, 
        ip_address: newIp || null,
        username: newUsername || null,
        password: newPassword || null
      })
    });
    if (res.ok) {
      setNewHost('');
      setNewIp('');
      setNewUsername('');
      setNewPassword('');
      fetchData();
    } else {
      alert('Failed to add endpoint');
    }
  };

  const handleDelete = async (id: number) => {
    if (!token) return;
    const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/endpoints/${id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}` }
    });
    if (res.ok) fetchData();
  };

  const handleScan = async (id: number) => {
    if (!token) return;
    const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans/`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoint_id: id })
    });
    if (res.ok) {
      alert('Scan initiated successfully!');
      fetchData();
    } else {
      alert('Failed to initiate scan');
    }
  };

  const handleGlobalScan = async () => {
    if (!token) return;
    const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans/global`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` }
    });
    if (res.ok) {
      alert('Global override scan initiated successfully!');
      fetchData();
    } else {
      alert('Failed to initiate global scan');
    }
  };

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
          
          <div className="bg-surface-base border border-surface-light shadow-[0_0_32px_rgba(0,0,0,0.5)]">
            {loading ? (
              <div className="p-8 text-center font-mono text-xs text-[#bac9cc] uppercase tracking-widest">Scanning network...</div>
            ) : endpoints.length === 0 ? (
              <div className="p-8 text-center font-mono text-xs text-cyberblue uppercase tracking-widest">No active hosts in registry.</div>
            ) : (
              <table className="w-full text-left text-sm whitespace-nowrap">
                <thead className="text-[10px] text-[#bac9cc] uppercase tracking-[0.15em] bg-background-hud border-b border-surface-light">
                  <tr>
                    <th className="px-6 py-4 font-bold">Hostname</th>
                    <th className="px-6 py-4 font-bold">IP Address</th>
                    <th className="px-6 py-4 font-bold">Scan Status</th>
                    <th className="px-6 py-4 font-bold text-right">Target Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-surface-light/50 font-mono text-xs bg-surface-base">
                  {endpoints.map((ep) => {
                    const epScans = scans.filter(s => s.endpoint_id === ep.id).sort((a,b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
                    const latestScan = epScans[0];
                    return (
                    <tr key={ep.id} className="hover:bg-surface-low transition-colors group">
                      <td className="px-6 py-4 font-bold text-[#e0e3e5] flex items-center gap-3">
                        <div className={`w-1.5 h-1.5 rounded-full ${latestScan?.status === 'running' ? 'bg-[#ffb4ab] animate-pulse' : 'bg-cyberblue'}`}></div>
                        {ep.hostname || 'UNKNOWN_HOST'}
                      </td>
                      <td className="px-6 py-4 text-[#bac9cc]">{ep.ip_address || 'N/A'}</td>
                      <td className="px-6 py-4">
                        {latestScan ? (
                          <span className={`inline-flex items-center px-3 py-1 text-[10px] font-bold uppercase tracking-widest border ${
                            latestScan.status === 'completed' ? 'bg-[#00363d] text-cyberblue border-cyberblue/30' :
                            latestScan.status === 'running' ? 'bg-[#93000a]/20 text-yellow-500 border-yellow-500/30 animate-pulse' :
                            'bg-[#93000a]/20 text-[#ffb4ab] border-[#ffb4ab]/30'
                          }`}>
                            {latestScan.status}
                          </span>
                        ) : (
                          <span className="text-[#849396] text-[10px] uppercase font-bold tracking-widest">NO SCANS</span>
                        )}
                      </td>
                      <td className="px-6 py-4 text-right space-x-3">
                        {latestScan && (
                           <a 
                             href={`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans/${latestScan.id}/log`} 
                             target="_blank" 
                             rel="noopener noreferrer"
                             className="text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] hover:text-[#e0e3e5] transition-colors"
                           >
                             View Log
                           </a>
                        )}
                        <button onClick={() => handleScan(ep.id)} className="text-[10px] font-bold uppercase tracking-widest text-cyberblue border border-cyberblue/40 px-3 py-2 hover:bg-cyberblue hover:text-[#00363d] transition-colors">
                          Trigger Scan
                        </button>
                        <button onClick={() => handleDelete(ep.id)} className="text-[10px] font-bold uppercase tracking-widest text-[#ffdad6] border border-[#93000a] px-3 py-2 hover:bg-[#93000a] transition-colors">
                          Delete
                        </button>
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Secure Configuration Sidebar */}
        <div className="space-y-6">
          <div className="bg-surface-base border border-surface-light p-6 relative overflow-hidden shadow-[0_0_32px_rgba(0,0,0,0.5)]">
            <div className="absolute top-0 left-0 w-full h-1 bg-cyberblue shadow-[0_0_8px_rgba(0,229,255,0.5)]" />
            
            <h2 className="text-xs font-bold uppercase tracking-[0.1em] text-[#bac9cc] flex items-center gap-2 mb-6 mt-2">
              <Shield size={16} className="text-cyberblue" />
              Target Registration
            </h2>

            <form className="space-y-5" onSubmit={handleAdd}>
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">Target Hostname</label>
                <input 
                  required
                  value={newHost}
                  onChange={(e) => setNewHost(e.target.value)}
                  type="text"
                  placeholder="WORKSTATION-01"
                  className="w-full bg-surface-low border-b-2 border-surface-light text-white font-mono text-sm px-4 py-3 focus:outline-none focus:border-cyberblue transition-colors placeholder-[#3b494c]"
                />
              </div>
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">IP Address</label>
                <input
                  value={newIp}
                  onChange={(e) => setNewIp(e.target.value)} 
                  type="text"
                  placeholder="192.168.1.100"
                  className="w-full bg-surface-low border-b-2 border-surface-light text-white font-mono text-sm px-4 py-3 focus:outline-none focus:border-cyberblue transition-colors placeholder-[#3b494c]"
                />
              </div>
              <div>
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">WinRM User</label>
                <input
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)} 
                  type="text"
                  placeholder="Administrator"
                  className="w-full bg-surface-low border-b-2 border-surface-light text-white font-mono text-sm px-4 py-3 focus:outline-none focus:border-cyberblue transition-colors placeholder-[#3b494c]"
                />
              </div>
              <div className="pb-4">
                <label className="block text-[10px] font-bold uppercase tracking-widest text-[#bac9cc] mb-2">Auth Token / Pass</label>
                <input
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)} 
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

          <div className="bg-surface-base border border-[#93000a] p-6 relative shadow-[0_0_32px_rgba(0,0,0,0.5)]">
             <div className="absolute top-0 left-0 w-full h-1 bg-[#ffb4ab]" />
             <h3 className="text-xs font-black uppercase tracking-widest text-[#ffb4ab] flex items-center gap-2 mb-3 mt-2">
              <ShieldAlert size={16} />
              Global Override
            </h3>
            <p className="text-[10px] text-[#bac9cc] mb-5 leading-relaxed font-mono">
              Running a targeted Incident Response payload will orchestrate all active nodes. Requires manual authorization override.
            </p>
            <button onClick={handleGlobalScan} className="w-full bg-[rgba(147,0,10,0.2)] text-[#ffb4ab] border border-[#ffb4ab]/50 hover:bg-[#93000a] hover:text-[#ffdad6] px-4 py-3 uppercase font-black text-[10px] tracking-widest transition-colors flex items-center justify-center gap-2">
              <Command size={14} />
              Execute Tactic
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
