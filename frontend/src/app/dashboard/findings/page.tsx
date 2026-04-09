"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { ShieldAlert } from 'lucide-react';

interface Finding {
  id: number;
  scan_id: number;
  category: string;
  title: string;
  severity: string;
  technique_id: string;
  technique_name: string;
  tactic: string;
  description: string;
  recommendation: string;
}

export default function FindingsPage() {
  const { token } = useAuth();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchAllFindings = async () => {
      if (!token) return;
      try {
        const headers = { Authorization: `Bearer ${token}` };
        const scRes = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans`, { headers });
        if (!scRes.ok) return;
        const scans = await scRes.json();
        
        const allFindings: Finding[] = [];
        for (const scan of scans) {
          const fRes = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans/${scan.id}/findings`, { headers });
          if (fRes.ok) {
            const scanFindings = await fRes.json();
            allFindings.push(...scanFindings);
          }
        }
        setFindings(allFindings);
      } finally {
        setLoading(false);
      }
    };
    
    fetchAllFindings();
  }, [token]);

  return (
    <div className="space-y-8 h-[calc(100vh-8rem)]">
      <div className="bg-surface-base border border-surface-light overflow-hidden flex flex-col h-full shadow-[0_0_32px_rgba(0,0,0,0.5)]">
        <div className="px-6 py-5 border-b border-surface-light flex justify-between items-center bg-surface-base relative">
          <div className="absolute top-0 left-0 w-full h-1 bg-[#ffb4ab]" />
          <h3 className="text-xs font-black uppercase tracking-[0.1em] text-[#e0e3e5] flex items-center gap-2 mt-2">
            <ShieldAlert size={16} className="text-[#ffb4ab]" />
            Aggregated Threat Analysis
          </h3>
          <span className="inline-flex items-center bg-cyberblue/10 px-3 py-1 font-mono text-[10px] font-bold text-cyberblue border border-cyberblue/30 uppercase tracking-[0.1em] mt-2">
            {findings.length} Anomalies Logged
          </span>
        </div>
        <div className="overflow-y-auto flex-1 bg-background-hud">
          <table className="min-w-full divide-y divide-surface-light">
            <thead className="bg-surface-low sticky top-0 z-10 border-b border-surface-light">
              <tr>
                <th className="py-4 pl-6 pr-3 text-left text-[10px] font-bold uppercase tracking-[0.15em] text-[#bac9cc]">Severity</th>
                <th className="px-3 py-4 text-left text-[10px] font-bold uppercase tracking-[0.15em] text-[#bac9cc]">Title & Parameters</th>
                <th className="px-3 py-4 text-left text-[10px] font-bold uppercase tracking-[0.15em] text-[#bac9cc]">Att&ck Vector</th>
                <th className="px-6 py-4 text-left text-[10px] font-bold uppercase tracking-[0.15em] text-[#bac9cc]">Domain</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-surface-light/50 bg-background-hud">
              {loading ? (
                <tr><td colSpan={4} className="p-8 text-center font-mono text-xs text-[#bac9cc] uppercase tracking-widest">Scanning databases...</td></tr>
              ) : findings.length === 0 ? (
                <tr><td colSpan={4} className="p-8 text-center font-mono text-xs text-cyberblue uppercase tracking-widest">No critical anomalies detected.</td></tr>
              ) : (
                findings.map((f, idx) => (
                  <tr key={idx} className="hover:bg-surface-low transition-colors group">
                    <td className="whitespace-nowrap py-5 pl-6 pr-3 text-sm font-medium">
                      <span className={`inline-flex items-center px-3 py-1 text-[10px] font-bold uppercase tracking-widest border ${
                        f.severity === 'Critical' ? 'bg-[#93000a]/20 text-[#ffb4ab] border-[#ffb4ab]/15' :
                        f.severity === 'High' ? 'bg-orange-900/20 text-orange-400 border-orange-400/15' :
                        f.severity === 'Medium' ? 'bg-yellow-900/20 text-yellow-500 border-yellow-500/15' :
                        'bg-surface-light/20 text-[#bac9cc] border-[#bac9cc]/15'
                      }`}>
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-3 py-5 text-sm text-[#e0e3e5] max-w-sm lg:max-w-lg">
                      <div className="font-bold mb-1 text-sm tracking-tight">{f.title}</div>
                      <div className="text-[11px] text-[#bac9cc] line-clamp-2 leading-relaxed" title={f.description}>{f.description}</div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-5 text-sm text-[#e0e3e5]">
                      {f.technique_id && (
                        <div className="flex flex-col gap-1">
                          <span className="font-mono text-cyberblue font-bold text-xs">{f.technique_id}</span>
                          <span className="text-[#849396] text-[10px] uppercase font-bold tracking-widest">{f.tactic}</span>
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-6 py-5 text-[11px] text-[#bac9cc] font-bold uppercase tracking-widest">{f.category}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
