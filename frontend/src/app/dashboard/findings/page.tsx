"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';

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
      <div className="bg-gray-900 border border-gray-800 rounded-xl shadow-lg overflow-hidden flex flex-col h-full">
        <div className="px-6 py-5 border-b border-gray-800 flex justify-between items-center bg-gray-900">
          <h3 className="text-base font-semibold leading-6 text-white">Aggregated Security Findings</h3>
          <span className="inline-flex items-center rounded-md bg-indigo-400/10 px-2 py-1 text-xs font-medium text-indigo-400 ring-1 ring-inset ring-indigo-400/30">
            {findings.length} Total Findings
          </span>
        </div>
        <div className="overflow-y-auto flex-1 bg-gray-900">
          <table className="min-w-full divide-y divide-gray-800">
            <thead className="bg-gray-900/50 sticky top-0 z-10 backdrop-blur border-b border-gray-800">
              <tr>
                <th className="py-3.5 pl-4 pr-3 text-left text-sm font-semibold text-gray-300">Severity</th>
                <th className="px-3 py-3.5 text-left text-sm font-semibold text-gray-300">Title & Description</th>
                <th className="px-3 py-3.5 text-left text-sm font-semibold text-gray-300">MITRE ATT&CK</th>
                <th className="px-3 py-3.5 text-left text-sm font-semibold text-gray-300">Category</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-800 bg-gray-900">
              {loading ? (
                <tr><td colSpan={4} className="p-8 text-center text-gray-400 font-medium">Loading findings...</td></tr>
              ) : findings.length === 0 ? (
                <tr><td colSpan={4} className="p-8 text-center text-gray-400 font-medium">No findings. Systems are secure.</td></tr>
              ) : (
                findings.map((f, idx) => (
                  <tr key={idx} className="hover:bg-gray-800/50 transition-colors">
                    <td className="whitespace-nowrap py-4 pl-4 pr-3 text-sm font-medium">
                      <span className={`inline-flex items-center rounded-md px-2.5 py-1 text-xs font-medium ring-1 ring-inset ${
                        f.severity === 'Critical' ? 'bg-red-500/10 text-red-500 ring-red-500/20' :
                        f.severity === 'High' ? 'bg-orange-500/10 text-orange-500 ring-orange-500/20' :
                        f.severity === 'Medium' ? 'bg-yellow-400/10 text-yellow-500 ring-yellow-400/20' :
                        'bg-slate-400/10 text-slate-400 ring-slate-400/20'
                      }`}>
                        {f.severity}
                      </span>
                    </td>
                    <td className="px-3 py-4 text-sm text-gray-300 max-w-sm lg:max-w-lg">
                      <div className="font-medium text-white mb-1">{f.title}</div>
                      <div className="text-xs text-gray-500 line-clamp-2" title={f.description}>{f.description}</div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-4 text-sm text-gray-300">
                      {f.technique_id && (
                        <div className="flex flex-col gap-1">
                          <span className="font-mono text-indigo-400 font-semibold">{f.technique_id}</span>
                          <span className="text-gray-500 text-xs">{f.tactic}</span>
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-4 text-sm text-gray-400 font-medium">{f.category}</td>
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
