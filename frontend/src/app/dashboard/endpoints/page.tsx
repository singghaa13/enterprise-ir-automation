"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';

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

  return (
    <div className="space-y-8">
      {/* Add Endpoint Form */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-lg">
        <h3 className="text-lg font-medium text-white mb-4">Add Target Endpoint</h3>
        <form onSubmit={handleAdd} className="flex flex-col gap-4 max-w-2xl">
          <div className="flex gap-4">
            <div className="flex-1">
              <label className="block text-sm font-medium text-gray-400 mb-1">Hostname (Required)</label>
              <input 
                required
                value={newHost}
                onChange={(e) => setNewHost(e.target.value)}
                className="block w-full rounded-md border-0 bg-gray-800 py-2 px-3 text-white ring-1 ring-inset ring-gray-700 focus:ring-2 focus:ring-indigo-500 sm:text-sm" 
                placeholder="e.g. WORKSTATION-01" 
              />
            </div>
            <div className="flex-1">
              <label className="block text-sm font-medium text-gray-400 mb-1">IP Address (Optional)</label>
              <input 
                value={newIp}
                onChange={(e) => setNewIp(e.target.value)}
                className="block w-full rounded-md border-0 bg-gray-800 py-2 px-3 text-white ring-1 ring-inset ring-gray-700 focus:ring-2 focus:ring-indigo-500 sm:text-sm" 
                placeholder="192.168.1.100" 
              />
            </div>
          </div>
          <div className="flex gap-4 items-end">
            <div className="flex-1">
              <label className="block text-sm font-medium text-gray-400 mb-1">Username (Optional)</label>
              <input 
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                className="block w-full rounded-md border-0 bg-gray-800 py-2 px-3 text-white ring-1 ring-inset ring-gray-700 focus:ring-2 focus:ring-indigo-500 sm:text-sm" 
                placeholder="Administrator" 
              />
            </div>
            <div className="flex-1">
              <label className="block text-sm font-medium text-gray-400 mb-1">Password (Optional)</label>
              <input 
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                type="password"
                className="block w-full rounded-md border-0 bg-gray-800 py-2 px-3 text-white ring-1 ring-inset ring-gray-700 focus:ring-2 focus:ring-indigo-500 sm:text-sm" 
                placeholder="••••••••" 
              />
            </div>
            <button type="submit" className="bg-indigo-600 hover:bg-indigo-500 text-white px-4 py-2 rounded-md text-sm font-semibold transition-colors">
              Add Endpoint
            </button>
          </div>
        </form>
      </div>

      {/* Endpoints Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl shadow-lg overflow-hidden">
        <table className="min-w-full divide-y divide-gray-800">
          <thead className="bg-gray-900/50">
            <tr>
              <th className="py-3.5 pl-4 pr-3 text-left text-sm font-semibold text-white">Hostname</th>
              <th className="px-3 py-3.5 text-left text-sm font-semibold text-white">IP Address</th>
              <th className="px-3 py-3.5 text-left text-sm font-semibold text-white">Latest Scan Status</th>
              <th className="relative py-3.5 pl-3 pr-4 sm:pr-6">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800 bg-gray-900">
            {loading ? (
              <tr><td colSpan={4} className="p-4 text-center text-gray-400">Loading endpoints...</td></tr>
            ) : endpoints.length === 0 ? (
              <tr><td colSpan={4} className="p-4 text-center text-gray-400">No endpoints registered.</td></tr>
            ) : (
              endpoints.map((ep) => {
                const epScans = scans.filter(s => s.endpoint_id === ep.id).sort((a,b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
                const latestScan = epScans[0];
                return (
                  <tr key={ep.id}>
                    <td className="whitespace-nowrap py-4 pl-4 pr-3 text-sm font-medium text-white">{ep.hostname}</td>
                    <td className="whitespace-nowrap px-3 py-4 text-sm text-gray-300">{ep.ip_address || 'N/A'}</td>
                    <td className="whitespace-nowrap px-3 py-4 text-sm">
                      {latestScan ? (
                        <span className={`inline-flex items-center rounded-md px-2 py-1 text-xs font-medium ring-1 ring-inset ${
                          latestScan.status === 'completed' ? 'bg-green-400/10 text-green-400 ring-green-400/20' :
                          latestScan.status === 'running' ? 'bg-yellow-400/10 text-yellow-500 ring-yellow-400/20' :
                          'bg-red-400/10 text-red-400 ring-red-400/20'
                        }`}>
                          {latestScan.status}
                        </span>
                      ) : (
                        <span className="text-gray-500">No scans</span>
                      )}
                    </td>
                    <td className="relative whitespace-nowrap py-4 pl-3 pr-4 text-right text-sm font-medium sm:pr-6 space-x-3">
                      {latestScan && (
                        <a 
                          href={`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans/${latestScan.id}/log`} 
                          target="_blank" 
                          rel="noopener noreferrer"
                          className="text-gray-400 hover:text-gray-300"
                        >
                          View Log
                        </a>
                      )}
                      <button onClick={() => handleScan(ep.id)} className="text-indigo-400 hover:text-indigo-300">Run Scan</button>
                      <button onClick={() => handleDelete(ep.id)} className="text-red-400 hover:text-red-300">Delete</button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
