"use client";
import React, { useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';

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
    <div className="space-y-6">
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-lg">
          <h3 className="text-gray-400 text-sm font-medium mb-1">Total Endpoints</h3>
          <p className="text-3xl font-bold text-white">{loading ? '-' : stats.endpoints}</p>
        </div>
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 shadow-lg">
          <h3 className="text-gray-400 text-sm font-medium mb-1">Total Scans Run</h3>
          <p className="text-3xl font-bold text-white">{loading ? '-' : stats.scans}</p>
        </div>
        <div className="bg-gray-900 border border-red-900/50 rounded-xl p-6 shadow-lg">
          <h3 className="text-red-400/80 text-sm font-medium mb-1">High/Critical Findings</h3>
          <p className="text-3xl font-bold text-red-500">{loading ? '-' : stats.high_findings}</p>
        </div>
      </div>
      
      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden shadow-lg mt-8">
        <div className="px-6 py-5 border-b border-gray-800">
          <h3 className="text-base font-semibold leading-6 text-white">System Status</h3>
        </div>
        <div className="p-6">
          <p className="text-gray-400">EIRA platform is active. Navigate to Endpoints to register systems and initiate scans.</p>
        </div>
      </div>
    </div>
  );
}
