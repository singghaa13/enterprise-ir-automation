"use client";
import React from 'react';
import { useAuth } from '@/context/AuthContext';
import Link from 'next/link';
import { usePathname } from 'next/navigation';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { logout } = useAuth();
  const pathname = usePathname();

  return (
    <div className="flex h-screen bg-gray-950">
      <aside className="w-64 bg-gray-900 border-r border-gray-800 flex flex-col">
        <div className="h-16 flex items-center px-6 border-b border-gray-800">
          <h1 className="text-xl font-bold font-mono tracking-wider text-indigo-400">EIRA</h1>
        </div>
        <nav className="flex-1 px-4 py-6 space-y-2">
          <Link href="/dashboard" className={`block px-4 py-2 rounded-md ${pathname === '/dashboard' ? 'bg-indigo-600/10 text-indigo-400' : 'text-gray-400 hover:bg-gray-800'}`}>
            Overview
          </Link>
          <Link href="/dashboard/endpoints" className={`block px-4 py-2 rounded-md ${pathname?.startsWith('/dashboard/endpoints') ? 'bg-indigo-600/10 text-indigo-400' : 'text-gray-400 hover:bg-gray-800'}`}>
            Endpoints & Scans
          </Link>
          <Link href="/dashboard/findings" className={`block px-4 py-2 rounded-md ${pathname === '/dashboard/findings' ? 'bg-indigo-600/10 text-indigo-400' : 'text-gray-400 hover:bg-gray-800'}`}>
            All Findings
          </Link>
        </nav>
        <div className="p-4 border-t border-gray-800">
          <button onClick={logout} className="w-full px-4 py-2 text-sm text-red-400 hover:bg-red-400/10 rounded-md transition-colors text-left">
            Sign out
          </button>
        </div>
      </aside>
      <main className="flex-1 overflow-auto bg-gray-950">
        <header className="h-16 border-b border-gray-800 bg-gray-900/50 backdrop-blur flex items-center px-8 sticky top-0 z-10">
          <h2 className="text-lg font-medium text-gray-200 capitalize">
            {pathname.split('/').pop() || 'Dashboard'}
          </h2>
        </header>
        <div className="p-8">
          {children}
        </div>
      </main>
    </div>
  );
}
