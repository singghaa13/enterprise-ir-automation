"use client";
import React, { useState, useCallback } from 'react';
import { useAuth } from '@/context/AuthContext';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useVoiceCommand } from '@/hooks/useVoiceCommand';
import { Mic, MicOff, Activity } from 'lucide-react';

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { logout, token } = useAuth();
  const pathname = usePathname();
  const [voiceLog, setVoiceLog] = useState<string>('');

  const triggerGlobalScan = useCallback(async () => {
    if (!token) return;
    try {
      setVoiceLog('> SCANS INITIATED');
      setTimeout(() => setVoiceLog(''), 3000);
      await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000'}/scans/global`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` }
      });
      // Optionally trigger a page reload or state update if needed, but since it polls/fetches on load it's fine.
      // EIRA endpoints page will show the new scans.
    } catch (e) {
      console.error(e);
      setVoiceLog('> ERROR: SCAN FAILED');
      setTimeout(() => setVoiceLog(''), 3000);
    }
  }, [token]);

  const { isListening, isSupported, transcript, toggleListening } = useVoiceCommand({
    targetCommand: 'eira scan the system',
    onCommand: triggerGlobalScan
  });

  const getLinkClasses = (isActive: boolean) => {
    return `block py-3 px-4 transition-colors text-sm font-semibold tracking-wider font-mono border-l-[4px] ${
      isActive 
        ? 'bg-surface-high border-cyberblue text-[#e0e3e5]' 
        : 'border-transparent text-[#bac9cc] hover:bg-surface-base hover:text-white'
    }`;
  };

  return (
    <div className="flex h-screen bg-background-hud text-[#e0e3e5]">
      <aside className="w-68 bg-surface-low flex flex-col shadow-[4px_0_24px_rgba(0,0,0,0.5)] z-20 transition-all">
        <div className="h-20 flex items-center px-8 border-b-0">
          <h1 className="text-2xl font-black font-mono tracking-widest text-cyberblue uppercase">EIRA_CMD</h1>
        </div>
        <nav className="flex-1 py-8 flex flex-col gap-2">
          <Link href="/dashboard" className={getLinkClasses(pathname === '/dashboard')}>
            OVERVIEW
          </Link>
          <Link href="/dashboard/endpoints" className={getLinkClasses(pathname?.startsWith('/dashboard/endpoints'))}>
            ENDPOINTS & SCANS
          </Link>
          <Link href="/dashboard/findings" className={getLinkClasses(pathname === '/dashboard/findings')}>
            ALL FINDINGS
          </Link>
        </nav>
        
        <div className="px-6 mb-4">
          <button 
            onClick={isSupported ? toggleListening : () => alert('Browser does not support Web Speech API. Please use Chrome or Edge.')}
            className={`w-full p-4 border flex flex-col items-center justify-center gap-2 transition-all group ${
              isListening 
                ? 'border-cyberblue bg-cyberblue/10 shadow-[0_0_15px_rgba(0,229,255,0.2)]' 
                : !isSupported 
                ? 'border-surface-light bg-surface-base/50 opacity-50 cursor-not-allowed'
                : 'border-surface-light bg-surface-base hover:border-cyberblue/50'
            }`}
          >
            {isListening ? (
              <Activity className="text-cyberblue animate-pulse" size={24} />
            ) : (
              <Mic className={!isSupported ? 'text-[#849396]' : 'text-[#bac9cc] group-hover:text-cyberblue transition-colors'} size={24} />
            )}
            <div className="text-center font-mono">
              <div className={`text-[10px] font-bold uppercase tracking-widest ${isListening ? 'text-cyberblue' : !isSupported ? 'text-[#849396]' : 'text-[#bac9cc]'}`}>
                {isListening ? 'Voice Link Active' : !isSupported ? 'Voice Unsupported' : 'Enable Voice Link'}
              </div>
            </div>
          </button>
        </div>

        <div className="p-4 mt-auto">
          <button onClick={logout} className="w-full px-4 py-3 text-xs font-bold uppercase tracking-widest text-[#ffb4ab] hover:bg-[#93000a] hover:text-white transition-colors text-left border-l-[4px] border-transparent hover:border-[#ffb4ab]">
            SIGN OUT [X]
          </button>
        </div>
      </aside>
      
      <main className="flex-1 overflow-auto bg-background-hud flex flex-col relative">
        <header className="h-20 bg-background-hud/80 backdrop-blur-md flex items-center justify-between px-10 sticky top-0 z-10 border-b border-surface-light/30">
          <h2 className="text-sm font-bold text-[#bac9cc] uppercase tracking-[0.2em] flex items-center gap-4">
            SYSTEM / {pathname.split('/').pop() || 'Dashboard'}
            
            {isListening && (
              <span className="flex items-center gap-2 text-xs text-cyberblue bg-cyberblue/10 px-3 py-1 ml-4 border border-cyberblue/30 shadow-[0_0_10px_rgba(0,229,255,0.1)]">
                <Activity size={12} className="animate-pulse" />
                LISTENING
              </span>
            )}
            
            {voiceLog && (
              <span className="text-xs text-[#ffb4ab] animate-pulse ml-4 font-mono font-bold tracking-widest">
                {voiceLog}
              </span>
            )}
          </h2>
          
          <div className="flex items-center gap-4">
            {transcript && isListening && (
              <div className="text-xs text-cyberblue/80 font-mono italic">
                "{transcript}"
              </div>
            )}
          </div>
        </header>
        <div className="p-10 flex-1">
          {children}
        </div>
      </main>
    </div>
  );
}
