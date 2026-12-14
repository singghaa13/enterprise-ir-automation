"use client";
import React, { useCallback, useEffect } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { LayoutDashboard, Server, ShieldAlert, Mic, MicOff, LogOut, ShieldCheck } from 'lucide-react';
import { useAuth } from '@/context/AuthContext';
import { useVoiceCommand } from '@/hooks/useVoiceCommand';
import { ToastProvider, useToast } from '@/components/toast';
import { startGlobalScan, notifyScansChanged } from '@/lib/api';

const NAV = [
  { href: '/dashboard', label: 'Overview', icon: LayoutDashboard, match: (p: string) => p === '/dashboard' },
  { href: '/dashboard/endpoints', label: 'Endpoints', icon: Server, match: (p: string) => p.startsWith('/dashboard/endpoints') },
  { href: '/dashboard/findings', label: 'Findings', icon: ShieldAlert, match: (p: string) => p.startsWith('/dashboard/findings') },
];

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { token, ready } = useAuth();
  const router = useRouter();

  // The dashboard needs a signed-in user; send everyone else to the sign-in page.
  useEffect(() => {
    if (ready && !token) router.replace('/');
  }, [ready, token, router]);

  if (!ready || !token) return null;

  return (
    <ToastProvider>
      <Shell>{children}</Shell>
    </ToastProvider>
  );
}

function Shell({ children }: { children: React.ReactNode }) {
  const { logout, token } = useAuth();
  const pathname = usePathname() ?? '';
  const toast = useToast();

  const triggerGlobalScan = useCallback(async () => {
    if (!token) return;
    try {
      const scans = await startGlobalScan(token);
      toast(`Voice command: scan started on ${scans.length} endpoint${scans.length === 1 ? '' : 's'}`);
      notifyScansChanged();
    } catch (e) {
      toast(`Voice command failed: ${(e as Error).message}`, 'error');
    }
  }, [token, toast]);

  const { isListening, isSupported, transcript, toggleListening } = useVoiceCommand({
    targetCommand: 'eira scan the system',
    onCommand: triggerGlobalScan,
  });

  return (
    <div className="flex h-screen bg-canvas text-fg">
      <aside className="w-56 shrink-0 border-r border-line bg-panel flex flex-col">
        <div className="h-14 flex items-center gap-2 px-4 border-b border-line">
          <div className="size-6 rounded-md bg-accent/15 text-accent grid place-items-center">
            <ShieldCheck size={14} />
          </div>
          <span className="font-semibold tracking-tight">EIRA</span>
          <span className="ml-auto text-[11px] text-fg-subtle">IR console</span>
        </div>

        <nav className="flex-1 p-2 space-y-0.5">
          {NAV.map(({ href, label, icon: Icon, match }) => {
            const active = match(pathname);
            return (
              <Link
                key={href}
                href={href}
                aria-current={active ? 'page' : undefined}
                className={`flex items-center gap-2.5 h-8 px-2.5 rounded-md text-[13px] transition-colors ${
                  active ? 'bg-raised text-fg font-medium' : 'text-fg-muted hover:text-fg hover:bg-raised/60'
                }`}
              >
                <Icon size={15} className={active ? 'text-fg' : 'text-fg-subtle'} />
                {label}
              </Link>
            );
          })}
        </nav>

        <div className="p-2 border-t border-line space-y-0.5">
          <button
            onClick={toggleListening}
            disabled={!isSupported}
            title={isSupported ? undefined : 'Voice commands need Chrome or Edge'}
            className={`w-full flex items-center gap-2.5 h-8 px-2.5 rounded-md text-[13px] transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${
              isListening ? 'bg-accent/10 text-fg' : 'text-fg-muted hover:text-fg hover:bg-raised/60'
            }`}
          >
            {isListening ? <Mic size={15} className="text-accent" /> : <MicOff size={15} className="text-fg-subtle" />}
            <span className="flex-1 text-left">
              {!isSupported ? 'Voice unavailable' : isListening ? 'Voice on' : 'Voice off'}
            </span>
            <span
              aria-hidden
              className={`relative h-4 w-7 rounded-full transition-colors ${isListening ? 'bg-accent' : 'bg-line-strong'}`}
            >
              <span className={`absolute top-0.5 size-3 rounded-full bg-white transition-all ${isListening ? 'left-3.5' : 'left-0.5'}`} />
            </span>
          </button>
          {isListening && (
            <p className="px-2.5 pb-1 text-[11px] leading-snug text-fg-subtle">
              Say “EIRA, scan the system” to scan all endpoints.
            </p>
          )}
          <button
            onClick={logout}
            className="w-full flex items-center gap-2.5 h-8 px-2.5 rounded-md text-[13px] text-fg-muted hover:text-fg hover:bg-raised/60 transition-colors"
          >
            <LogOut size={15} className="text-fg-subtle" />
            Sign out
          </button>
        </div>
      </aside>

      <main className="flex-1 overflow-auto">
        {isListening && (
          <div className="sticky top-0 z-10 flex items-center gap-2 h-9 px-8 border-b border-line bg-canvas/90 backdrop-blur text-xs text-fg-muted">
            <span className="relative flex size-2">
              <span className="absolute inline-flex size-full rounded-full bg-accent opacity-60 animate-ping" />
              <span className="relative inline-flex size-2 rounded-full bg-accent" />
            </span>
            Listening
            {transcript && <span className="ml-2 truncate text-fg-subtle">“{transcript}”</span>}
          </div>
        )}
        <div className="mx-auto max-w-6xl px-8 py-8">{children}</div>
      </main>
    </div>
  );
}
