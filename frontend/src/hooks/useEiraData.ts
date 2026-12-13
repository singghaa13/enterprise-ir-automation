"use client";
import { useCallback, useEffect, useState } from 'react';
import { useAuth } from '@/context/AuthContext';
import { Endpoint, Scan, fetchEndpoints, fetchScans, SCANS_CHANGED } from '@/lib/api';

const POLL_WHILE_RUNNING_MS = 5000;

/** Loads endpoints and scans, refreshes when scans are started anywhere, and polls while any scan is running. */
export function useEiraData() {
  const { token } = useAuth();
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!token) return;
    try {
      const [eps, scs] = await Promise.all([fetchEndpoints(token), fetchScans(token)]);
      setEndpoints(eps);
      setScans(scs);
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    refresh();
    window.addEventListener(SCANS_CHANGED, refresh);
    return () => window.removeEventListener(SCANS_CHANGED, refresh);
  }, [refresh]);

  const anyRunning = scans.some(s => s.status === 'running' || s.status === 'pending');
  useEffect(() => {
    if (!anyRunning) return;
    const id = setInterval(refresh, POLL_WHILE_RUNNING_MS);
    return () => clearInterval(id);
  }, [anyRunning, refresh]);

  return { token, endpoints, scans, loading, error, refresh };
}
