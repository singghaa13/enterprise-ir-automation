export const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';

export interface Endpoint {
  id: number;
  hostname: string;
  ip_address: string | null;
  description: string | null;
  username: string | null;
}

export interface Finding {
  id: number;
  scan_id: number;
  category: string | null;
  title: string | null;
  severity: string | null;
  technique_id: string | null;
  technique_name: string | null;
  tactic: string | null;
  description: string | null;
  recommendation: string | null;
}

export interface Scan {
  id: number;
  endpoint_id: number;
  status: 'pending' | 'running' | 'completed' | 'failed' | string;
  deep?: boolean;
  timestamp: string;
  findings: Finding[];
}

/** Whether a memory-forensics deep scan can run on the machine hosting EIRA. */
export interface DeepScanReadiness {
  Ready: boolean;
  Problems: string[];
  IsAdmin?: boolean;
  RamGB?: number;
  FreeGB?: number | null;
  ImageDirectory?: string;
  LocalHostNames?: string[];
}

export async function api<T>(path: string, token: string | null, init: RequestInit = {}): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...init.headers,
    },
  });
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail);
    } catch {}
    throw new Error(detail);
  }
  return res.status === 204 ? (undefined as T) : res.json();
}

export const fetchEndpoints = (token: string | null) => api<Endpoint[]>('/endpoints/', token);
export const fetchScans = (token: string | null) => api<Scan[]>('/scans/?limit=1000', token);
export const fetchDeepScanReadiness = (token: string | null) => api<DeepScanReadiness>('/scans/deep/readiness', token);
export const startGlobalScan = (token: string | null) => api<Scan[]>('/scans/global', token, { method: 'POST' });

// Fired after anything that creates scans, so every open view can refresh.
export const SCANS_CHANGED = 'eira:scans-changed';
export const notifyScansChanged = () => window.dispatchEvent(new Event(SCANS_CHANGED));

// The backend stores naive UTC timestamps.
export const parseTimestamp = (ts: string) => new Date(/[zZ]|[+-]\d\d:\d\d$/.test(ts) ? ts : `${ts}Z`);

export function timeAgo(ts: string): string {
  const seconds = Math.round((Date.now() - parseTimestamp(ts).getTime()) / 1000);
  if (seconds < 45) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ago`;
  return parseTimestamp(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export const formatTimestamp = (ts: string) =>
  parseTimestamp(ts).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export const SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info'] as const;

export const severityRank = (s: string | null) => {
  const i = SEVERITY_ORDER.findIndex(x => x.toLowerCase() === (s ?? '').toLowerCase());
  return i === -1 ? SEVERITY_ORDER.length : i;
};
