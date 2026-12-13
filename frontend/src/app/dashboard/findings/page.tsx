"use client";
import React, { useMemo, useState } from 'react';
import { ShieldCheck, ChevronRight } from 'lucide-react';
import { useEiraData } from '@/hooks/useEiraData';
import { Card, EmptyState, PageHeader, SeverityBadge, Skeleton, inputClass, th, td } from '@/components/ui';
import { SEVERITY_ORDER, severityRank, timeAgo, formatTimestamp, Finding, Scan } from '@/lib/api';

type Row = Finding & { scan: Scan; hostname: string };

export default function FindingsPage() {
  const { endpoints, scans, loading, error } = useEiraData();
  const [severity, setSeverity] = useState<string>('All');
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState<number | null>(null);

  const rows = useMemo<Row[]>(() => {
    const host = (id: number) => endpoints.find(e => e.id === id)?.hostname ?? `Endpoint #${id}`;
    return scans
      .flatMap(scan => (scan.findings ?? []).map(f => ({ ...f, scan, hostname: host(scan.endpoint_id) })))
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || b.scan.id - a.scan.id);
  }, [scans, endpoints]);

  const counts = useMemo(() => {
    const c: Record<string, number> = { All: rows.length };
    for (const s of SEVERITY_ORDER) c[s] = rows.filter(r => (r.severity ?? 'Info').toLowerCase() === s.toLowerCase()).length;
    return c;
  }, [rows]);

  const visible = rows.filter(r => {
    if (severity !== 'All' && (r.severity ?? 'Info').toLowerCase() !== severity.toLowerCase()) return false;
    if (!query) return true;
    const q = query.toLowerCase();
    return [r.title, r.description, r.technique_id, r.technique_name, r.tactic, r.category, r.hostname]
      .some(v => v?.toLowerCase().includes(q));
  });

  return (
    <>
      <PageHeader
        title="Findings"
        description="Detections from all scans, mapped to MITRE ATT&CK techniques."
      />

      {error && (
        <div className="mb-6 rounded-lg border border-danger/30 bg-danger/5 px-4 py-3 text-[13px] text-danger">
          Couldn’t load findings ({error}).
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3 mb-4">
        <div className="inline-flex rounded-md border border-line bg-panel p-0.5">
          {['All', ...SEVERITY_ORDER].map(s => (
            <button key={s} onClick={() => setSeverity(s)}
              className={`h-7 px-2.5 rounded text-xs transition-colors ${
                severity === s ? 'bg-raised text-fg font-medium' : 'text-fg-muted hover:text-fg'}`}>
              {s} <span className="ml-0.5 tabular-nums text-fg-subtle">{loading ? '' : counts[s]}</span>
            </button>
          ))}
        </div>
        <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search title, technique, host…"
          className={`${inputClass} max-w-xs`} />
      </div>

      <Card>
        {loading ? (
          <div className="p-4 space-y-3">{[0, 1, 2, 3].map(i => <Skeleton key={i} className="h-8" />)}</div>
        ) : visible.length === 0 ? (
          rows.length === 0 ? (
            <EmptyState icon={<ShieldCheck size={20} />} title="No findings"
              description={`${scans.length} scan${scans.length === 1 ? '' : 's'} completed without any detections.`} />
          ) : (
            <EmptyState title="No matching findings" description="Try a different severity or search term." />
          )
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
            <thead className="border-b border-line">
              <tr>
                <th className={`${th} w-8`}><span className="sr-only">Expand</span></th>
                <th className={th}>Severity</th>
                <th className={th}>Finding</th>
                <th className={th}>Technique</th>
                <th className={th}>Endpoint</th>
                <th className={th}>Detected</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {visible.map(f => {
                const expanded = open === f.id;
                return (
                  <React.Fragment key={f.id}>
                    <tr onClick={() => setOpen(expanded ? null : f.id)} className="cursor-pointer hover:bg-raised/50">
                      <td className={`${td} pr-0 text-fg-subtle`}>
                        <ChevronRight size={14} className={`transition-transform ${expanded ? 'rotate-90' : ''}`} />
                      </td>
                      <td className={td}><SeverityBadge severity={f.severity} /></td>
                      <td className={`${td} max-w-md`}>
                        <p className="font-medium text-fg [overflow-wrap:anywhere]">{f.title ?? 'Untitled finding'}</p>
                        {f.category && <p className="text-xs text-fg-subtle mt-0.5">{f.category}</p>}
                      </td>
                      <td className={`${td} whitespace-nowrap`}>
                        {f.technique_id ? (
                          <>
                            <a href={`https://attack.mitre.org/techniques/${f.technique_id.replace('.', '/')}/`}
                              target="_blank" rel="noopener noreferrer" onClick={e => e.stopPropagation()}
                              className="font-mono text-xs text-accent hover:underline">{f.technique_id}</a>
                            {f.tactic && <p className="text-xs text-fg-subtle mt-0.5">{f.tactic}</p>}
                          </>
                        ) : <span className="text-fg-subtle">—</span>}
                      </td>
                      <td className={`${td} whitespace-nowrap text-fg-muted`}>{f.hostname}</td>
                      <td className={`${td} whitespace-nowrap text-fg-muted`} title={formatTimestamp(f.scan.timestamp)}>
                        {timeAgo(f.scan.timestamp)}
                      </td>
                    </tr>
                    {expanded && (
                      <tr className="bg-canvas/60">
                        <td />
                        <td colSpan={5} className="px-4 pb-4 pt-1">
                          <div className="grid gap-4 md:grid-cols-2 text-[13px] leading-relaxed">
                            <div>
                              <p className="text-xs font-medium text-fg-subtle mb-1">Description</p>
                              <p className="text-fg-muted">{f.description || 'No description recorded.'}</p>
                              {f.technique_name && (
                                <p className="mt-2 text-xs text-fg-subtle">Technique: <span className="text-fg-muted">{f.technique_name}</span></p>
                              )}
                            </div>
                            <div>
                              <p className="text-xs font-medium text-fg-subtle mb-1">Recommendation</p>
                              <p className="text-fg-muted">{f.recommendation || 'No recommendation recorded.'}</p>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
            </div>
        )}
      </Card>
    </>
  );
}
