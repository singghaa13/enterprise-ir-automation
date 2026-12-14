"use client";
import React, { useMemo } from 'react';
import Link from 'next/link';
import { ArrowRight, ShieldCheck, Server, FileText } from 'lucide-react';
import { useEiraData } from '@/hooks/useEiraData';
import { Card, PageHeader, StatusBadge, EmptyState, Skeleton, SEVERITY_STYLES, th, td } from '@/components/ui';
import { ScanAllButton } from '@/components/ScanAllButton';
import { API_URL, SEVERITY_ORDER, parseTimestamp, timeAgo, formatTimestamp, openScanLog } from '@/lib/api';

export default function OverviewPage() {
  const { token, endpoints, scans, loading, error } = useEiraData();

  const data = useMemo(() => {
    const findings = scans.flatMap(s => s.findings ?? []);
    const bySeverity = SEVERITY_ORDER.map(sev => ({
      sev,
      count: findings.filter(f => (f.severity ?? 'Info').toLowerCase() === sev.toLowerCase()).length,
    }));
    const tactics = Object.entries(
      findings.reduce<Record<string, number>>((acc, f) => {
        if (f.tactic) acc[f.tactic] = (acc[f.tactic] ?? 0) + 1;
        return acc;
      }, {})
    ).sort((a, b) => b[1] - a[1]).slice(0, 5);
    const recent = [...scans]
      .sort((a, b) => parseTimestamp(b.timestamp).getTime() - parseTimestamp(a.timestamp).getTime())
      .slice(0, 8);
    const running = scans.filter(s => s.status === 'running' || s.status === 'pending').length;
    const failed = scans.filter(s => s.status === 'failed').length;
    const urgent = bySeverity[0].count + bySeverity[1].count;
    return { findings, bySeverity, tactics, recent, running, failed, urgent, last: recent[0] };
  }, [scans]);

  const hostFor = (id: number) => endpoints.find(e => e.id === id)?.hostname ?? `Endpoint #${id}`;

  return (
    <>
      <PageHeader
        title="Overview"
        description="Incident response activity across your registered endpoints."
        actions={<ScanAllButton token={token} endpointCount={endpoints.length} />}
      />

      {error && (
        <div className="mb-6 rounded-lg border border-danger/30 bg-danger/5 px-4 py-3 text-[13px] text-danger">
          Couldn’t reach the EIRA API ({error}). Check that the backend is running on {API_URL}.
        </div>
      )}

      <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-line bg-line sm:grid-cols-2 lg:grid-cols-4 mb-6">
        <Stat label="Endpoints" loading={loading} value={endpoints.length}
          sub={endpoints.length ? `${new Set(scans.map(s => s.endpoint_id)).size} scanned at least once` : 'None registered'} />
        <Stat label="Scans run" loading={loading} value={scans.length}
          sub={data.running ? `${data.running} in progress` : data.last ? `Last ${timeAgo(data.last.timestamp)}` : 'No scans yet'} />
        <Stat label="Critical & high findings" loading={loading} value={data.urgent}
          tone={data.urgent ? 'danger' : undefined}
          sub={`${data.findings.length} findings total`} />
        <Stat label="Failed scans" loading={loading} value={data.failed}
          tone={data.failed ? 'warn' : undefined}
          sub={data.failed ? 'Check scan logs' : 'All scans completed'} />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <Card
          className="lg:col-span-2"
          title="Recent scans"
          actions={<Link href="/dashboard/endpoints" className="text-xs text-fg-muted hover:text-fg inline-flex items-center gap-1">All endpoints <ArrowRight size={12} /></Link>}
        >
          {loading ? (
            <div className="p-4 space-y-3">{[0, 1, 2, 3].map(i => <Skeleton key={i} className="h-5" />)}</div>
          ) : data.recent.length === 0 ? (
            <EmptyState icon={<Server size={20} />} title="No scans yet"
              description="Register an endpoint, then run a scan to collect telemetry and detections." />
          ) : (
            <div className="overflow-x-auto">
            <table className="w-full">
              <thead className="border-b border-line">
                <tr>
                  <th className={th}>Endpoint</th>
                  <th className={th}>Status</th>
                  <th className={th}>Findings</th>
                  <th className={th}>Started</th>
                  <th className={`${th} text-right`}><span className="sr-only">Log</span></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {data.recent.map(s => (
                  <tr key={s.id} className="hover:bg-raised/50">
                    <td className={`${td} font-medium`}>{hostFor(s.endpoint_id)}</td>
                    <td className={td}><StatusBadge status={s.status} /></td>
                    <td className={`${td} tabular-nums text-fg-muted`}>{s.findings?.length ?? 0}</td>
                    <td className={`${td} text-fg-muted`} title={formatTimestamp(s.timestamp)}>{timeAgo(s.timestamp)}</td>
                    <td className={`${td} text-right`}>
                      <button type="button" onClick={() => openScanLog(s.id, token).catch(err => console.error(err))}
                        className="inline-flex items-center gap-1 text-xs text-fg-muted hover:text-fg">
                        <FileText size={12} /> Log
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          )}
        </Card>

        <div className="space-y-6">
          <Card title="Findings by severity" bodyClassName="p-4">
            {loading ? <Skeleton className="h-24" /> : data.findings.length === 0 ? (
              <div className="flex items-start gap-3 text-[13px]">
                <ShieldCheck size={18} className="text-ok shrink-0 mt-0.5" />
                <div>
                  <p className="text-fg">No findings</p>
                  <p className="text-fg-muted mt-0.5">Completed scans haven’t flagged any detections.</p>
                </div>
              </div>
            ) : (
              <>
                <div className="flex h-2 overflow-hidden rounded-full bg-raised mb-4">
                  {data.bySeverity.filter(b => b.count).map(b => (
                    <div key={b.sev} className={SEVERITY_STYLES[b.sev.toLowerCase()].bar}
                      style={{ width: `${(b.count / data.findings.length) * 100}%` }} />
                  ))}
                </div>
                <ul className="space-y-2">
                  {data.bySeverity.map(b => (
                    <li key={b.sev} className="flex items-center gap-2 text-[13px]">
                      <span className={`size-2 rounded-sm ${SEVERITY_STYLES[b.sev.toLowerCase()].bar}`} />
                      <span className="text-fg-muted">{b.sev}</span>
                      <span className="ml-auto tabular-nums">{b.count}</span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Card>

          <Card title="Top ATT&CK tactics" bodyClassName="p-4">
            {loading ? <Skeleton className="h-16" /> : data.tactics.length === 0 ? (
              <p className="text-[13px] text-fg-muted">Tactics appear here once findings are mapped to MITRE ATT&CK.</p>
            ) : (
              <ul className="space-y-2.5">
                {data.tactics.map(([tactic, count]) => (
                  <li key={tactic} className="text-[13px]">
                    <div className="flex justify-between mb-1">
                      <span className="text-fg-muted">{tactic}</span>
                      <span className="tabular-nums">{count}</span>
                    </div>
                    <div className="h-1 rounded-full bg-raised">
                      <div className="h-1 rounded-full bg-accent/70" style={{ width: `${(count / data.tactics[0][1]) * 100}%` }} />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}

function Stat({ label, value, sub, loading, tone }: {
  label: string; value: number; sub: string; loading: boolean; tone?: 'danger' | 'warn';
}) {
  return (
    <div className="bg-panel px-4 py-4">
      <p className="text-xs text-fg-muted">{label}</p>
      {loading ? <Skeleton className="mt-2 h-7 w-12" /> : (
        <p className={`mt-1 text-2xl font-semibold tabular-nums tracking-tight ${
          tone === 'danger' ? 'text-danger' : tone === 'warn' ? 'text-warn' : 'text-fg'}`}>{value}</p>
      )}
      <p className="mt-1 text-xs text-fg-subtle">{loading ? ' ' : sub}</p>
    </div>
  );
}
