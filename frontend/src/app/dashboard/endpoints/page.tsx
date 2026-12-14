"use client";
import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Plus, Play, Trash2, FileText, Server, MemoryStick, CheckCircle2, AlertTriangle, RefreshCw } from 'lucide-react';
import { useEiraData } from '@/hooks/useEiraData';
import { useToast } from '@/components/toast';
import { ScanAllButton } from '@/components/ScanAllButton';
import { Button, Card, EmptyState, Field, PageHeader, Skeleton, StatusBadge, inputClass, th, td } from '@/components/ui';
import { DeepScanReadiness, Endpoint, Scan, api, fetchDeepScanReadiness, notifyScansChanged, parseTimestamp, timeAgo, formatTimestamp, openScanLog } from '@/lib/api';

const EMPTY_FORM = { hostname: '', ip_address: '', username: '', password: '' };

export default function EndpointsPage() {
  const { token, endpoints, scans, loading, error, refresh } = useEiraData();
  const toast = useToast();
  const [form, setForm] = useState(EMPTY_FORM);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [deep, setDeep] = useState<DeepScanReadiness | null>(null);
  const [checkingDeep, setCheckingDeep] = useState(false);

  const checkDeep = useCallback(async () => {
    setCheckingDeep(true);
    try {
      setDeep(await fetchDeepScanReadiness(token));
    } catch (err) {
      setDeep({ Ready: false, Problems: [`Couldn't check: ${(err as Error).message}`] });
    } finally {
      setCheckingDeep(false);
    }
  }, [token]);

  useEffect(() => {
    let cancelled = false;
    fetchDeepScanReadiness(token)
      .then(r => { if (!cancelled) setDeep(r); })
      .catch(err => { if (!cancelled) setDeep({ Ready: false, Problems: [`Couldn't check: ${(err as Error).message}`] }); });
    return () => { cancelled = true; };
  }, [token]);

  const isLocal = (ep: Endpoint) =>
    (deep?.LocalHostNames ?? []).some(n => n.toLowerCase() === ep.hostname.toLowerCase());

  const latestScan = useMemo(() => {
    const map = new Map<number, Scan>();
    for (const s of scans) {
      const cur = map.get(s.endpoint_id);
      if (!cur || parseTimestamp(s.timestamp) > parseTimestamp(cur.timestamp)) map.set(s.endpoint_id, s);
    }
    return map;
  }, [scans]);

  const addEndpoint = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await api<Endpoint>('/endpoints/', token, {
        method: 'POST',
        body: JSON.stringify({
          hostname: form.hostname.trim(),
          ip_address: form.ip_address.trim() || null,
          username: form.username.trim() || null,
          password: form.password || null,
        }),
      });
      toast(`Added ${form.hostname.trim()}`);
      setForm(EMPTY_FORM);
      refresh();
    } catch (err) {
      toast(`Couldn't add endpoint: ${(err as Error).message}`, 'error');
    } finally {
      setSaving(false);
    }
  };

  const scanOne = async (ep: Endpoint, withMemory = false) => {
    if (withMemory && !window.confirm(
      `Run a deep scan of ${ep.hostname}?\n\n` +
      `EIRA will copy all ${deep?.RamGB ?? ''} GB of RAM to ${deep?.ImageDirectory ?? 'disk'} and analyze it with Volatility 3. ` +
      `This usually takes 20–60 minutes and slows the computer while it runs. ` +
      `The memory copy contains passwords and other secrets; it is readable only by administrators and is deleted when the analysis finishes.`
    )) return;
    setBusyId(ep.id);
    try {
      await api<Scan>('/scans/', token, { method: 'POST', body: JSON.stringify({ endpoint_id: ep.id, deep: withMemory }) });
      toast(`${withMemory ? 'Deep scan' : 'Scan'} started on ${ep.hostname}`);
      notifyScansChanged();
    } catch (err) {
      toast(`Couldn't start scan: ${(err as Error).message}`, 'error');
    } finally {
      setBusyId(null);
    }
  };

  const remove = async (ep: Endpoint) => {
    const scanCount = scans.filter(s => s.endpoint_id === ep.id).length;
    const history = scanCount
      ? ` This also permanently deletes its ${scanCount} scan${scanCount === 1 ? ' and its' : 's and their'} findings.`
      : '';
    if (!window.confirm(`Remove ${ep.hostname} from EIRA?${history}`)) return;
    setBusyId(ep.id);
    try {
      await api(`/endpoints/${ep.id}`, token, { method: 'DELETE' });
      toast(`Removed ${ep.hostname}`);
      refresh();
    } catch (err) {
      toast(`Couldn't remove endpoint: ${(err as Error).message}`, 'error');
    } finally {
      setBusyId(null);
    }
  };

  const set = (k: keyof typeof EMPTY_FORM) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm(f => ({ ...f, [k]: e.target.value }));

  return (
    <>
      <PageHeader
        title="Endpoints"
        description="Windows hosts EIRA reaches over WinRM to collect telemetry and run detections."
        actions={<ScanAllButton token={token} endpointCount={endpoints.length} />}
      />

      {error && (
        <div className="mb-6 rounded-lg border border-danger/30 bg-danger/5 px-4 py-3 text-[13px] text-danger">
          Couldn’t load endpoints ({error}).
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[1fr_300px]">
        <Card title={<>Registered endpoints <span className="ml-1 text-fg-subtle font-normal">{loading ? '' : endpoints.length}</span></>}>
          {loading ? (
            <div className="p-4 space-y-3">{[0, 1, 2].map(i => <Skeleton key={i} className="h-6" />)}</div>
          ) : endpoints.length === 0 ? (
            <EmptyState icon={<Server size={20} />} title="No endpoints yet"
              description="Add a host with the form to start scanning it." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full whitespace-nowrap">
                <thead className="border-b border-line">
                  <tr>
                    <th className={th}>Hostname</th>
                    <th className={th}>Address</th>
                    <th className={th}>WinRM user</th>
                    <th className={th}>Last scan</th>
                    <th className={`${th} text-right`}><span className="sr-only">Actions</span></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {endpoints.map(ep => {
                    const last = latestScan.get(ep.id);
                    const running = last?.status === 'running' || last?.status === 'pending';
                    return (
                      <tr key={ep.id} className="group hover:bg-raised/50">
                        <td className={`${td} font-medium`}>{ep.hostname}</td>
                        <td className={`${td} font-mono text-xs text-fg-muted`}>{ep.ip_address ?? '—'}</td>
                        <td className={`${td} font-mono text-xs text-fg-muted`}>{ep.username ?? <span className="font-sans text-fg-subtle">Current user</span>}</td>
                        <td className={td}>
                          {last ? (
                            <div className="flex items-center gap-3">
                              <StatusBadge status={last.status} />
                              {last.deep && <span className="rounded border border-line px-1.5 py-px text-[11px] text-fg-muted">Deep</span>}
                              <span className="text-xs text-fg-subtle" title={formatTimestamp(last.timestamp)}>{timeAgo(last.timestamp)}</span>
                            </div>
                          ) : <span className="text-xs text-fg-subtle">Never scanned</span>}
                        </td>
                        <td className={`${td} text-right`}>
                          <div className="inline-flex items-center gap-1">
                            {last && (
                              <button type="button" onClick={() => openScanLog(last.id, token).catch(err => console.error(err))}
                                className="inline-flex items-center gap-1 h-7 px-2 rounded-md text-xs text-fg-muted hover:text-fg hover:bg-raised">
                                <FileText size={13} /> Log
                              </button>
                            )}
                            <Button size="sm" icon={<Play size={12} />} loading={busyId === ep.id} disabled={running}
                              onClick={() => scanOne(ep)}>
                              {running ? 'Scanning' : 'Scan'}
                            </Button>
                            {isLocal(ep) && (
                              <Button size="sm" icon={<MemoryStick size={12} />} disabled={running || busyId === ep.id || !deep?.Ready}
                                title={deep?.Ready ? 'Scan plus memory forensics' : 'Deep scan not ready; see the Memory deep scan panel'}
                                onClick={() => scanOne(ep, true)}>
                                Deep scan
                              </Button>
                            )}
                            <Button size="sm" variant="ghost" aria-label={`Remove ${ep.hostname}`} title="Remove endpoint"
                              disabled={busyId === ep.id} onClick={() => remove(ep)}
                              className="hover:!text-danger" icon={<Trash2 size={13} />} />
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <div className="space-y-6">
        <Card title="Add endpoint" bodyClassName="p-4">
          <form className="space-y-3.5" onSubmit={addEndpoint}>
            <Field label="Hostname">
              <input required value={form.hostname} onChange={set('hostname')} placeholder="WORKSTATION-01" className={inputClass} />
            </Field>
            <Field label="IP address" hint="Optional if the hostname resolves.">
              <input value={form.ip_address} onChange={set('ip_address')} placeholder="192.168.1.100" className={`${inputClass} font-mono`} />
            </Field>
            <Field label="WinRM username" hint="Leave blank to use the account running EIRA.">
              <input value={form.username} onChange={set('username')} placeholder={'DOMAIN\\Administrator'} autoComplete="off" className={inputClass} />
            </Field>
            <Field label="WinRM password">
              <input type="password" value={form.password} onChange={set('password')} autoComplete="new-password" className={inputClass} />
            </Field>
            <Button type="submit" variant="primary" className="w-full" icon={<Plus size={14} />} loading={saving}>
              Add endpoint
            </Button>
          </form>
        </Card>

        <Card title="Memory deep scan" bodyClassName="p-4 space-y-3 text-[13px]">
          <p className="text-fg-muted">
            Captures this computer’s RAM and analyzes it with Volatility 3 for hidden processes, hidden drivers,
            kernel hooks and injected code that live checks can’t see.
          </p>
          {!deep ? (
            <Skeleton className="h-5" />
          ) : deep.Ready ? (
            <p className="flex items-center gap-2 text-ok"><CheckCircle2 size={14} /> Ready on this computer</p>
          ) : (
            <div className="space-y-2">
              <p className="flex items-center gap-2 text-warn"><AlertTriangle size={14} /> Not ready</p>
              <ul className="list-disc space-y-1 pl-5 text-fg-muted">
                {deep.Problems.map(p => <li key={p}>{p}</li>)}
              </ul>
              <p className="text-xs text-fg-subtle">
                Install the tools from an administrator PowerShell 7 window with{' '}
                <code className="font-mono text-fg-muted">Scripts\Install-DeepScanTools.ps1</code>, then start the EIRA backend as administrator.
              </p>
            </div>
          )}
          <Button size="sm" variant="ghost" icon={<RefreshCw size={12} />} loading={checkingDeep} onClick={checkDeep}>
            Check again
          </Button>
        </Card>
        </div>
      </div>
    </>
  );
}
