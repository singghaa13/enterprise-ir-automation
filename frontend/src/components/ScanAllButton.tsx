"use client";
import React, { useState } from 'react';
import { Play } from 'lucide-react';
import { Button } from '@/components/ui';
import { useToast } from '@/components/toast';
import { startGlobalScan, notifyScansChanged } from '@/lib/api';

export function ScanAllButton({ token, endpointCount }: { token: string | null; endpointCount: number }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  const run = async () => {
    const ok = window.confirm(
      `Run the incident response workflow on all ${endpointCount} endpoint${endpointCount === 1 ? '' : 's'}?`
    );
    if (!ok) return;
    setBusy(true);
    try {
      const scans = await startGlobalScan(token);
      toast(`Scan started on ${scans.length} endpoint${scans.length === 1 ? '' : 's'}`);
      notifyScansChanged();
    } catch (e) {
      toast(`Couldn't start scan: ${(e as Error).message}`, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Button variant="primary" icon={<Play size={14} />} loading={busy} disabled={endpointCount === 0} onClick={run}>
      Scan all endpoints
    </Button>
  );
}
