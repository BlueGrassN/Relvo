import { useEffect, useState } from 'react';
import { usePanelEvents } from '@/app/PanelEvents';
import type { NodeRow } from './dashboardApi';

interface Gauge {
  at: number;
  tcp: number;
  udp: number;
  load: number | null;
  bytes: number | null;
  mbps: number | null;
}

function counter(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function readGauge(report: Record<string, unknown>, at: number, previous?: Gauge): Gauge | null {
  const { active_tcp_conns: tcp, active_udp_sessions: udp, cpu_pct: cpu,
    nic_rx_bytes_total: rx, nic_tx_bytes_total: tx } = report;
  if (!counter(tcp) || !counter(udp)) return null;
  const bytes = counter(rx) && counter(tx) ? rx + tx : null;
  const load = typeof cpu === 'number' && Number.isFinite(cpu) && cpu >= 0 && cpu <= 100 ? cpu : null;
  const mbps = bytes !== null && previous?.bytes != null && bytes >= previous.bytes && at > previous.at
    && at - previous.at <= 90_000 ? (bytes - previous.bytes) * 8 / (at - previous.at) / 1000 : null;
  return { tcp, udp, at, bytes, load, mbps };
}

interface Snapshot {
  ids: string;
  tcp: number | null;
  udp: number | null;
  history: number[];
  gauges: Map<string, Gauge>;
}

const empty: Snapshot = { ids: '', tcp: null, udp: null, history: [], gauges: new Map() };

// Publish at a bounded cadence. Totals require a fresh sample for every online node.
export function useLiveMetrics(nodes: readonly NodeRow[]) {
  const { subscribe, connected } = usePanelEvents();
  const ids = nodes.filter(n => n.status === 'online').map(n => n.id).sort().join(',');
  const [snapshot, setSnapshot] = useState<Snapshot>(empty);
  useEffect(() => {
    if (!connected || !ids) return;
    const expected = new Set(ids.split(','));
    const gauges = new Map<string, Gauge>();
    let changed = false;
    const unsubscribe = subscribe(({ type, data }) => {
      if (type === 'resync.required') {
        gauges.clear();
        setSnapshot(empty);
        return;
      }
      if (type !== 'node.metrics' || !data || typeof data !== 'object') return;
      const report = data as Record<string, unknown>;
      const id = report.node_id;
      if (typeof id !== 'string' || !expected.has(id)) return;
      const next = readGauge(report, Date.now(), gauges.get(id));
      if (next) {
        gauges.set(id, next);
        changed = true;
      }
    });
    const timer = window.setInterval(() => {
      const now = Date.now();
      for (const [id, gauge] of gauges) {
        if (now - gauge.at > 90_000) {
          gauges.delete(id);
          changed = true;
        }
      }
      if (!changed) return;
      changed = false;
      const current = new Map(gauges);
      const all = [...current.values()];
      const complete = current.size === expected.size;
      const tcp = complete ? all.reduce((n, row) => n + row.tcp, 0) : null;
      const udp = complete ? all.reduce((n, row) => n + row.udp, 0) : null;
      setSnapshot(prev => ({ ids, gauges: current, tcp, udp,
        history: tcp === null || udp === null ? [] : [...(prev.ids === ids ? prev.history.slice(-23) : []), tcp + udp],
      }));
    }, 2000);
    return () => { unsubscribe(); window.clearInterval(timer); };
  }, [ids, subscribe, connected]);
  return connected && snapshot.ids === ids ? snapshot : empty;
}
