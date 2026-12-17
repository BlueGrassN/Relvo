import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { applyProbe, applyProgress, startRun } from './run';
import { ReachabilityCard, RttMatrix, SegmentChain, ThroughputGauge } from './Results';
import { createInstance } from 'i18next';
import { I18nextProvider } from 'react-i18next';
import en from '../../../locales/en/diag.json';

const event = {
  task_id: 'run-a', seq: 3, stage_state: 'completed' as const, completed: true, throughput_mbps: 31.4,
  segments: [{
    hop_index: 1, from_node_id: 'node-a', to_label: 'target.example',
    latency_ms: 17.2, packet_loss_pct: 1.7, reachable: true, error_message: '',
  }],
};

describe('diagnostic HTTP receipts and live delivery', () => {
  it('renders the HTTP result and keeps a single terminal measurement across replays', async () => {
    const i18n = createInstance();
    await i18n.init({ lng: 'en', resources: { en: { diag: en } } });
    const run = applyProgress(startRun('run-a'), event);
    const probeData = { probe_id: 'probe-a', latency_ms: 29.2, reachable: true };
    const probe = applyProbe({ id: 'probe-a', result: null }, probeData);
    const view = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <ThroughputGauge progress={run.progress} />
        <RttMatrix rows={run.matrix} />
        <ReachabilityCard result={probe.result} />
      </I18nextProvider>,
    );
    expect(view).toContain('31.4');
    expect(view).toContain('17.2');
    expect(view.match(/target\.example/g)).toHaveLength(1);
    expect(view).toContain('29.2');
    expect(applyProgress(run, event)).toBe(run);
    expect(applyProgress(run, { ...event, seq: 4, stage_state: 'running', completed: false })).toBe(run);
    expect(applyProbe(probe, { ...probeData, latency_ms: 99 })).toBe(probe);
  });

  it('shows optional timings when the live result arrives before the matching HTTP receipt', async () => {
    const i18n = createInstance();
    await i18n.init({ lng: 'en', resources: { en: { diag: en } } });
    const live = applyProgress(startRun(event.task_id), event);
    const receipt = { ...event, segments: [{ ...event.segments[0], handshake_rtt_ms: 5 }] };
    expect(applyProgress(live, { ...receipt, task_id: 'different' })).toBe(live);
    expect(applyProgress(live, { ...receipt, seq: 2 })).toBe(live);
    const enriched = applyProgress(live, receipt);
    expect(applyProgress(enriched, receipt)).toBe(enriched);
    const probe = applyProbe({ id: 'probe-a', result: null }, { probe_id: 'probe-a', latency_ms: 18, reachable: true, dns_ms: 6 });
    const view = renderToStaticMarkup(
      <I18nextProvider i18n={i18n}>
        <SegmentChain segments={enriched.progress.segments} completed />
        <RttMatrix rows={enriched.matrix} />
        <ReachabilityCard result={probe.result} />
      </I18nextProvider>,
    );
    expect(view.match(/Handshake RTT 5 ms/g)).toHaveLength(2);
    expect(view).toContain('DNS lookup 6 ms');
    expect(view).toContain('18.0 ms');
  });

  it('accepts events while awaiting the HTTP receipt and ignores lagging tasks', () => {
    const waiting = startRun('run-a');
    const running = applyProgress(waiting, { ...event, seq: 2, stage_state: 'running', completed: false });
    expect(applyProgress(running, { ...event, seq: 1 })).toBe(running);
    expect(applyProgress(running, { ...event, task_id: 'other' })).toBe(running);
    const final = applyProgress(running, event);
    expect(final.progress.completed).toBe(true);
    expect(final.matrix).toHaveLength(1);
    const pending = { id: 'probe-b', result: null };
    const result = { reachable: true, latency_ms: 1 };
    expect(applyProbe(pending, { ...result, probe_id: 'probe-a' })).toBe(pending);
    expect(applyProbe(pending, { ...result, probe_id: 'probe-b' }).result?.reachable).toBe(true);
  });
});
