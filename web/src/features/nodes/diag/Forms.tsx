import { useRoutePathOptions } from '../../../app/plugins';
import { useDiagnosticRule } from './DiagnosticRule';
import { useIngress, ListenerReport, type ListenerState } from './Ingress';
import { LoaderCircle, Play, SlidersHorizontal } from 'lucide-react';
import type { DiagProgressEventDto, ReachabilityProbeResultDto } from './api';
import { zodResolver } from '@hookform/resolvers/zod';
import { ProbingNodeField } from './DiagnosticNode';
import { useEffect, useEffectEvent, useMemo, useRef, useState } from 'react';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { NetworkSection } from '../NetworkSection';
import { FormField } from '../../../components/shared/FormField';
import { diagApi } from './api';
import {
  reachabilityFormSchema,
  segmentFormSchema,
  type ReachabilityFormValues,
  type SegmentFormValues,
} from './forms';

const inputClass = 'rv-field';
const runBtnClass = 'rv-btn rv-primary';

export function newId(): string {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16);
  });
}

interface SectionProps {
  onSubmitTask: (taskId: string, response: DiagProgressEventDto) => void;
  onStart: (id: string) => void;
  onError: (error: unknown, id: string) => void;
}

export function SegmentSection({ ruleIdParam, ...props }: SectionProps & { ruleIdParam: string; onReset: () => void }) {
  const { t } = useTranslation('diag');
  const schema = useMemo(() => segmentFormSchema((key) => t(key)), [t]);
  const form = useForm<SegmentFormValues>({
    resolver: zodResolver(schema),
    defaultValues: {
      ruleId: ruleIdParam,
      targetHost: '',
      targetPort: '443',
      probeCount: '3',
      timeoutMs: '2000',
      includeHops: true,
    },
    mode: 'onBlur',
  });
  const { register, handleSubmit, formState: { errors, isSubmitting } } = form;
  const verifier = useRoutePathOptions().pathEditor?.hop?.acceptsVerifier;
  const rule = useDiagnosticRule({ form, initial: ruleIdParam });
  const ingress = useIngress(rule.selected, isSubmitting);
  const probingNodeId = ingress.node;
  const [listener, setListener] = useState<ListenerState>();
  const active = useRef<string | null>(null);
  const reset = useEffectEvent(props.onReset);
  useEffect(() => {
    active.current = ingress.key;
    reset();
    return () => { active.current = null; };
  }, [ingress.key]);
  const submit = handleSubmit(async (values) => {
    if (!probingNodeId || (!ingress.operator && !rule.selected)) return;
    const route = rule.selected;
    if (ingress.supported && route) {
      const key = ingress.key;
      props.onReset();
      setListener({ key, data: 'loading' });
      try {
        const data = await diagApi.checkListener(probingNodeId, route.id, newId());
        const next = route.hops[0];
        const verified = verifier?.(next, data.checked_from_node_id) ?? (next.node_id === data.checked_from_node_id);
        if (!verified) throw new Error('Unexpected verifier');
        setListener({ key, data });
      } catch {
        setListener({ key, data:'failed' });
      }
      if (active.current !== key) return;
    }
    const taskId = newId();
    props.onStart(taskId);
    try {
      const response = await diagApi.triggerSegment(probingNodeId, {
        task_id: taskId,
        rule_id: values.ruleId.trim(),
        target_host: values.targetHost.trim(),
        target_port: Number(values.targetPort),
        probe_count: Number(values.probeCount),
        timeout_ms: Number(values.timeoutMs),
        include_hops: values.includeHops,
      });
      props.onSubmitTask(taskId, response);
    } catch (error) {
      props.onError(error, taskId);
    }
  });

  return (
    <form onSubmit={(event) => void submit(event)} noValidate className="net-diag-form">
      {rule.field}
      {ingress.field}
      {ingress.supported && <div className="net-test-wide">
        <ListenerReport result={listener?.key === ingress.key ? listener.data : undefined} />
      </div>}
      <FormField id="diag-host" label={t('fields.targetHost')} error={errors.targetHost?.message}>
        <input id="diag-host" readOnly={!ingress.operator} placeholder="app.example.com" {...register('targetHost')} disabled={isSubmitting} className={inputClass} aria-invalid={errors.targetHost ? true : undefined} />
      </FormField>
      <FormField id="diag-port" label={t('fields.targetPort')} error={errors.targetPort?.message}>
        <input id="diag-port" readOnly={!ingress.operator} {...register('targetPort')} inputMode="numeric" disabled={isSubmitting} className={inputClass} aria-invalid={errors.targetPort ? true : undefined} />
      </FormField>
      <NetworkSection icon={SlidersHorizontal} title={t('fields.probeOptions')}
        invalid={!!(errors.probeCount || errors.timeoutMs)}>
        <FormField id="diag-probes" label={t('fields.probeCount')} error={errors.probeCount?.message}>
          <input id="diag-probes" {...register('probeCount')} inputMode="numeric" disabled={isSubmitting} className={inputClass} aria-invalid={errors.probeCount ? true : undefined} />
        </FormField>
        <FormField id="diag-timeout" label={t('fields.timeoutMs')} error={errors.timeoutMs?.message}>
          <input id="diag-timeout" {...register('timeoutMs')} inputMode="numeric" disabled={isSubmitting} className={inputClass} aria-invalid={errors.timeoutMs ? true : undefined} />
        </FormField>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" {...register('includeHops')} disabled={isSubmitting} className="h-4 w-4 accent-primary" />
          {t('fields.includeHops')}
        </label>
      </NetworkSection>
      <button type="submit" disabled={isSubmitting || !probingNodeId} className={runBtnClass} aria-busy={isSubmitting}>
        {isSubmitting ? <LoaderCircle aria-hidden className="animate-spin" /> : <Play aria-hidden />}
        {t('tcping.start')}
      </button>
    </form>
  );
}

export function ReachabilitySection({
  onSubmitProbe,
  onStart,
  onError,
}: {
  onSubmitProbe: (probeId: string, response: ReachabilityProbeResultDto) => void;
  onStart: (id: string) => void;
  onError: (error: unknown, id: string) => void;
}) {
  const { t } = useTranslation('diag');
  const schema = useMemo(() => reachabilityFormSchema((key) => t(key)), [t]);
  const form = useForm<ReachabilityFormValues>({
    resolver: zodResolver(schema),
    defaultValues: { host: '', port: '443', timeoutMs: '2000' },
    mode: 'onBlur',
  });
  const { register, handleSubmit, formState: { errors, isSubmitting } } = form;
  const [probingNodeId, setProbingNodeId] = useState('');
  const submit = handleSubmit(async (values) => {
    if (!probingNodeId) return;
    const probeId = newId();
    onStart(probeId);
    try {
      const response = await diagApi.probeReachability(probingNodeId, {
        probe_id: probeId,
        host: values.host.trim(),
        port: Number(values.port),
        timeout_ms: Number(values.timeoutMs),
      });
      onSubmitProbe(probeId, response);
    } catch (error) {
      onError(error, probeId);
    }
  });

  return (
    <div className="space-y-3">
      <form onSubmit={(event) => void submit(event)} noValidate className="net-diag-form">
        <ProbingNodeField id="diag-reach-node" value={probingNodeId} onChange={setProbingNodeId} disabled={isSubmitting} />
        <FormField id="diag-reach-host" label={t('fields.host')} error={errors.host?.message}>
          <input id="diag-reach-host" placeholder="app.example.com" {...register('host')} disabled={isSubmitting} className={inputClass} aria-invalid={errors.host ? true : undefined} />
        </FormField>
        <FormField id="diag-reach-port" label={t('fields.port')} error={errors.port?.message}>
          <input id="diag-reach-port" {...register('port')} inputMode="numeric" disabled={isSubmitting} className={inputClass} aria-invalid={errors.port ? true : undefined} />
        </FormField>
        <NetworkSection icon={SlidersHorizontal} title={t('fields.probeOptions')} invalid={!!errors.timeoutMs}>
          <FormField id="diag-reach-timeout" label={t('fields.timeoutMs')} error={errors.timeoutMs?.message}>
            <input id="diag-reach-timeout" {...register('timeoutMs')} inputMode="numeric" disabled={isSubmitting} className={inputClass} aria-invalid={errors.timeoutMs ? true : undefined} />
          </FormField>
        </NetworkSection>
        <button type="submit" disabled={isSubmitting || !probingNodeId} className={runBtnClass} aria-busy={isSubmitting}>
          {isSubmitting ? <LoaderCircle aria-hidden className="animate-spin" /> : <Play aria-hidden />}
          {t('reachability.check')}
        </button>
      </form>
    </div>
  );
}
