import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useWatch, type UseFormReturn } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { useSession } from '../../auth/useSession';
import { getRoute, listRoutes, type RouteResponse } from '../../routes/routesApi';
import { isPathWithheld } from '../../routes/routeAccess';
import { FormField } from '../../../components/shared/FormField';
import { isUuid, type SegmentFormValues } from './forms';

type Props = { form: UseFormReturn<SegmentFormValues>; initial: string };

function label(route: RouteResponse) {
  const first = route.targets[0];
  const name = route.remark || first?.host || route.protocol.toUpperCase();
  return name + ' · ' + route.protocol.toUpperCase() + ' ' + route.listen_port_start;
}

export function useDiagnosticRule({ form, initial }: Props) {
  const { t } = useTranslation('diag');
  const { me } = useSession();
  const [manual, setManual] = useState(false);
  const { register, getFieldState, setValue, formState: { errors, isSubmitting } } = form;
  const current = useWatch({ name: 'ruleId', control: form.control });
  const [host, port] = useWatch({ name: ['targetHost', 'targetPort'], control: form.control });
  const list = useQuery({
    queryKey: ['routes', 'diagnostics', me?.user_id, me?.tenant_id],
    queryFn: () => listRoutes({ per_page: 200, workspace_id: me?.tenant_id ?? undefined }),
    retry: false, gcTime: 0,
  });
  const linked = useQuery({
    queryKey: ['routes', 'diagnostics', me?.user_id, me?.tenant_id, initial],
    queryFn: () => getRoute(initial),
    enabled: isUuid(initial) && initial === initial.trim() && current === initial,
    retry: false, gcTime: 0,
  });
  const options = list.isSuccess ? list.data.items : [];
  const extra = linked.isSuccess && linked.data.id === initial && current === initial
    && !options.some((r) => r.id === initial) ? linked.data : null;
  const operator = me?.role === 'super_admin';
  const routes = (extra ? [extra, ...options] : options)
    .filter(r => !isPathWithheld(r) && (operator || (!!me?.tenant_id && me.tenant_id === r.workspace_id)));
  const selected = routes.find((rule) => rule.id === current);
  const target = selected?.targets[0];
  // A late response must not replace a host or port typed by the operator.
  useEffect(() => {
    if (target && !getFieldState('targetHost').isDirty && !getFieldState('targetPort').isDirty) {
      setValue('targetHost', target.host);
      setValue('targetPort', String(target.port));
    }
  }, [getFieldState, setValue, target]);

  const manualMode = operator && (manual || (list.isError && !extra));
  const issue = errors.ruleId?.message;
  const field = (
    <div className="space-y-2 net-test-wide">
      <FormField id="diag-rule" label={t(manualMode ? 'fields.ruleId' : 'fields.rule')} error={issue}>
        {manualMode ?
          <input key="manual" id="diag-rule" {...register('ruleId')} disabled={isSubmitting} className="rv-field font-mono"
            aria-invalid={!!issue} aria-describedby={issue ? 'diag-rule-error' : undefined} /> :
          <select key="list" id="diag-rule" className="rv-field" value={current} {...register('ruleId')}
            disabled={isSubmitting || (list.isPending && !extra)} aria-invalid={!!issue}
            aria-describedby={issue ? 'diag-rule-error' : undefined}>
            <option value="" disabled>{t('fields.chooseRule')}</option>
            {current && !selected && <option value={current}>{t('fields.otherRule')}</option>}
            {routes.map((rule) => <option key={rule.id} value={rule.id}>{label(rule)}</option>)}
          </select>}
      </FormField>
      {operator && (list.isError ? <p role="alert" className="text-xs text-danger">{t('hint.ruleUnavailable')}</p> :
        <button type="button" className="text-xs text-primary text-left" disabled={isSubmitting}
          onClick={() => setManual(!manual)}>{t(manual ? 'fields.chooseRule' : 'fields.enterId')}</button>)}
      {list.isSuccess && !routes.length && <p className="text-xs text-muted-foreground">{t('hint.noRules')}</p>}
      {target && (target.host !== host || String(target.port) !== port) && <button type="button" disabled={isSubmitting} className="text-xs text-left text-primary"
        onClick={() => {
          setValue('targetHost', target.host, { shouldValidate: true, shouldDirty: true });
          setValue('targetPort', String(target.port), { shouldValidate: true, shouldDirty: true });
        }}>{t('fields.useTarget', { host: target.host, port: target.port })}</button>}
    </div>
  );
  return { selected, field };
}
