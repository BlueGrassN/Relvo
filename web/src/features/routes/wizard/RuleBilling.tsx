import { useTranslation } from 'react-i18next';
import { BillingFormulaPreview, type BillingFormulaPreviewProps } from '../BillingFormulaPreview';
import { FormField } from '../RuleField';
import { formatBytes, type RouteFormState } from '../routeForm';
import type { RouteResponse } from '../routesApi';

interface Props extends BillingFormulaPreviewProps {
  free: boolean;
  isPortal: boolean;
  initial?: RouteResponse | null;
  patch: (fields: Partial<RouteFormState>) => void;
  error?: string;
}

export function RuleBilling({ free, initial, isPortal, patch, error, ...preview }: Props) {
  const { t, i18n } = useTranslation('routes');
  const { form } = preview;
  const limit = form.traffic_limit_bytes.trim() ? Number(form.traffic_limit_bytes) || 0 : undefined;
  const hint = initial && !form.multiplier_override_text.trim() ? t('wizard.clearField') : t('fields.multiplierOverrideHint');
  return (
    <details className="rt-fold" open={free || !!initial?.multiplier_override_bps || undefined}>
      <summary>{t('billingPreview.title')}</summary>
      <div className="space-y-3">
        {!isPortal && (
          <FormField id="wiz-multiplier" label={t('fields.multiplierOverride')} hint={hint} error={error}>
            <input id="wiz-multiplier" className="rv-field" inputMode="decimal" value={form.multiplier_override_text}
              placeholder={t('fields.multiplierUnset')} onChange={e => patch({ multiplier_override_text: e.target.value })} />
          </FormField>
        )}
        <BillingFormulaPreview {...preview} />
        <p className="text-xs text-muted-foreground">
          {t('billingPreview.trafficLimitHint', { limit: limit != null ? formatBytes(limit, i18n.language) : t('traffic.unlimited') })}
        </p>
      </div>
    </details>
  );
}
