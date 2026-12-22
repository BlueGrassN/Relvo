import { useRoutePathOptions } from '../../app/plugins';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  billedBytes,
  billingFactors,
  formatBytes,
  formatMultiplier,
  isFreeMultiplier,
  type GroupMemberLike,
  type RouteFormState,
} from './routeForm';
import type { NodeGroupResponse } from './routesApi';

/** The billing preview uses 1 GiB as its initial sample size. */
export const SAMPLE_BASE_BYTES = 1024 ** 3;

export interface BillingFormulaPreviewProps {
  form: RouteFormState;
  ingressGroup?: NodeGroupResponse | null;
  allGroups?: readonly NodeGroupResponse[];
  members?: readonly GroupMemberLike[];
}

/**
 * The preview mirrors `services/rate_calculator/calc.rs` using
 * `billed = round(base × M × K / 1e8)`. Shows each factor with its
 * source; M=0 renders the FREE badge that arms the wizard confirm.
 * When no group/override resolves M, M shows "—" (never silently 0).
 */
export function BillingFormulaPreview({ form, ingressGroup, allGroups, members }: BillingFormulaPreviewProps) {
  const { t, i18n } = useTranslation('routes');
  const { t: tBilling } = useTranslation('billing');
  const [sample, setSample] = useState(String(SAMPLE_BASE_BYTES));
  const { pathEditor } = useRoutePathOptions();
  const factors = billingFactors(form, ingressGroup ?? null, { pathEditor, allGroups: allGroups ?? [], members: members ?? [] });
  const isEstimate = !factors.exact && factors.estimateBps != null;
  const m = factors.exact ? factors.effectiveBps : factors.estimateBps;
  const sampleNum = /^\d+$/.test(sample.trim()) ? Number(sample.trim()) : NaN;
  const billed = m != null && Number.isFinite(sampleNum) ? billedBytes(sampleNum, m, factors.overheadBps) : null;
  const free = isFreeMultiplier(factors.effectiveBps);
  const inputClass = 'rv-field';

  return (
    <section aria-label={t('billingPreview.title')} className="rt-billing space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium text-foreground">{t('billingPreview.title')}</h3>
        {free ? (
          <span className="rv-badge text-accent">
            {t('billingPreview.free')}
          </span>
        ) : null}
        {isEstimate ? (
          <span className="rv-badge text-warning">
            {t('billingPreview.estimateBadge')}
          </span>
        ) : null}
      </div>
      <p className="text-xs text-muted-foreground">{t('billingPreview.formula')}</p>
      {isEstimate ? <p className="text-xs text-muted-foreground">{t('billingPreview.estimateHint')}</p> : null}
      {factors.mayBeFree ? <p role="status" className="text-xs text-muted-foreground">{t('billingPreview.mayBeFree')}</p> : null}
      <label className="block text-xs text-muted-foreground">
        {t('billingPreview.sampleBase')}
        <input className={inputClass} value={sample} inputMode="numeric" onChange={(e) => setSample(e.target.value)} aria-label={t('billingPreview.sampleBase')} />
      </label>
      <dl className="grid grid-cols-2 gap-2 text-sm text-foreground sm:grid-cols-4">
        <div>
          <dt className="text-xs text-muted-foreground">{tBilling('formula.base')}</dt>
          <dd>{Number.isFinite(sampleNum) ? formatBytes(sampleNum, i18n.language) : '—'}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">{tBilling('formula.multiplier')}</dt>
          <dd>
            {formatMultiplier(m, i18n.language)}
            <span className="ml-1 text-xs text-muted-foreground">
              {factors.source === 'override' ? t('billingPreview.sourceOverride') : factors.source === 'group' ? t('billingPreview.sourceGroup') : factors.source === 'estimate' ? t('billingPreview.sourceEstimate') : t('billingPreview.sourceNone')}
            </span>
          </dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">{tBilling('formula.overhead')}</dt>
          <dd>{formatMultiplier(factors.overheadBps, i18n.language)}</dd>
        </div>
        <div>
          <dt className="text-xs text-muted-foreground">{tBilling('formula.billed')}</dt>
          <dd className="font-medium">{billed != null ? formatBytes(billed, i18n.language) : '—'}</dd>
        </div>
      </dl>
    </section>
  );
}
