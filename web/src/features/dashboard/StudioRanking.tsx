import { ArrowRight } from 'lucide-react';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router';
import type { NodeRollupRow } from './aggregate';
import type { NodeRow } from './dashboardApi';
import './studio-ranking.css';

type RankingNode = Pick<NodeRow, 'id' | 'name' | 'status'> & {
  provider?: string | null;
  city?: string;
  city_en?: string;
  country_code?: string;
  display_name?: string;
};

interface Props {
  nodes: readonly RankingNode[];
  rows: readonly NodeRollupRow[];
  pending: boolean;
  error: boolean;
  partial?: boolean;
}

// Only use explicit region metadata. A provider, hostname or time zone
// does not tell us where the machine is located.
const flags = new Set(['au', 'de', 'fr', 'gb', 'hk', 'jp', 'kr', 'sg', 'tw', 'us']);
const license = new URL('../../themes/public/flags/LICENSE', import.meta.url).href;

export function flagUrl(code?: string) {
  const key = code?.trim().toLowerCase();
  return key && flags.has(key)
    ? new URL(`../../themes/public/flags/${key}.svg`, import.meta.url).href
    : null;
}

function rankNodes(nodes: Props['nodes'], rows: Props['rows']) {
  const totals = new Map<string, number>();
  for (const { node_id, nic_rx_bytes, nic_tx_bytes } of rows) {
    if (!Number.isFinite(nic_rx_bytes) || !Number.isFinite(nic_tx_bytes) || nic_rx_bytes < 0 || nic_tx_bytes < 0) continue;
    totals.set(node_id, (totals.get(node_id) ?? 0) + nic_rx_bytes + nic_tx_bytes);
  }
  // Missing rollups must not be displayed as measured zero traffic.
  return nodes.flatMap(node => {
    const bytes = totals.get(node.id);
    return bytes === undefined ? [] : [{ node, bytes }];
  }).sort((a, b) => b.bytes - a.bytes).slice(0, 5);
}

function traffic(bytes: number, locale: string) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let index = 0;
  while (bytes >= 1000 && index < units.length - 1) {
    bytes /= 1000;
    index++;
  }
  return <span className="st-traffic">
    {bytes.toLocaleString(locale, { maximumFractionDigits: bytes >= 100 ? 0 : 1 })} <small>{units[index]}</small>
  </span>;
}

export function StudioRanking({ nodes, rows, pending, error, partial }: Props) {
  const { i18n, t } = useTranslation('settings');
  const zh = i18n.language.startsWith('zh');
  const navigate = useNavigate();
  const top = useMemo(() => rankNodes(nodes, rows), [nodes, rows]);
  const peak = top[0]?.bytes;
  const message = error ? t('dashboard.states.error') : pending ? t('dashboard.states.loading')
    : !nodes.length ? t('dashboard.cards.noNodes') : !top.length ? t('dashboard.chart.empty') : null;

  return (
    <section className="st-card st-rank" aria-busy={pending && !error}>
      <link rel="license" href={license} title="Flag Icons" />
      <header className="st-title">
        <h2 title={t('dashboard.studio.rankHint')}>
          {t('dashboard.design.topNodesByTraffic')}
        </h2>
        <button type="button" onClick={() => void navigate('/nodes')}>
          {t('dashboard.design.allNodes')}<ArrowRight size={15} aria-hidden />
        </button>
      </header>
      {message ? <p className="st-rank-note" role={error ? 'alert' : 'status'}>{message}</p> :
        <div className="st-list">
          {top.map(({ node, bytes }) => {
            const city = (zh ? node.city : node.city_en)?.trim() || node.city?.trim();
            const name = node.display_name?.trim() || node.name;
            const flag = flagUrl(node.country_code);
            const detail = city ? name : node.provider?.trim() || t('nodes:status.' + node.status, { defaultValue: node.status });
            return (
              <button key={node.id} type="button" title={node.name}
                onClick={() => void navigate('/nodes?edit=' + encodeURIComponent(node.id))}>
                <span className="st-region" aria-hidden>
                  {flag ? <img src={flag} alt="" width={33} height={33} /> : Array.from(name.trim())[0]?.toUpperCase()}
                </span>
                <span className="st-city">
                  <b>{city || name}</b>
                  <small>{detail}</small>
                </span>
                <span className="st-bar" aria-hidden>
                  <i style={{ width: (peak ? (bytes / peak) * 100 : 0) + '%' }} />
                </span>
                {traffic(bytes, i18n.language)}
              </button>
            );
          })}
        </div>}
      {partial && !error && !pending && <small className="st-rank-partial" role="status">
        {t('dashboard.design.partialRanking')}
      </small>}
    </section>
  );
}
