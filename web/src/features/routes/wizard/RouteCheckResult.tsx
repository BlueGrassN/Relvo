import { useLayoutEffect, useRef, type ComponentType } from 'react';
import { useTranslation } from 'react-i18next';
import type { NodeResponse, RoutePreviewResponse } from '../routesApi';

interface RouteCheckResultProps {
  data: RoutePreviewResponse;
  admin: boolean;
  Impact?: ComponentType;
  nodes: readonly NodeResponse[];
}

export function RouteCheckResult({ data, admin, nodes, Impact }: RouteCheckResultProps) {
  const { t } = useTranslation('routes');
  const result = useRef<HTMLDivElement>(null);
  // A browser can return a promise from scrollIntoView. React expects an
  // optional cleanup function here when a preview closes or is replaced.
  useLayoutEffect(() => {
    result.current?.scrollIntoView({ block: 'nearest' });
  }, [data]);
  const { listen_port_start: first, listen_port_end: last } = data;
  const ports = first === last ? String(first) : `${first}–${last}`;
  const ids = admin ? data.affected_node_ids : undefined;
  const names = ids?.length ? new Map(nodes.map(node => [node.id, node.name])) : null;
  const facts = [
    [t('check.hops'), `${data.hop_count} / ${data.max_hops}`],
    [t('check.ports'), ports],
    [t('check.nodes'), data.affected_node_count],
  ];
  return (
    <div className="rt-info space-y-2" ref={result} data-route-impact>
      <div role="status" className="space-y-2">
        <strong>{t('check.passed')}</strong>
        <dl className="grid gap-2 sm:grid-cols-3">
          {facts.map(([label, value]) => (
            <div key={label} className="flex justify-between gap-2 sm:block">
              <dt className="text-muted-foreground">{label}</dt>
              <dd className="font-medium tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
        {admin && Impact && <Impact />}
        <p className="text-muted-foreground">{t('check.notice')}</p>
      </div>
      {names && ids && (
        <details onToggle={async event => {
          const details = event.currentTarget;
          if (!details.open) return;
          // The disclosure animates its height. Scroll once the list has its final size.
          await Promise.allSettled((details.getAnimations?.({ subtree: true }) ?? []).map(animation => animation.finished));
          if (details.open && details.isConnected) details.scrollIntoView({ block: 'nearest' });
        }}>
          <summary className="cursor-pointer">{t('check.list')}</summary>
          <ul className="mt-2 max-h-40 space-y-1 overflow-y-auto">
            {ids.map(id => <li key={id} className="break-all">
              {names.get(id)} <code className="text-xs">{id}</code>
            </li>)}
          </ul>
        </details>
      )}
    </div>
  );
}
