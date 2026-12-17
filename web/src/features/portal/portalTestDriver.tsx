import { QueryClientProvider, type QueryClient } from '@tanstack/react-query';
import type { i18n } from 'i18next';
import { Children, isValidElement, useLayoutEffect, useState, type EffectCallback, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { vi } from 'vitest';
import { routesPlugin } from '../routes';
import type { RouteResponse } from '../routes/routesApi';

type Props = { children?: ReactNode; disabled?: boolean; onClick?: () => void; 'aria-expanded'?: boolean;
  onSaved?: (route: RouteResponse) => void };
export type Controls = ReactElement<Props>[];
export type Step = (controls: Controls) => void;
export function controls(tree: ReactNode): Controls {
  return Children.toArray(tree).flatMap((x) => isValidElement<Props>(x) ? [x, ...controls(x.props.children)] : []);
}
export function button(nodes: Controls, label: string) {
  const found = nodes.find((node) => node.type === 'button' && node.props.children === label);
  if (!found) throw new Error('Missing button: ' + label);
  return found.props;
}
export const click = (label: string): Step => (nodes) => {
  const { disabled, onClick } = button(nodes, label);
  if (disabled || !onClick) throw new Error('Unavailable button: ' + label);
  onClick();
};

// Replay the registered portal's real layout callbacks between SSR clicks.
export function renderPortal(client: QueryClient, i18n: i18n, cleanups: (() => void)[], ...steps: Step[]) {
  const element = routesPlugin.routes?.find(({ path }) => path === '/portal')?.element;
  if (!isValidElement(element) || typeof element.type !== 'function') throw new Error('Missing /portal');
  const Portal = element.type as () => ReactElement;
  const effects = vi.mocked(useLayoutEffect);
  let layouts: { deps: readonly unknown[] | undefined; cleanup: ReturnType<EffectCallback> }[] = [];
  let nodes: Controls = [];
  function Capture() {
    const [index, advance] = useState(0);
    effects.mockClear();
    const view = Portal();
    const next = [...effects.mock.calls];
    const keep = next.map(([, deps], i) => {
      const old = layouts[i];
      return deps && old?.deps?.length === deps.length && deps.every((dep, n) => Object.is(dep, old.deps?.[n]))
        ? old : undefined;
    });
    layouts.forEach(({ cleanup }, i) => { if (!keep[i] && typeof cleanup === 'function') cleanup(); });
    layouts = next.map(([effect, deps], i) => keep[i] ?? { deps, cleanup: effect() });
    nodes = controls(view);
    if (index < steps.length) {
      steps[index](nodes);
      advance(index + 1);
    }
    return view;
  }
  cleanups.push(() => layouts.forEach(({ cleanup }) => { if (typeof cleanup === 'function') cleanup(); }));
  const html = renderToStaticMarkup(
    <I18nextProvider i18n={i18n}><QueryClientProvider client={client}><Capture /></QueryClientProvider></I18nextProvider>,
  );
  return { html, nodes };
}
