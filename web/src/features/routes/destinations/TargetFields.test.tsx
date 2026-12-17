import { createInstance } from 'i18next';
import { Children, isValidElement, useState, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import en from '../../../locales/en/routes.json';
import zh from '../../../locales/zh/routes.json';
import { BatchCreate } from '../BatchCreate';
import { buildCreatePayload, emptyRouteForm, emptyTarget } from '../routeForm';
import { batchCreateRoutes, type NodeGroupResponse } from '../routesApi';
import { TargetFields } from './TargetFields';

vi.mock('../../../api/client', () => ({ isApiClientError: () => false }));
vi.mock('../routesApi', () => ({ batchCreateRoutes: vi.fn() }));

const i18n = createInstance();
beforeEach(async () => {
  if (!i18n.isInitialized) await i18n.init({ lng: 'en', resources: { en: { routes: en }, zh: { routes: zh } } });
  await i18n.changeLanguage('en');
  vi.mocked(batchCreateRoutes).mockReset().mockImplementation(() => new Promise(() => {}));
});

type Field = ReactElement<{
  children?: ReactNode;
  id?: string;
  onPaste?: (e: { preventDefault(): void; clipboardData: { getData(type: string): string } }) => void;
  onChange?: (e: { target: { value: string } }) => void;
  onClick?: () => void;
}>;
function controls(tree: ReactNode): Field[] {
  return Children.toArray(tree).flatMap(n => isValidElement<Field['props']>(n) ? [n, ...controls(n.props.children)] : []);
}
type Action = (fields: Field[]) => void;
function paste(id: string, value: string): Action {
  return fields => {
    const cancel = vi.fn();
    fields.find(field => field.props.id === id && field.props.onPaste)?.props.onPaste?.({
      preventDefault: cancel, clipboardData: { getData: type => type === 'text/plain' ? value : '' },
    });
    expect(cancel).toHaveBeenCalledOnce();
  };
}
function change(id: string, value: string): Action {
  return fields => {
    const change = fields.find(field => field.props.id === id && field.props.onChange)?.props.onChange;
    if (!change) throw new Error('Missing field ' + id);
    change({ target: { value } });
  };
}

// Replay the real JSX handlers once per render-phase update, as in RouteWizard.steps.
function render(useView: () => ReactNode, actions: Action[]) {
  function Driver() {
    const [step, advance] = useState(0);
    const view = useView();
    if (step < actions.length) {
      actions[step](controls(view));
      advance(step + 1);
    }
    return view;
  }
  return renderToStaticMarkup(<I18nextProvider i18n={i18n}><Driver /></I18nextProvider>);
}
const workspaceId = '11111111-1111-4111-8111-111111111111';
const group: NodeGroupResponse = {
  id: '22222222-2222-4222-8222-222222222222', role: 'ingress', name: 'sample', billing_direction: 'both',
  multiplier_bps: 10000, multiplier_mode: 'ingress_only', overhead_factor_bps: 10000, allow_private_targets: false,
};
const link = 'vless://private-fixture@edge.example:8443?security=tls&sni=decoy.example#hidden-label';
const privateData = /vless|private-fixture|decoy|hidden-label|security/;
const host = 'target-0-host';
const port = 'target-0-port';

function single(...actions: Action[]) {
  const initial = { ...emptyTarget(), host: 'old.example', port: '9999', weight: '2', allow_private_lan: true };
  const patches = vi.fn();
  const html = render(function useFields() {
    const [target, set] = useState(initial);
    return TargetFields({ id: 'target-0', target, onChange: patch => {
      patches(patch);
      set({ ...target, ...patch });
    } });
  }, actions);
  expect(html).not.toMatch(privateData);
  expect(JSON.stringify(patches.mock.calls)).not.toMatch(privateData);
  return { html, last: patches.mock.calls.at(-1)?.[0], initial };
}

describe('destination fields', () => {
  it('keeps the chosen protocol and target options while extracting just the address', () => {
    const { html, last, initial } = single(paste(host, link));
    expect(html).toContain(en.targets.filled);
    expect(last).toEqual({ host: 'edge.example', port: '8443' });
    const payload = buildCreatePayload({ ...emptyRouteForm(workspaceId), protocol: 'udp', targets: [{ ...initial, ...last }] });
    expect(payload.protocol).toBe('udp');
    expect(payload.targets).toEqual([{ host: 'edge.example', port: 8443, weight: 2, allow_private_lan: true, dns_policy: null }]);
  });
  it('clears stale endpoints on a failed paste, and old ports on host-only paste', async () => {
    await i18n.changeLanguage('zh');
    const invalid = single(paste(host, 'vless://private-fixture@edge.example:0'));
    expect(invalid.last).toEqual({ host: '', port: '' });
    expect(invalid.html).toContain(zh.targets.invalidPort);
    expect(invalid.html).toContain('aria-invalid="true"');
    expect(single(paste(host, '192.0.2.1')).last).toEqual({ host: '192.0.2.1', port: '' });
  });
  it('handles input fallback and port-field mistakes, then permits manual correction', () => {
    expect(single(change(host, link)).last).toEqual({ host: 'edge.example', port: '8443' });
    expect(single(paste(port, link)).last).toEqual({ port: '' });
    const { html } = single(paste(host, link + '\nother.example:80'), change(host, 'new.example'), change(port, '443'));
    expect(html).toContain('value="new.example"');
    expect(html).toContain('value="443"');
  });
});

function batch(text: string) {
  return render(function useBatch() {
    return BatchCreate({ workspaceId, groups: [group], onClose: vi.fn(), onDone: vi.fn() });
  }, [
    change('batch-ingress', group.id), paste('batch-paste', text),
    fields => fields.find(n => n.type === 'button' && n.props.children === en.batch.submit)?.props.onClick?.(),
  ]);
}
describe('batch preview and submission', () => {
  it('points to the blocked destination port even though it parses correctly', () => {
    const html = batch('a.example:443\nb.example:25');
    expect(html).toContain(en.validation.blockedPort);
    expect(html).toMatch(/id="batch-1-port"[^>]*aria-invalid="true"[^>]*aria-describedby="batch-1-port-error"/);
    expect(batchCreateRoutes).not.toHaveBeenCalled();
  });
  it('shows a line-level error and blocks the request until all rows are valid', () => {
    const html = batch(link + '\n\nss://private-fixture');
    expect(html).toContain('Pasted line 3');
    expect(html).not.toMatch(privateData);
    expect(batchCreateRoutes).not.toHaveBeenCalled();
  });
  it('serializes one destination per line and discards unrelated URI data', () => {
    const html = batch(link + '\n[2001:db8::1]:8080');
    expect(html).not.toMatch(privateData);
    expect(batchCreateRoutes).toHaveBeenCalledOnce();
    const { items } = vi.mocked(batchCreateRoutes).mock.calls[0][0];
    expect(items.map(item => item.targets[0])).toMatchObject([
      { host: 'edge.example', port: 8443 }, { host: '2001:db8::1', port: 8080 },
    ]);
    expect(JSON.stringify(items)).not.toMatch(privateData);
  });
});
