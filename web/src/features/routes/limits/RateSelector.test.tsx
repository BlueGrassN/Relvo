import { createInstance } from 'i18next';
import { Children, isValidElement, useState, type ReactElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import en from '../../../locales/en/limits.json';
import zh from '../../../locales/zh/limits.json';
import { RateSelector } from './RateSelector';
import { profileKey } from './profiles';

const i18n = createInstance();
beforeAll(async () => { await i18n.init({ lng: 'en', resources: { en: { limits: en }, zh: { limits: zh } } }); });
beforeEach(() => { vi.stubGlobal('localStorage', { getItem: () => null }); });
afterEach(() => vi.unstubAllGlobals());

type Control = ReactElement<{
  id?: string;
  children?: ReactNode;
  onChange?: (event: { target: { value: string } }) => void;
}>;

function controls(node: ReactNode): Control[] {
  return Children.toArray(node).flatMap((child): Control[] =>
    isValidElement<Control['props']>(child) ? [child, ...controls(child.props.children)] : [],
  );
}

// Match RouteWizard.steps.test.tsx and replay one real control per render in Node.
function render(initial: string, ...actions: [string, string][]) {
  const changed = vi.fn();
  function Driver() {
    const [index, advance] = useState(0);
    const [value, update] = useState(initial);
    const scoped = RateSelector({
      id: 'policy', userId: 'user', workspaceId: 'workspace', value,
      onChange: next => { changed(next); update(next); },
      error: value === '' ? 'unsignedInt' : undefined,
    });
    const view = scoped.type(scoped.props);
    if (index < actions.length) {
      const [id, text] = actions[index];
      const input = controls(view).find(child => child.props.id === id && child.props.onChange);
      if (!input?.props.onChange) throw new Error('Missing control ' + id);
      input.props.onChange({ target: { value: text } });
      advance(index + 1);
    }
    return view;
  }
  const html = renderToStaticMarkup(<I18nextProvider i18n={i18n}><Driver /></I18nextProvider>);
  return { changed, html };
}

describe('rate selector', () => {
  it('shows the system default and restores a custom speed without changing the data', () => {
    const initial = render('0');
    expect(initial.html).toContain(en.default);
    expect(initial.html).not.toContain('id="policy-rate"');
    const edited = render('1000008');
    expect(edited.html).toContain('value="1.000008"');
    expect(edited.changed).not.toHaveBeenCalled();
  });

  it('sends exact bit values and keeps typing editable even at a preset', () => {
    const result = render('0', ['policy', 'custom'], ['policy-rate', '1'], ['policy-rate', '12.5']);
    expect(result.changed.mock.calls).toEqual([[''], ['1000000'], ['12500000']]);
    expect(result.html).toContain('value="12.5"');
    expect(result.html).not.toContain('aria-invalid="true"');
    const cleared = render('1000008', ['policy', '5000000'], ['policy', '0']);
    expect(cleared.changed.mock.calls).toEqual([['5000000'], ['0']]);
  });

  it('shows the invalid decimal and blocks silent fallback to unlimited', () => {
    const result = render('1000008', ['policy-rate', '1.0000001']);
    expect(result.changed).toHaveBeenCalledWith('');
    expect(result.html).toContain(en.invalidSpeed);
    expect(result.html).toContain('aria-invalid="true"');
    expect(result.html).toContain('value="1.0000001"');
  });

  it('applies only the stored speed and never infers a binding on reopen', () => {
    const getItem = vi.fn(() => JSON.stringify([{ name: 'Local', bitsPerSecond: '1000008' }]));
    vi.stubGlobal('localStorage', { getItem });
    const picked = render('0', ['policy', 'profile:Local']);
    expect(getItem).toHaveBeenCalledWith(profileKey('user', 'workspace'));
    expect(picked.changed.mock.calls).toEqual([['1000008']]);
    expect(picked.html).toContain('Local · 1.000008 Mbps');
    expect(render('1000008').html).toContain('id="policy-rate"');
  });
});
