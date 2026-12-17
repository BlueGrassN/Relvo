import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { SKINS } from '../../app/skins';
import { ThemeContext, type ThemeMode } from '../../app/theme';
import icon from '../../assets/brand/relvo-icon.svg?raw';
import darkIcon from '../../assets/brand/relvo-icon-dark.svg?raw';
import logo from '../../assets/brand/relvo-logo.svg?raw';
import darkLogo from '../../assets/brand/relvo-logo-dark.svg?raw';
import { Brand, BrandMark } from './Brand';

function imageSource(markup: string) {
  const src = markup.match(/<img [^>]*src="data:image\/svg\+xml,([^"]+)"/)?.[1];
  expect(src).toBeDefined();
  expect(markup).toContain('alt="Relvo"');
  return decodeURIComponent(src ?? '');
}

describe('Relvo branding', () => {
  it('uses the same two-part Studio mark in both wordmarks and icons', () => {
    const paths = icon.match(/<path [^>]+>/g);
    expect(paths).toHaveLength(2);
    for (const [asset, fill] of [[logo, '#7251ed'], [icon, '#7251ed'], [darkLogo, '#a28aff'], [darkIcon, '#a28aff']]) {
      expect(asset).toContain(`fill="${fill}"`);
      expect(asset.match(/<path [^>]+>/g)?.slice(0, 2)).toEqual(paths);
    }
  });

  it.each(SKINS)('keeps the Studio logo in both modes of %s', (skin) => {
    const render = (theme: ThemeMode, compact = false) => imageSource(renderToStaticMarkup(
      <ThemeContext.Provider value={{ theme, skin, setSkin: vi.fn(), toggleTheme: vi.fn(), setTheme: vi.fn() }}>
        <Brand compact={compact} />
      </ThemeContext.Provider>,
    ));
    expect(render('light')).toBe(logo);
    expect(render('dark')).toBe(darkLogo);
    expect(render('light', true)).toBe(icon);
    expect(render('dark', true)).toBe(darkIcon);
  });

  it('uses the inverse assets on dark panels independently of the selected theme', () => {
    expect(imageSource(renderToStaticMarkup(<Brand />))).toBe(logo);
    expect(imageSource(renderToStaticMarkup(<Brand inverse />))).toBe(darkLogo);
    expect(imageSource(renderToStaticMarkup(<Brand compact inverse />))).toBe(darkIcon);
    const scene = renderToStaticMarkup(<svg><BrandMark /><BrandMark inverse /></svg>);
    expect(scene.match(/aria-hidden="true"/g)).toHaveLength(2);
    expect(scene).not.toContain(' id=');
    const sources = Array.from(scene.matchAll(/href="data:image\/svg\+xml,([^"]+)"/g));
    expect(sources.map(([, src]) => decodeURIComponent(src))).toEqual([icon, darkIcon]);
  });
});
