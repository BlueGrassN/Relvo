// Run from either built console with CHROME_PATH set, using only the synthetic fixture.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { accounts } from './accounts.fixture.mjs';

const source = file => readFile(new URL('../src/assets/brand/' + file, import.meta.url));
const light = (await source('relvo-logo.svg')).toString();
const dark = (await source('relvo-logo-dark.svg')).toString();
const square = (await source('relvo-icon.svg')).toString();
const darkSquare = (await source('relvo-icon-dark.svg')).toString();
const anonymous = { role: 'anonymous' };

test('the loading wordmark survives session lookup, Enter on login and lazy page transitions', { timeout: 90_000 }, async t => {
  const { send, navigate, wait, evaluate, type, click, resize } = await accounts(t);
  const common = JSON.parse(await readFile(new URL('../src/locales/zh/common.json', import.meta.url), 'utf8'));
  function install(label) {
    const request = window.fetch;
    window.fetch = async (...args) => {
      const path = new URL(new Request(...args).url).pathname;
      if (path.endsWith('/auth/me')) {
        await new Promise(resolve => { window.showLogin = resolve; });
        return Response.json({ code: 'UNAUTHORIZED' }, { status: 401 });
      }
      if (path.endsWith('/auth/login')) return request('/test/api/v1/auth/me');
      return request(...args);
    };

    // Vite waits for lazy stylesheets. Release each pending screen explicitly
    // so even an instant loopback response cannot skip the assertion.
    const append = HTMLHeadElement.prototype.appendChild;
    const styles = window.pendingStyles = [];
    HTMLHeadElement.prototype.appendChild = function (node) {
      if (node.rel !== 'stylesheet') return append.call(this, node);
      styles.push(() => append.call(this, node));
      return node;
    };
    window.unbranded = [];
    new MutationObserver(() => {
      // Local chart placeholders use the same translation as the page.
      for (const status of document.querySelectorAll('.rv-empty[role=status], .rv-empty [role=status]')) {
        if (status.textContent.trim() === label && !status.closest('.rv-empty').querySelector('img.rv-brand')) {
          window.unbranded.push(location.pathname);
        }
      }
    }).observe(document, { childList: true, characterData: true, subtree: true });
  }
  await send('Page.addScriptToEvaluateOnNewDocument', { source: '(' + install + ')(' + JSON.stringify(common.app.loading) + ')' });
  let initialPosition;
  const checkLoading = async (scope, phase) => {
    const box = 'document.querySelector("' + scope + '.rv-boot[role=status]")';
    const brand = box + '?.querySelector("img.rv-brand")';
    await wait(brand + '?.naturalWidth > 0 && ' + brand + '.checkVisibility({ opacityProperty: true, visibilityProperty: true })');
    const position = await evaluate(brand + '.getBoundingClientRect().toJSON()');
    initialPosition ??= position;
    for (const axis of ['top', 'left']) {
      assert.ok(Math.abs(position[axis] - initialPosition[axis]) <= 1,
        phase + ' logo ' + axis + ' moved from ' + initialPosition[axis] + ' to ' + position[axis]);
    }
    assert.equal(await evaluate(box + '.textContent.trim()'), common.app.loading, phase);
    assert.equal(decodeURIComponent(await evaluate(brand + '.src')), 'data:image/svg+xml,' + light, phase);
    assert.deepEqual(await evaluate('window.unbranded'), [], phase);
  };
  const release = () => evaluate('window.pendingStyles.splice(0).forEach(append => append())');
  await resize(1280, 840);
  await navigate('/dashboard');
  await wait('window.showLogin');
  await checkLoading('', 'session lookup');
  await evaluate('window.showLogin()');
  await wait('document.querySelector("#login-password")');
  await type('#login-email', 'fixture@example.test');
  await type('#login-password', 'Synthetic login');
  const enter = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 };
  await send('Input.dispatchKeyEvent', { ...enter, type: 'keyDown', text: '\r' });
  await send('Input.dispatchKeyEvent', { ...enter, type: 'keyUp' });
  await wait('window.pendingStyles.length');
  await checkLoading('', 'first console visit');
  await release();
  await wait('window.pendingStyles.length');
  await checkLoading('main ', 'dashboard');
  await release();
  await wait('document.querySelector(".st-summary")');
  await click('.st-rail a[href$="/settings"]');
  await wait('window.pendingStyles.length');
  await checkLoading('main ', 'settings');
  await release();
  await wait('document.querySelector("#acct-reg-mode") && !document.querySelector(".rv-boot")');
  assert.deepEqual(await evaluate('window.unbranded'), []);
});

test('brand assets resolve under the panel mount and follow theme and navigation', { timeout: 120000 }, async t => {
  const { click, evaluate, load, navigate, resize, screenshot, send, wait } = await accounts(t);
  const shot = name => screenshot((process.env.BRAND_PREFIX ?? 'brand-') + name);
  const visibleBrand = async (selector, expected) => {
    const image = 'document.querySelector(' + JSON.stringify(selector + ' img.rv-brand') + ')';
    await wait(image + '?.naturalWidth > 0 && ' + image + '.offsetWidth > 0');
    await wait('document.getAnimations().every(a => !Number.isFinite(a.effect.getTiming().iterations) || a.playState !== "running")');
    const result = await evaluate(`((img) => {
      const box = img.getBoundingClientRect();
      return { alt: img.alt, src: img.src, ratio: box.width / box.height, filter: getComputedStyle(img).filter,
        size: [img.naturalWidth, img.naturalHeight],
        fits: box.x >= 0 && box.right <= innerWidth && document.documentElement.scrollWidth <= innerWidth,
        hidden: !!img.closest('[aria-hidden="true"]') };
    })(${image})`);
    assert.equal(result.alt, 'Relvo');
    assert.equal(result.hidden, false);
    assert.equal(result.filter, 'none', selector);
    assert.equal(result.fits, true, selector);
    const [width, height] = expected === square || expected === darkSquare ? [512, 512] : [320, 100];
    assert.deepEqual(result.size, [width, height], selector);
    assert.ok(Math.abs(result.ratio - width / height) < 0.05, selector);
    assert.equal(decodeURIComponent(result.src), 'data:image/svg+xml,' + expected);
  };
  const diagram = async (selector, expected) => {
    await wait(`document.querySelector("${selector} image")`);
    const href = await evaluate(`document.querySelector("${selector} image").getAttribute("href")`);
    assert.equal(decodeURIComponent(href), 'data:image/svg+xml,' + expected);
  };

  await resize(1440, 960);
  const hold = await send('Page.addScriptToEvaluateOnNewDocument', {
    source: 'window.fetch = () => new Promise(() => {})',
  });
  await navigate('/account/security');
  await visibleBrand('.rv-empty', light);
  for (const [selector, name] of [
    ['link[rel=icon][type="image/x-icon"]', 'favicon.ico'],
    ['link[rel=icon][type="image/svg+xml"]', 'relvo-icon.svg'],
    ['link[rel=apple-touch-icon]', 'relvo-icon-512.png'],
  ]) {
    const href = await evaluate(`document.querySelector('${selector}').href`);
    const { origin, pathname } = new URL(href);
    assert.equal(origin, await evaluate('location.origin'));
    assert.match(pathname, /^\/test\/assets\/[\w.-]+$/);
    assert.deepEqual(await readFile('dist' + pathname.slice('/test'.length)), await source(name));
  }
  await send('Page.removeScriptToEvaluateOnNewDocument', hold);

  await load('/login', anonymous);
  await visibleBrand('.rv-auth-art', light);
  await wait('document.querySelector(".rv-auth-art svg .st-plates")?.checkVisibility()');
  assert.equal(await evaluate('document.querySelector(".rv-auth-art .rv-hub")'), null);
  await shot('login');
  await evaluate("localStorage.setItem('relvo.skin', 'flux')");
  await load('/login', anonymous);
  await visibleBrand('.rv-auth-art', dark);
  await diagram('.rv-hub', darkSquare);
  await evaluate("localStorage.setItem('relvo.skin', 'studio')");
  await load('/login', anonymous);
  await resize(320, 844);
  await visibleBrand('.rv-auth-tools', light);
  await shot('mobile-light');
  await click('.rv-auth-tools .rv-tools button:last-child');
  await wait('document.documentElement.dataset.relvoTheme === "dark"');
  await resize(390, 844);
  await visibleBrand('.rv-auth-tools', dark);
  await shot('mobile-dark');

  await send('Page.addScriptToEvaluateOnNewDocument', { source: `
    const native = window.fetch;
    window.fetch = (...args) => new URL(new Request(...args).url).pathname.endsWith('/status-page')
      ? Promise.resolve(Response.json({ data: {
        generated_at: new Date().toISOString(), nodes: [],
        node_counts: { total: 0, online: 0, offline: 0, drain: 0, paused_quota: 0 },
        route_counts: { total: 0, active: 0, suspended: 0, expired_suspended: 0, quota_exceeded: 0, suspended_extension: 0 },
        sync_counts: { total: 0, synced: 0, pending: 0, failed: 0 }
      }})) : native(...args);
  ` });
  await load('/status', anonymous);
  await wait('document.querySelector(".status-counts")');
  await visibleBrand('.status-bar', dark);
  await resize(320, 844);
  for (const locale of ['zh-CN', 'en']) {
    for (const [theme, wordmark] of [['dark', dark], ['light', light]]) {
      await wait(`document.documentElement.lang === "${locale}" && document.documentElement.dataset.relvoTheme === "${theme}"`);
      await visibleBrand('.status-bar', wordmark);
      assert.ok(await evaluate(`(() => {
        const first = document.querySelector('.status-bar .rv-tools');
        const last = document.querySelector('.status-bar-actions a');
        return Math.abs(first.getBoundingClientRect().top - last.getBoundingClientRect().top) < 1
          && document.querySelector('.status-bar .rv-brand').offsetWidth >= 100;
      })()`), 'single-line status actions at 320px in ' + locale + ' ' + theme);
      if (locale === 'zh-CN' && theme === 'light') await shot('status');
      if (locale === 'en' && theme === 'dark') await shot('status-en-dark');
      if (locale === 'zh-CN' || theme === 'dark') await click('.status-bar .rv-tools button:last-child');
    }
    await click('.status-bar .rv-tools button:first-child');
  }

  await resize(1440, 960);
  await load('/dashboard');
  await visibleBrand('.st-brand', square);
  await wait('document.querySelector(".ov-welcome a")?.search === "?create=1"');
  await click('.st-tools button[aria-pressed]');
  await wait('document.querySelector(".studio.st-night")');
  await visibleBrand('.st-brand', darkSquare);
  await resize(320, 844);
  await visibleBrand('.st-wordmark', darkSquare);
  await click('.st-tools button[aria-pressed]');
  await wait('document.querySelector(".studio:not(.st-night)")');
  await visibleBrand('.st-wordmark', square);

  for (const [skin, header, toggle] of [
    ['grid', '.rg-brand', '.rg-actions button[aria-pressed]'],
    ['orbit', '.orbit-logo', '.orbit-tools button:nth-child(3)'],
    ['flux', '.fx-brand', '.fx-tools button:nth-child(3)'],
  ]) {
    await evaluate("localStorage.setItem('relvo.skin', '" + skin + "')");
    await resize(1440, 960);
    // The illustration on the Flux traffic page always has a dark background.
    await load(skin === 'flux' ? '/dashboard?view=traffic' : '/dashboard');
    await visibleBrand(header, square);
    if (skin === 'flux') await diagram('.ov-core', darkSquare);
    await click(toggle);
    await wait('document.documentElement.dataset.relvoTheme === "dark"');
    await visibleBrand(header, darkSquare);
    if (skin === 'flux') await diagram('.ov-core', darkSquare);
    await resize(320, 844);
    await visibleBrand(header, darkSquare);
    await click(toggle);
    await wait('document.documentElement.dataset.relvoTheme === "light"');
    await visibleBrand(header, square);
  }

  await evaluate("localStorage.setItem('relvo.skin', 'coast')");
  await resize(1440, 960);
  await load('/dashboard');
  await visibleBrand('.rv-sidebar', square);
  await wait('document.querySelector(".c-brand span").checkVisibility()');
  await shot('dashboard');
  await click('.rv-collapse');
  await wait('document.querySelector(".rv-collapse[aria-expanded=false]")');
  await wait('!document.querySelector(".c-brand span").checkVisibility()');
  await visibleBrand('.rv-sidebar', square);
  await click('.rv-bar .rv-tools button:last-child');
  await wait('document.documentElement.dataset.relvoTheme === "dark"');
  await visibleBrand('.rv-sidebar', darkSquare);
  await shot('compact');
  await resize(320, 844);
  await click('.rv-menu');
  await visibleBrand('.c-drawer', darkSquare);
  await click('.c-drawer .c-user');
  await visibleBrand('.rv-account-menu', dark);
  await shot('drawer');
});
