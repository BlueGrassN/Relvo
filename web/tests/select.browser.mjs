// Run after npm run build with CHROME_PATH=/path/to/chrome node --test tests/select.browser.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './select.chrome.mjs';

test('native themed controls in filters, tables and scrolling forms', { timeout: 90_000 }, async (t) => {
  const { send, evaluate, wait, press, click, navigate, resize } = await chrome(t);
  await resize(1320, 830);
  await navigate('/nodes');
  await wait("document.querySelector('.net-actions')");
  await evaluate('document.documentElement.dataset.relvoTheme = "dark"');
  await wait("getComputedStyle(document.querySelector('.net-tools select')).backgroundColor === getComputedStyle(document.querySelector('.net-tools select'), '::picker(select)').backgroundColor");
  await click('.net-tools select');
  await wait("document.querySelector('.net-tools select:open')");
  assert.equal(await evaluate(`(() => {
    const s = document.querySelector('select:open');
    const picker = getComputedStyle(s, '::picker(select)');
    const checked = s.selectedOptions[0];
    return picker.appearance === 'base-select' && picker.backgroundColor === getComputedStyle(s).backgroundColor
      && getComputedStyle(s, '::picker-icon').maskImage !== 'none'
      && getComputedStyle(checked, '::checkmark').maskImage !== 'none'
      && checked.getBoundingClientRect().height >= 32;
  })()`), true);
  await press('ArrowDown');
  await wait('document.activeElement.matches("option:focus-visible")');
  await press('Enter');
  await wait("document.querySelector('.net-tools select').value === 'online' && !document.querySelector('[data-status=offline]')");

  await click('.rv-select-compact');
  await wait("document.querySelector('.rv-select-compact:open')");
  await press('ArrowDown');
  await press('Enter');
  await wait("document.querySelector('.rv-select-compact').value === '25' && document.querySelector('.net-actions')");
  assert.equal(await evaluate("!!document.querySelector('.rv-table input[type=checkbox]')"), false);

  // Exercise a checkbox with an actual setting, now that the directory has no selection.
  await navigate('/nodes?tab=groups&create=1');
  await wait("document.querySelector('#group-editor') && !document.querySelector('dialog:modal').getAnimations().length");
  await click('#group-editor .net-section > summary');
  await wait("document.querySelector('#group-editor details[open]') && !document.querySelector('#group-editor').getAnimations({subtree:true}).length");
  await click('#group-editor input[type=checkbox]');
  assert.equal(await evaluate(`(() => {
    const box = document.querySelector('#group-editor input[type=checkbox]');
    if (!box.checked || getComputedStyle(box).backgroundImage === 'none') return false;
    box.indeterminate = true;
    return getComputedStyle(box).backgroundImage.includes('linear-gradient');
  })()`), true);

  await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value: 'reduce' }] });
  await resize(360, 790);
  await navigate('/routes');
  await wait("document.querySelector('.rt-plus')");
  await click('.rt-plus');
  await wait("document.querySelector('#wiz-ingress')?.options.length > 1");
  await wait("document.querySelector('dialog:modal').getAnimations().length === 0");
  await evaluate(`(() => {
    const s = document.querySelector('#wiz-ingress');
    s.selectedIndex = 1;
    s.dispatchEvent(new Event('change', { bubbles: true }));
    s.scrollIntoView({ block: 'center' });
  })()`);
  await click('#wiz-ingress');
  await wait("document.querySelector('#wiz-ingress:open')");
  assert.equal(await evaluate(`(() => {
    const s = document.querySelector('#wiz-ingress');
    const r = s.selectedOptions[0].getBoundingClientRect();
    return s.scrollWidth <= s.clientWidth && r.left >= 0 && r.right <= innerWidth
      && r.top >= 0 && r.bottom <= innerHeight && r.height >= 44
      && getComputedStyle(s, '::picker(select)').animationName === 'none'
      && getComputedStyle(s, '::picker-icon').transitionDuration === '0s';
  })()`), true);
  await press('Escape');
  await wait("document.querySelector('#wiz-ingress:not(:open)') && document.activeElement.id === 'wiz-ingress'");

  await navigate('/nodes?create=1');
  await wait("document.querySelector('#node-editor') && !document.querySelector('dialog:modal').getAnimations().length");
  await click('#node-editor > .net-section > summary');
  await wait("document.querySelector('#node-editor details[open]') && !document.querySelector('#node-editor').getAnimations({subtree:true}).length");
  await click('.net-modes label:has(input[value=manual])');
  await wait("document.querySelector('input[type=radio][value=manual]:checked')");
  assert.equal(await evaluate("getComputedStyle(document.querySelector('input[type=radio]:checked')).backgroundImage.includes('radial-gradient')"), true);
  await send('Emulation.setEmulatedMedia', { features: [{ name: 'forced-colors', value: 'active' }] });
  assert.equal(await evaluate("['input[type=radio]', 'select'].every(q => getComputedStyle(document.querySelector(q)).appearance === 'auto')"), true);
});
