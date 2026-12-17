// Run from either web/ or web-pro/ with a built bundle. All data is synthetic.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { chrome } from './panels-chrome.mjs';

const checkResetBeforeNavigation = `(() => {
  const inputs = [...document.querySelectorAll('#change-password input')];
  window.addEventListener('pagehide', () => {
    sessionStorage.setItem('formWasCleared', String(inputs.length === 3 && inputs.every(el => !el.value)));
  }, { once: true });
})()`;

for (const lang of ['en', 'zh']) {
  test('account password confirmation, rejection and fresh sign-in in ' + lang, async t => {
    const { send, wait, run, click, visit, width } = await chrome(t, () => ({ data: [] }), lang);
    await send('Page.enable');
    await send('Page.addScriptToEvaluateOnNewDocument', { source: `(() => {
      const actor = { user_id: 'demo', tenant_id: 'workspace', role: 'user', scopes: [], auth_method: 'cookie-session' };
      const original = window.fetch;
      window.writes = 0;
      window.fetch = async (...args) => {
        const request = new Request(...args);
        const path = new URL(request.url).pathname;
        if (path.endsWith('/auth/me')) return location.search.includes('password-changed')
          ? Response.json({code:'UNAUTHORIZED', message:'fixture'}, {status:401}) : Response.json({data:actor});
        if (path.endsWith('/capabilities')) return Response.json({data:{capabilities:[]}});
        if (path.endsWith('/auth/change-password')) {
          window.writes++;
          const body = await request.json();
          if (request.method !== 'POST' || !request.headers.get('x-csrf-token') ||
            Object.keys(body).length !== 2 || body.new_password !== ' synthetic 1234 ' ||
            body.current_password !== 'fixture-only') return Response.error();
          if (window.writes === 1) {
            await new Promise(resolve => { window.rejectCurrent = resolve; });
            return Response.json({code:'VALIDATION_FAILED', message:'private diagnostic',
              params:{reason_code:'current_password_invalid'}}, {status:400});
          }
          if (window.writes === 2) return Response.json({code:'RATE_LIMITED', message:'fixture'}, {status:429});
          if (window.writes === 3) throw new TypeError('fixture network failure');
          return Response.json({data:{changed:true}});
        }
        return original(request);
      };
    })()` });
    await width(lang === 'zh' ? 360 : 1280, 820);
    await visit('/account/security', '#account-password');
    assert.equal(await run('document.getElementById("account-password").open'), false);
    await click('#account-password > summary');
    await wait('document.getElementById("password-current").offsetWidth > 0');
    const submit = mismatch => run(`(() => {
      const form = document.getElementById('change-password');
      form.querySelector('#password-current').value = 'fixture-only';
      form.querySelector('#password-next').value = ' synthetic 1234 ';
      form.querySelector('#password-confirm').value = ${mismatch ? "'different'" : "' synthetic 1234 '"};
      form.requestSubmit();
    })()`);
    await submit(true);
    await wait('document.querySelector("#change-password [role=alert]")');
    assert.equal(await run('window.writes'), 0);
    assert.equal(await run('document.activeElement.id'), 'password-confirm');
    const values = () => run('Array.from(document.querySelectorAll("#change-password input"), el => el.value)');
    const hidden = '[...document.querySelectorAll("#change-password input")].every(el => el.type === "password")';
    await click('#password-next + button');
    await wait('document.getElementById("password-next").type === "text"');
    await run('void (window.previousInput = document.getElementById("password-next"))');
    await submit(false);
    await wait('!!window.rejectCurrent && document.querySelector("#change-password input:disabled")');
    assert.ok(await run(hidden));
    await run('window.rejectCurrent()');
    await wait('document.querySelector("#change-password [role=alert]") && document.activeElement.id === "password-current"');
    assert.ok(await run('window.previousInput === document.getElementById("password-next")'));
    assert.ok(await run(hidden));
    assert.deepEqual(await values(), ['', ' synthetic 1234 ', ' synthetic 1234 ']);
    await run('document.getElementById("password-current").value = "fixture-only"');
    for (const count of [2, 3]) {
      await run('document.getElementById("change-password").requestSubmit()');
      await wait('window.writes === ' + count + ' && document.querySelector("#change-password [role=alert]")');
      assert.deepEqual(await values(), ['fixture-only', ' synthetic 1234 ', ' synthetic 1234 ']);
      assert.ok(await run(hidden));
    }
    await click('#password-confirm + button');
    await click('#account-password > summary');
    await wait('!document.getElementById("account-password").open && !document.querySelector("#change-password [role=alert]")');
    assert.deepEqual(await values(), ['', '', '']);
    await click('#account-password > summary');
    await wait('document.getElementById("password-current").offsetWidth > 0');
    assert.ok(await run(hidden));
    assert.doesNotMatch(await run('document.body.innerText + JSON.stringify([localStorage,sessionStorage])'),
      /fixture-only|synthetic 1234|private diagnostic/);
    assert.equal(await run('document.documentElement.scrollWidth <= innerWidth'), true);
    await run(checkResetBeforeNavigation);
    await submit(false);
    await wait('location.pathname === "/console/login" && document.querySelector("#login-password")');
    assert.equal(await run('location.search'), '?reason=password-changed');
    assert.equal(await run('sessionStorage.getItem("formWasCleared")'), 'true');
    assert.match(await run('document.body.innerText'), lang === 'zh' ? /密码已修改/ : /Password changed/);
  });
}

test('the password draft is cleared before reloading a changed account', async t => {
  let actor = 'demo';
  let writes = 0;
  const { visit, click, run, wait } = await chrome(t, path => {
    if (path.endsWith('/auth/me')) return { data: {
      user_id: actor, tenant_id: 'workspace', role: 'user', scopes: [], auth_method: 'cookie-session',
    } };
    if (path.endsWith('/capabilities')) return { data: { capabilities: [] } };
    if (path.endsWith('/auth/change-password')) writes++;
    return { data: [] };
  }, 'en');
  await visit('/account/security', '#account-password');
  await click('#account-password > summary');
  await run(checkResetBeforeNavigation);
  actor = 'other';
  await run(`(() => {
    const form = document.getElementById('change-password');
    form.elements.current.value = 'fixture-only';
    form.elements.next.value = form.elements.confirm.value = 'synthetic new example';
    form.requestSubmit();
  })()`);
  await wait('sessionStorage.getItem("formWasCleared") && document.querySelector("#account-password:not([open])")');
  assert.equal(await run('sessionStorage.getItem("formWasCleared")'), 'true');
  assert.equal(writes, 0);
});
