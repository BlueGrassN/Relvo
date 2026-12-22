// Use actual clicks and keyboard input against the operator's rule editor.
export const field = selector => 'document.querySelector(' + JSON.stringify(selector) + ')';

export function controls({ run, wait, send, click }) {
  const settled = () => wait(`[...document.querySelectorAll('dialog:modal')].every(panel =>
    panel.getAnimations({ subtree: true }).every(a => a.effect.getTiming().iterations === Infinity))`);
  const press = async selector => {
    await wait(field(selector));
    await settled();
    await click(selector);
  };
  const expand = async selector => {
    if (!await run('!!' + field(selector + '[open]'))) await press(selector + ' > summary');
    await wait(field(selector + '[open]'));
  };
  const choose = async (selector, value) => {
    const option = selector + ' option[value=' + JSON.stringify(value) + ']:enabled';
    await wait(field(option));
    await press(selector);
    await wait(field(selector + ':open'));
    await click(option);
    await wait(field(selector) + '.value === ' + JSON.stringify(value));
  };
  const enter = async (selector, text) => {
    await press(selector);
    await run('document.activeElement.select()');
    await send('Input.insertText', { text });
    await wait(field(selector) + '.value === ' + JSON.stringify(text));
  };
  return { press, expand, enter, choose };
}
