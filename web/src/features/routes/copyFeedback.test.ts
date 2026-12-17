import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import en from '../../locales/en/routes.json';
import zh from '../../locales/zh/routes.json';
import { copyText, createCopyFeedback } from './copyFeedback';

const first = 'edge.example.invalid:8443';
const second = '[2001:db8::2]:9000';
const batch = [first, second, first].join('\n');

function stubClipboard() {
  const write = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
  vi.stubGlobal('navigator', { clipboard: { writeText: write } });
  return write;
}

function stubFallback() {
  const elements = new Set<object>();
  const area = {
    value: '',
    select: vi.fn(),
    remove: vi.fn(() => { elements.delete(area); }),
  };
  const createElement = vi.fn<(tag: string) => typeof area>(() => area);
  const append = vi.fn((child: typeof area) => { elements.add(child); });
  const exec = vi.fn<(command: string) => boolean>().mockReturnValue(true);
  vi.stubGlobal('document', { createElement, body: { appendChild: append }, execCommand: exec });
  return { area, createElement, append, exec, elements };
}

function deferredWrite() {
  let resolve!: () => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<void>((finish, fail) => { resolve = finish; reject = fail; });
  return { promise, resolve, reject };
}

function feedback() {
  const publish = vi.fn<Parameters<typeof createCopyFeedback>[0]>();
  const controller = createCopyFeedback(publish);
  const scope = { workspace: 'fixture-a', user: 'fixture-account-a' };
  const deactivate = controller.activate(scope);
  return { controller, scope, deactivate, publish };
}

beforeEach(() => {
  vi.stubGlobal('navigator', undefined);
  vi.stubGlobal('document', undefined);
});
afterEach(() => { vi.unstubAllGlobals(); });

describe('address clipboard adapter', () => {
  it('passes text unchanged to the modern API and skips the fallback on success', async () => {
    const write = stubClipboard();
    const fallback = stubFallback();
    await expect(copyText(batch)).resolves.toBeUndefined();
    expect(write.mock.calls).toEqual([[batch]]);
    expect(fallback.createElement).not.toHaveBeenCalled();
  });

  it.each(['unavailable', 'rejected', 'thrown'] as const)('uses one clean textarea fallback when modern clipboard is %s', async (modern) => {
    if (modern === 'rejected') stubClipboard().mockRejectedValue(new Error('synthetic denial'));
    if (modern === 'thrown') stubClipboard().mockImplementation(() => { throw new Error('synthetic exception'); });
    const { area, createElement, append, exec, elements } = stubFallback();
    await expect(copyText(batch)).resolves.toBeUndefined();
    expect(createElement.mock.calls).toEqual([['textarea']]);
    expect(append.mock.calls).toEqual([[area]]);
    expect(area.value).toBe(batch);
    expect(area.select).toHaveBeenCalledTimes(1);
    expect(exec.mock.calls).toEqual([['copy']]);
    expect(area.remove).toHaveBeenCalledTimes(1);
    expect(elements.size).toBe(0);
  });

  it('rejects false instead of claiming success, and cleans the textarea', async () => {
    const { area, exec, elements } = stubFallback();
    exec.mockReturnValue(false);
    await expect(copyText(first)).rejects.toThrow('clipboard copy failed');
    expect(area.remove).toHaveBeenCalledTimes(1);
    expect(elements.size).toBe(0);
  });

  it.each(['select', 'exec'] as const)('cleans the textarea even if %s throws', async (step) => {
    const { area, exec, elements } = stubFallback();
    const error = new Error('synthetic fallback exception');
    (step === 'select' ? area.select : exec).mockImplementation(() => { throw error; });
    await expect(copyText(first)).rejects.toBe(error);
    expect(area.remove).toHaveBeenCalledTimes(1);
    expect(elements.size).toBe(0);
  });

  it('retains the empty-input and unavailable-browser rejection contracts', async () => {
    const write = stubClipboard();
    await expect(copyText('')).rejects.toThrow('nothing to copy');
    expect(write).not.toHaveBeenCalled();
    vi.stubGlobal('navigator', {});
    await expect(copyText(first)).rejects.toThrow('clipboard unavailable');
  });
});

describe('scoped address copy feedback', () => {
  it('clears a previous message and waits for confirmation before reporting another success', async () => {
    const write = stubClipboard();
    const { controller, scope, publish } = feedback();
    await controller.copy(scope, first);
    const latest = deferredWrite();
    write.mockReturnValueOnce(latest.promise);
    const pending = controller.copy(scope, second);
    expect(publish.mock.calls).toEqual([[null], [{ scope, key: 'actions.copied' }], [null]]);
    latest.resolve();
    await pending;
    expect(publish).toHaveBeenLastCalledWith({ scope, key: 'actions.copied' });
  });

  it.each(['false', 'throw', 'unavailable'] as const)('reports only a localized error key for a %s fallback', async (mode) => {
    stubClipboard().mockRejectedValue(new Error('synthetic internal clipboard detail'));
    if (mode === 'false') stubFallback().exec.mockReturnValue(false);
    if (mode === 'throw') stubFallback().exec.mockImplementation(() => { throw new Error('synthetic internal fallback detail'); });
    const { controller, scope, publish } = feedback();
    await expect(controller.copy(scope, first)).resolves.toBeUndefined();
    expect(publish.mock.calls).toEqual([[null], [{ scope, key: 'actions.copyFailed' }]]);
  });

  it('reports success when the fallback really copied', async () => {
    stubFallback();
    const { controller, scope, publish } = feedback();
    await controller.copy(scope, batch);
    expect(publish).toHaveBeenLastCalledWith({ scope, key: 'actions.copied' });
  });

  it('ignores an older failure without starting an older fallback after a newer success', async () => {
    const older = deferredWrite();
    const write = stubClipboard().mockReturnValueOnce(older.promise);
    const fallback = stubFallback();
    const { controller, scope, publish } = feedback();
    const stale = controller.copy(scope, first);
    await controller.copy(scope, batch);
    older.reject(new Error('synthetic late rejection'));
    await stale;
    expect(write.mock.calls).toEqual([[first], [batch]]);
    expect(fallback.createElement).not.toHaveBeenCalled();
    expect(publish.mock.calls).toEqual([[null], [null], [{ scope, key: 'actions.copied' }]]);
  });

  it('does not overwrite a newer failure with an older completion', async () => {
    const older = deferredWrite();
    stubClipboard().mockReturnValueOnce(older.promise).mockRejectedValueOnce(new Error('synthetic denial'));
    stubFallback().exec.mockReturnValue(false);
    const { controller, scope, publish } = feedback();
    const stale = controller.copy(scope, first);
    await controller.copy(scope, second);
    older.resolve();
    await stale;
    expect(publish.mock.calls).toEqual([[null], [null], [{ scope, key: 'actions.copyFailed' }]]);
  });

  it.each([null, undefined, ''])('supersedes pending feedback without writing an empty address (%s)', async (value) => {
    const older = deferredWrite();
    const write = stubClipboard().mockReturnValueOnce(older.promise);
    const fallback = stubFallback();
    const { controller, scope, publish } = feedback();
    const stale = controller.copy(scope, first);
    await controller.copy(scope, value);
    older.reject(new Error('synthetic late rejection'));
    await stale;
    expect(write.mock.calls).toEqual([[first]]);
    expect(fallback.createElement).not.toHaveBeenCalled();
    expect(publish.mock.calls).toEqual([[null], [{ scope, key: 'actions.noAddressesToCopy' }]]);
  });

  it.each(['workspace', 'user'] as const)('retires requests and click handlers after switching %s and coming back', async (field) => {
    const oldA = deferredWrite();
    const oldB = deferredWrite();
    const write = stubClipboard().mockReturnValueOnce(oldA.promise).mockReturnValueOnce(oldB.promise);
    const fallback = stubFallback();
    const { controller, scope, deactivate, publish } = feedback();
    const staleA = controller.copy(scope, first);
    deactivate();
    const next = { ...scope, [field]: 'fixture-b' };
    const closeNext = controller.activate(next);
    const staleB = controller.copy(next, second);
    closeNext();
    const returned = { ...scope };
    controller.activate(returned);
    await controller.copy(scope, 'must-not-write.example.invalid:42');
    await controller.copy(returned, batch);
    oldA.reject(new Error('synthetic late rejection'));
    oldB.resolve();
    await Promise.all([staleA, staleB]);
    expect(write.mock.calls).toEqual([[first], [second], [batch]]);
    expect(fallback.createElement).not.toHaveBeenCalled();
    expect(publish.mock.calls).toEqual([[null], [null], [null], [{ scope: returned, key: 'actions.copied' }]]);
    expect(publish.mock.lastCall?.[0]?.scope).toBe(returned);
  });

  it.each(['resolved', 'rejected'] as const)('discards a late %s write on unmount', async (outcome) => {
    const older = deferredWrite();
    const write = stubClipboard().mockReturnValueOnce(older.promise);
    const fallback = stubFallback();
    const { controller, scope, deactivate, publish } = feedback();
    const stale = controller.copy(scope, first);
    deactivate();
    await controller.copy(scope, second);
    if (outcome === 'resolved') older.resolve();
    else older.reject(new Error('synthetic late rejection'));
    await stale;
    expect(write.mock.calls).toEqual([[first]]);
    expect(fallback.createElement).not.toHaveBeenCalled();
    expect(publish.mock.calls).toEqual([[null]]);
  });

  it.each([['English', en], ['Chinese', zh]] as const)('has distinct %s feedback for success, failure and no addresses', (_language, { actions }) => {
    const messages = [actions.copied, actions.copyFailed, actions.noAddressesToCopy];
    expect(messages.every((message) => message.trim().length > 0)).toBe(true);
    expect(new Set(messages).size).toBe(3);
  });
});
