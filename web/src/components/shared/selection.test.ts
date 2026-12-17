import { describe, expect, it } from 'vitest';
import { applyRowClick, selectRange, toggleRow } from './selection';

const ORDER = ['a', 'b', 'c', 'd', 'e'] as const;

describe('toggleRow', () => {
  it('adds an unselected row and moves the anchor', () => {
    const result = toggleRow(new Set<string>(), 'b');
    expect([...result.selected]).toEqual(['b']);
    expect(result.anchor).toBe('b');
  });

  it('removes a selected row and moves the anchor', () => {
    const result = toggleRow(new Set(['a', 'b']), 'b');
    expect([...result.selected]).toEqual(['a']);
    expect(result.anchor).toBe('b');
  });

  it('does not mutate the input set', () => {
    const input = new Set(['a']);
    toggleRow(input, 'b');
    expect([...input]).toEqual(['a']);
  });
});

describe('selectRange', () => {
  it('selects the inclusive range downwards from the anchor', () => {
    const result = selectRange(new Set<string>(), 'b', 'd', ORDER);
    expect([...result.selected].sort()).toEqual(['b', 'c', 'd']);
    expect(result.anchor).toBe('d');
  });

  it('selects the inclusive range upwards from the anchor', () => {
    const result = selectRange(new Set(['e']), 'd', 'b', ORDER);
    expect([...result.selected].sort()).toEqual(['b', 'c', 'd', 'e']);
  });

  it('falls back to a toggle without an anchor', () => {
    const result = selectRange(new Set<string>(), null, 'c', ORDER);
    expect([...result.selected]).toEqual(['c']);
    expect(result.anchor).toBe('c');
  });

  it('falls back to a toggle when the anchor is off-page', () => {
    const result = selectRange(new Set<string>(), 'z', 'c', ORDER);
    expect([...result.selected]).toEqual(['c']);
  });
});

describe('applyRowClick', () => {
  it('routes plain clicks to toggle and Shift+clicks to range select', () => {
    expect([...applyRowClick(new Set<string>(), 'a', 'c', ORDER, false).selected]).toEqual(['c']);
    expect([...applyRowClick(new Set<string>(), 'a', 'c', ORDER, true).selected].sort()).toEqual([
      'a',
      'b',
      'c',
    ]);
  });
});
