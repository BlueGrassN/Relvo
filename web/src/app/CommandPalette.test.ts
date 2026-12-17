import { describe, expect, it } from 'vitest';
import { filterPaletteCommands, type PaletteCommand } from './shellContext';

const COMMANDS: PaletteCommand[] = [
  { id: 'nav:nodes', label: 'Nodes', keywords: ['/nodes'] },
  { id: 'entity:route-1', label: 'Port 8388 relay', keywords: ['8388', 'example.com', 'alice'] },
  { id: 'action:refresh', label: 'Refresh status' },
];

describe('filterPaletteCommands', () => {
  it('returns everything for an empty query', () => {
    expect(filterPaletteCommands(COMMANDS, '')).toHaveLength(3);
    expect(filterPaletteCommands(COMMANDS, '   ')).toHaveLength(3);
  });

  it('matches labels case-insensitively', () => {
    expect(filterPaletteCommands(COMMANDS, 'NODES').map((c) => c.id)).toEqual(['nav:nodes']);
  });

  it('matches entity keywords (port/target/remark/username seam)', () => {
    expect(filterPaletteCommands(COMMANDS, '8388').map((c) => c.id)).toEqual(['entity:route-1']);
    expect(filterPaletteCommands(COMMANDS, 'alice').map((c) => c.id)).toEqual(['entity:route-1']);
    expect(filterPaletteCommands(COMMANDS, 'example.com').map((c) => c.id)).toEqual([
      'entity:route-1',
    ]);
  });

  it('returns nothing when nothing matches', () => {
    expect(filterPaletteCommands(COMMANDS, 'zzz')).toEqual([]);
  });
});
