import { describe, expect, it } from 'vitest';
import { csvCell } from './csv';

describe('csvCell', () => {
  it('quotes values and neutralizes spreadsheet formulas', () => {
    expect(csvCell('plain')).toBe('"plain"');
    expect(csvCell('say "hello"')).toBe('"say ""hello"""');
    expect(csvCell('=1+1')).toBe('"\'=1+1"');
    expect(csvCell('+cmd')).toBe('"\'+cmd"');
  });
});
