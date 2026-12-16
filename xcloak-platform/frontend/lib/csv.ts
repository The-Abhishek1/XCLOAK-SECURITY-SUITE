// Quote CSV values and neutralize cells that spreadsheet apps treat as formulas.
export function csvCell(value: string): string {
  const text = /^[\s\uFEFF]*[=+@-]|^[\t\r\n]/.test(value) ? "'" + value : value;
  return `"${text.replace(/"/g, '""')}"`;
}
