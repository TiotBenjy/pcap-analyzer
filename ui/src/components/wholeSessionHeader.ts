import { createElement, type ReactNode } from 'react';
import { WholeSessionHeader } from './WholeSession';

/**
 * `header` of a DataTable column whose values were folded at import: the label as is, or under a
 * time range the label with the "Whole session" line below it (`WholeSessionHeader`). Pass
 * `ranged && wide` when the narrow card layout explains it in a note instead.
 */
export function wholeSessionHeader(label: string, ranged: boolean): string | (() => ReactNode) {
  if (!ranged) return label;
  const header = () => createElement(WholeSessionHeader, { label, ranged: true });
  // The name of the column for its resize handle (`columnName` in DataTable).
  return Object.assign(header, { [LABEL]: label });
}

const LABEL = Symbol('column label');

/** Label carried by a header made by `wholeSessionHeader`, if any. */
export function labelOf(header: unknown): string | undefined {
  if (typeof header !== 'function') return undefined;
  const label: unknown = (header as { [LABEL]?: unknown })[LABEL];
  return typeof label === 'string' ? label : undefined;
}
