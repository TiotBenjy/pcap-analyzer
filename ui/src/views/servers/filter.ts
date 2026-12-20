/** Which filters narrow the server list: its empty states name them. */
export type ActiveFilter = 'search' | 'categories' | 'both';

/** The active filters (`null`: none, the list is complete). */
export function activeFilter(search: boolean, categories: boolean): ActiveFilter | null {
  if (search && categories) return 'both';
  if (search) return 'search';
  return categories ? 'categories' : null;
}
