// Typed client of the Network graph images (crates/netsift-api/src/graph_images.rs, ADR-068): the
// UI draws the image, the server writes it in the exports folder under a name of its own. Delivery
// reuses the exported files: desktop opens the folder, the web build downloads the file.

import { apiFetch } from './client';
import type { GraphImageFormat } from './types/GraphImageFormat';
import type { SavedGraphImage } from './types/SavedGraphImage';

/** Writes an image of the graph of a session in the exports folder. */
export async function saveGraphImage(sessionId: string, format: GraphImageFormat, image: Blob): Promise<SavedGraphImage> {
  const res = await apiFetch(`/sessions/${encodeURIComponent(sessionId)}/exports/graph?format=${format}`, {
    method: 'POST',
    raw: image,
  });
  return (await res.json()) as SavedGraphImage;
}
