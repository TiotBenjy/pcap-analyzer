import { Download, FolderOpen, ImageDown } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { exportFileDownloadUrl } from '../../api/exportFiles';
import { deliversByFolder, openExportFolder } from '../../api/exports';
import { saveGraphImage } from '../../api/graphImages';
import { useServerInfo } from '../../api/queries';
import type { GraphImageFormat } from '../../api/types/GraphImageFormat';
import type { SavedGraphImage } from '../../api/types/SavedGraphImage';
import { Button } from '../../components/Button';
import { ErrorNote } from '../../components/ErrorNote';
import { type GraphScene, sceneToPng, sceneToSvg } from './graphImage';

interface GraphExportProps {
  sessionId: string;
  /** Scene of the graph as drawn, `null` before sigma has drawn it. */
  scene: () => GraphScene | null;
}

type Status =
  | { state: 'idle' }
  | { state: 'saving'; format: GraphImageFormat }
  | { state: 'saved'; file: SavedGraphImage }
  | { state: 'failed'; error: unknown };

/** The image of a scene in a format (ADR-068). */
async function imageOf(scene: GraphScene, format: GraphImageFormat): Promise<Blob> {
  if (format === 'svg') return new Blob([sceneToSvg(scene)], { type: 'image/svg+xml' });
  return sceneToPng(scene);
}

/**
 * Export of the graph as shown, PNG or SVG (ADR-068): the image is drawn here, written by the
 * server in the exports folder (Settings > Exported files), then the folder opens (desktop) or the
 * file downloads (web). Not offered by a read-only server.
 */
export function GraphExport({ sessionId, scene }: GraphExportProps) {
  const { t } = useTranslation();
  const info = useServerInfo();
  const readOnly = info.data?.read_only ?? true;
  const [status, setStatus] = useState<Status>({ state: 'idle' });
  const [openFailed, setOpenFailed] = useState<unknown>(null);
  const labelId = useId();

  const save = (format: GraphImageFormat) => {
    const current = scene();
    if (current === null) {
      setStatus({ state: 'failed', error: new Error('graph not drawn') });
      return;
    }
    setOpenFailed(null);
    setStatus({ state: 'saving', format });
    imageOf(current, format)
      .then((image) => saveGraphImage(sessionId, format, image))
      .then((file) => {
        setStatus({ state: 'saved', file });
      })
      .catch((error: unknown) => {
        setStatus({ state: 'failed', error });
      });
  };

  const busy = status.state === 'saving';
  const button = (format: GraphImageFormat) => (
    <Button
      variant="secondary"
      disabled={readOnly || busy}
      title={readOnly ? t('views.network.export.readOnly') : t(`views.network.export.${format}Title`)}
      onClick={() => {
        save(format);
      }}
    >
      {t(`views.network.export.${format}`)}
    </Button>
  );

  return (
    <div className="flex min-w-0 flex-col gap-2 text-meta" data-testid="graph-export">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1.5 text-muted">
          <ImageDown aria-hidden size={16} strokeWidth={1.75} className="shrink-0" />
          <span id={labelId}>{t('views.network.export.label')}</span>
        </span>
        <div role="group" aria-labelledby={labelId} className="flex gap-2">
          {button('png')}
          {button('svg')}
        </div>
        {readOnly && <span className="text-muted">{t('views.network.export.readOnly')}</span>}
      </div>
      <div role="status" className="min-w-0">
        {status.state === 'saving' && <p className="text-muted">{t('views.network.export.saving')}</p>}
        {status.state === 'failed' && <ErrorNote error={status.error} format={() => t('views.network.export.failed')} />}
        {status.state === 'saved' && (
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-2">
            <p className="flex min-w-0 items-center gap-1.5">
              <span className="shrink-0 text-success">{t('views.network.export.saved')}</span>
              <span data-testid="truncatable" title={status.file.file_name} className="min-w-0 truncate font-mono">
                {status.file.file_name}
              </span>
            </p>
            {deliversByFolder() ? (
              <Button
                onClick={() => {
                  setOpenFailed(null);
                  openExportFolder(status.file.folder).catch((e: unknown) => {
                    setOpenFailed(e);
                  });
                }}
              >
                <FolderOpen aria-hidden size={16} strokeWidth={1.75} />
                {t('views.network.export.openFolder')}
              </Button>
            ) : (
              <a
                href={exportFileDownloadUrl(status.file.file_name)}
                download={status.file.file_name}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-surface px-3 font-medium text-fg hover:bg-subtle"
              >
                <Download aria-hidden size={16} strokeWidth={1.75} />
                {t('views.network.export.download')}
              </a>
            )}
          </div>
        )}
        {openFailed !== null && <ErrorNote error={openFailed} format={() => t('views.network.export.openError')} />}
      </div>
    </div>
  );
}
