import type { ColumnDef } from '@tanstack/react-table';
import type { TFunction } from 'i18next';
import { Download, FolderOpen, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { useDeleteExportFile, useExportFiles } from '../../api/exportFileQueries';
import { EXPORT_FILE_BUSY, EXPORT_FILE_LOCKED, exportFileDownloadUrl } from '../../api/exportFiles';
import { deliversByFolder, openExportFolder } from '../../api/exports';
import { useServerInfo } from '../../api/queries';
import type { ExportFile } from '../../api/types/ExportFile';
import { Button } from '../../components/Button';
import { Card } from '../../components/Card';
import { DataTable } from '../../components/DataTable';
import { Dialog } from '../../components/Dialog';
import { ErrorNote } from '../../components/ErrorNote';
import { ErrorState } from '../../components/ErrorState';
import { MiddleTruncate } from '../../components/MiddleTruncate';
import { Skeleton } from '../../components/Skeleton';
import { formatBytes, formatCount, formatTimestamp, timeZoneLabel } from '../../lib/format';

const icon = { 'aria-hidden': true, size: 16, strokeWidth: 1.75 } as const;
/** Files shown without a scroll of their own (cards included). */
const SMALL_LIST = 12;

/**
 * Settings > Exported files: the Save PCAP exports and reports of the exports folder, of every
 * session (ADR-047). Download in web mode, the folder opened in the desktop app, deletion after a
 * confirmation (never on a read-only server).
 */
export function ExportFilesCard() {
  const { t } = useTranslation();
  const files = useExportFiles();
  const info = useServerInfo();
  const readOnly = info.data?.read_only ?? true;
  const [deleting, setDeleting] = useState<ExportFile | null>(null);
  const [openFailed, setOpenFailed] = useState<unknown>(null);
  const folder = files.data?.folder;

  const actions =
    deliversByFolder() && folder !== undefined ? (
      <Button
        onClick={() => {
          setOpenFailed(null);
          openExportFolder(folder).catch((e: unknown) => {
            setOpenFailed(e);
          });
        }}
      >
        <FolderOpen {...icon} />
        {t('views.exportFiles.openFolder')}
      </Button>
    ) : undefined;

  return (
    <Card title={t('views.exportFiles.title')} actions={actions} flush>
      <div className="flex min-w-0 flex-col gap-2 px-3 pt-3 sm:px-4 sm:pt-4" data-testid="export-files">
        <p className="break-words text-muted">{t('views.exportFiles.description')}</p>
        {openFailed !== null && <ErrorNote error={openFailed} format={() => t('views.exportFiles.openError')} />}
      </div>
      <FileList
        query={files}
        readOnly={readOnly}
        onDelete={setDeleting}
      />
      {deleting !== null && (
        <DeleteDialog
          file={deleting}
          onClose={() => {
            setDeleting(null);
          }}
        />
      )}
    </Card>
  );
}

function FileList({
  query,
  readOnly,
  onDelete,
}: {
  query: ReturnType<typeof useExportFiles>;
  readOnly: boolean;
  onDelete: (file: ExportFile) => void;
}) {
  const { t, i18n } = useTranslation();
  const web = !deliversByFolder();
  const columns = useMemo<ColumnDef<ExportFile, unknown>[]>(
    () => [
      {
        id: 'name',
        meta: { card: 'title' },
        accessorFn: (f) => f.name,
        header: t('views.exportFiles.col.name'),
        // The columns fit 768 px (about 736 px for the table) with the actions in view.
        size: 250,
        cell: ({ row }) => <MiddleTruncate text={row.original.name} className="font-mono text-meta" />,
      },
      {
        id: 'kind',
        // The label is rendered by the cell: accessor values are cached per row and would keep the
        // language of the first render.
        accessorFn: (f) => f.kind,
        header: t('views.exportFiles.col.kind'),
        size: 120,
        cell: ({ row }) => (
          <span className="block truncate">{t(`views.exportFiles.kind.${row.original.kind}`)}</span>
        ),
      },
      {
        id: 'size',
        meta: { align: 'right' },
        accessorFn: (f) => f.size,
        header: t('views.exportFiles.col.size'),
        size: 96,
        cell: ({ row }) => <span className="num">{formatBytes(row.original.size, i18n.language)}</span>,
      },
      {
        id: 'modified',
        accessorFn: (f) => f.modified_at_us ?? 0,
        header: t('views.exportFiles.col.modified', { zone: timeZoneLabel() }),
        size: 160,
        cell: ({ row }) => {
          const us = row.original.modified_at_us;
          return <span className="num whitespace-nowrap">{us === null ? '' : formatTimestamp(us)}</span>;
        },
      },
      {
        id: 'actions',
        meta: { card: 'action', align: 'right' },
        header: () => <span className="sr-only">{t('views.exportFiles.col.actions')}</span>,
        size: 88,
        enableResizing: false,
        enableSorting: false,
        cell: ({ row }) => {
          const name = row.original.name;
          return (
            <div className="flex items-center justify-end gap-1">
              {web && (
                <a
                  href={exportFileDownloadUrl(name)}
                  download={name}
                  aria-label={t('views.exportFiles.download', { name })}
                  title={t('views.exportFiles.download', { name })}
                  className="inline-flex size-8 items-center justify-center rounded-md text-muted hover:bg-subtle hover:text-fg"
                >
                  <Download {...icon} />
                </a>
              )}
              <Button
                variant="ghost"
                icon
                disabled={readOnly}
                aria-label={t('views.exportFiles.delete', { name })}
                title={readOnly ? t('views.exportFiles.readOnly') : t('views.exportFiles.delete', { name })}
                onClick={() => {
                  onDelete(row.original);
                }}
              >
                <Trash2 {...icon} />
              </Button>
            </div>
          );
        },
      },
    ],
    [t, i18n.language, web, readOnly, onDelete],
  );

  if (query.isPending)
    return (
      <div className="flex flex-col gap-2 p-3 sm:p-4" aria-busy="true">
        <span className="sr-only">{t('common.loading')}</span>
        <Skeleton height={32} />
        <Skeleton height={32} />
      </div>
    );
  if (query.isError)
    return (
      <ErrorState
        error={query.error}
        message={t('views.exportFiles.loadError')}
        onRetry={() => {
          void query.refetch();
        }}
      />
    );
  const { files, total } = query.data;
  return (
    <div className="mt-3 border-t border-line">
      <DataTable
        ariaLabel={t('views.exportFiles.listLabel')}
        cards
        columns={columns}
        data={files}
        getRowId={(f) => f.name}
        // A few files: the whole list, without a scroll of its own.
        maxHeight={files.length <= SMALL_LIST ? SMALL_LIST * 120 : 480}
        emptyText={t('views.exportFiles.empty')}
      />
      {total > files.length && (
        <p className="border-t border-line px-3 py-2 text-meta text-muted sm:px-4" data-testid="export-files-truncated">
          {t('views.exportFiles.truncated', {
            shown: formatCount(files.length, i18n.language),
            total: formatCount(total, i18n.language),
          })}
        </p>
      )}
    </div>
  );
}

/** Message of a refused deletion. */
function deleteMessage(t: TFunction, error: unknown): string | null {
  if (!(error instanceof ApiError)) return null;
  if (error.kind === EXPORT_FILE_BUSY) return t('views.exportFiles.error.busy');
  if (error.kind === EXPORT_FILE_LOCKED) return t('views.exportFiles.error.locked');
  if (error.status === 404) return t('views.exportFiles.error.gone');
  return null;
}

function DeleteDialog({ file, onClose }: { file: ExportFile; onClose: () => void }) {
  const { t } = useTranslation();
  const del = useDeleteExportFile();
  const known = del.isError ? deleteMessage(t, del.error) : null;

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('views.exportFiles.confirm.title')}
      footer={
        <>
          {/* Safe default: focus starts on Cancel. */}
          <Button data-autofocus onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="danger"
            disabled={del.isPending}
            onClick={() => {
              del.mutate(file.name, { onSuccess: onClose });
            }}
          >
            {t('views.exportFiles.confirm.action')}
          </Button>
        </>
      }
    >
      <div className="flex flex-col gap-2">
        <p className="[overflow-wrap:anywhere]">{t('views.exportFiles.confirm.text', { name: file.name })}</p>
        <p className="text-muted">{t('views.exportFiles.confirm.safe')}</p>
        {known !== null && (
          <p role="alert" className="text-meta text-danger">
            {known}
          </p>
        )}
        {del.isError && known === null && (
          <ErrorNote error={del.error} format={(message) => t('views.exportFiles.error.failed', { message })} />
        )}
      </div>
    </Dialog>
  );
}
