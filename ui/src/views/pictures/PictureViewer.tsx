import { ChevronLeft, ChevronRight, Download, FileCode, ImageOff } from 'lucide-react';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useRendition } from '../../api/objectQueries';
import { downloadObject, hasRendition } from '../../api/objects';
import type { ObjectItem } from '../../api/types/ObjectItem';
import { Button } from '../../components/Button';
import { Dialog } from '../../components/Dialog';
import { CaptureText } from '../../components/CaptureText';
import { CopyButton } from '../../components/CopyButton';
import { Endpoint } from '../../components/Endpoint';
import { formatBytes, formatCount } from '../../lib/format';
import { visibleText } from '../../lib/visibleText';
import { dimensions, displayName, typeLabel } from './format';
import { Timestamp } from '../../components/Timestamp';

interface PictureViewerProps {
  sessionId: string;
  items: readonly ObjectItem[];
  index: number;
  onIndex: (index: number) => void;
  onClose: () => void;
}

/**
 * Viewer of one image: PNG preview re-encoded by the backend (never the original) on a neutral
 * background, metadata, download, previous / next (buttons and arrow keys).
 */
export function PictureViewer({ sessionId, items, index, onIndex, onClose }: PictureViewerProps) {
  const { t } = useTranslation();
  const item = items[index];
  const [downloadFailed, setDownloadFailed] = useState(false);
  const count = items.length;
  const hasPrev = index > 0;
  const hasNext = index < count - 1;
  const prevRef = useRef<HTMLButtonElement>(null);
  const nextRef = useRef<HTMLButtonElement>(null);

  // At an end of the list, the button just used is disabled: focus moves to the other one
  // instead of being lost.
  useEffect(() => {
    const active = document.activeElement;
    const lost = active === null || active === document.body;
    if (!hasNext && (lost || active === nextRef.current)) prevRef.current?.focus();
    else if (!hasPrev && (lost || active === prevRef.current)) nextRef.current?.focus();
  }, [hasPrev, hasNext]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.altKey || e.ctrlKey || e.metaKey) return;
      if (e.key === 'ArrowLeft' && index > 0) onIndex(index - 1);
      else if (e.key === 'ArrowRight' && index < count - 1) onIndex(index + 1);
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
    };
  }, [index, count, onIndex]);

  if (item === undefined) return null;
  const name = displayName(item);

  return (
    <Dialog
      open
      size="lg"
      onClose={onClose}
      title={
        <span title={visibleText(name)}>
          <CaptureText value={name} />
        </span>
      }
      description={t('views.pictures.viewer.position', { index: formatCount(index + 1), total: formatCount(count) })}
      footer={
        <>
          {downloadFailed && (
            <span role="alert" className="mr-auto text-meta text-danger">
              {t('views.pictures.viewer.downloadError')}
            </span>
          )}
          <Button
            ref={prevRef}
            icon
            aria-label={t('views.pictures.viewer.previous')}
            title={t('views.pictures.viewer.previous')}
            disabled={!hasPrev}
            onClick={() => {
              onIndex(index - 1);
            }}
          >
            <ChevronLeft aria-hidden size={16} strokeWidth={1.75} />
          </Button>
          <Button
            ref={nextRef}
            icon
            aria-label={t('views.pictures.viewer.next')}
            title={t('views.pictures.viewer.next')}
            disabled={!hasNext}
            onClick={() => {
              onIndex(index + 1);
            }}
          >
            <ChevronRight aria-hidden size={16} strokeWidth={1.75} />
          </Button>
          <Button
            variant="primary"
            data-autofocus
            onClick={() => {
              setDownloadFailed(false);
              downloadObject(sessionId, item).catch(() => {
                setDownloadFailed(true);
              });
            }}
          >
            <span className="inline-flex items-center gap-1.5">
              <Download aria-hidden size={16} strokeWidth={1.75} />
              {t('views.pictures.viewer.download')}
            </span>
          </Button>
        </>
      }
    >
      <div className="flex min-w-0 flex-col gap-4">
        <Preview key={item.sha256} sessionId={sessionId} item={item} />
        <Metadata item={item} />
      </div>
    </Dialog>
  );
}

function Preview({ sessionId, item }: { sessionId: string; item: ObjectItem }) {
  const { t } = useTranslation();
  const renderable = hasRendition(item);
  const preview = useRendition(sessionId, item.sha256, 'preview', renderable);
  let content: ReactNode;
  if (!renderable || preview.isError) {
    const svg = item.mime === 'image/svg+xml';
    const Icon = svg ? FileCode : ImageOff;
    const note = svg
      ? t('views.pictures.viewer.svgNote')
      : renderable
        ? t('views.pictures.viewer.previewError')
        : t('views.pictures.viewer.failedNote');
    content = (
      <span className="flex max-w-sm flex-col items-center gap-2 px-4 text-center text-body text-muted">
        <Icon aria-hidden size={32} strokeWidth={1.5} />
        {note}
      </span>
    );
  } else if (preview.data === undefined) {
    content = <span aria-hidden className="size-full animate-pulse bg-subtle" />;
  } else {
    content = <img src={preview.data} alt={visibleText(displayName(item))} className="max-h-full max-w-full object-contain" />;
  }
  return (
    <div className="flex h-[min(55vh,520px)] min-h-40 w-full items-center justify-center overflow-hidden rounded-md bg-subtle">
      {content}
    </div>
  );
}

function Metadata({ item }: { item: ObjectItem }) {
  const { t } = useTranslation();
  const unknown = t('views.pictures.viewer.unknown');
  const url = item.url ?? item.uri;
  // A file received or sent by FTP or SMB has a path, not a URL.
  const urlLabel = t(
    item.source === 'ftp'
      ? 'views.pictures.viewer.ftpPath'
      : item.source === 'smb'
        ? 'views.pictures.viewer.smbPath'
        : 'views.pictures.viewer.url',
  );
  const shaLabel = t('views.pictures.viewer.sha256');
  // Only HTTP names a host (`Host` header) and declares a type (`Content-Type`): an FTP or SMB
  // file has neither, and "Unknown" would read as missing data (its server is the row below).
  const http = item.source === 'http';
  const rows: [string, ReactNode][] = [
    [urlLabel, url === null ? unknown : <Copyable value={url} name={urlLabel} />],
    ...(item.source === 'smb'
      ? [[t('views.pictures.viewer.share'), item.share === null ? unknown : <CaptureText value={item.share} />] as [string, ReactNode]]
      : http || item.host !== null
        ? [[t('views.pictures.viewer.host'), item.host === null ? unknown : <CaptureText value={item.host} />] as [string, ReactNode]]
        : []),
    [t('views.pictures.viewer.protocol'), item.source.toUpperCase()],
    [t('views.pictures.viewer.server'), <Endpoint endpoint={item.server} port={item.server_port} />],
    [t('views.pictures.viewer.client'), <Endpoint endpoint={item.client} />],
    [t('views.pictures.viewer.flow'), item.flow_id],
    [t('views.pictures.viewer.type'), <CaptureText value={`${typeLabel(item.mime)} (${item.mime})`} />],
    ...(http || item.declared_type !== null
      ? [
          [
            t('views.pictures.viewer.declared'),
            item.declared_type === null ? unknown : <CaptureText value={item.declared_type} />,
          ] as [string, ReactNode],
        ]
      : []),
    [t('views.pictures.viewer.dimensions'), dimensions(item) ?? unknown],
    [t('views.pictures.viewer.size'), `${formatBytes(item.size)} (${formatCount(item.size)})`],
    [t('views.pictures.viewer.occurrences'), formatCount(item.occurrences)],
    [t('views.pictures.viewer.firstSeen'), <Timestamp us={item.first_ts_us} />],
    [t('views.pictures.viewer.lastSeen'), <Timestamp us={item.last_ts_us} />],
    [shaLabel, <Copyable value={item.sha256} name={shaLabel} />],
  ];
  return (
    <dl className="grid min-w-0 grid-cols-1 gap-x-4 gap-y-1.5 text-body sm:grid-cols-[minmax(8rem,auto)_minmax(0,1fr)]">
      {rows.map(([label, value]) => (
        <div key={label} className="contents">
          <dt className="text-meta text-muted sm:text-body">{label}</dt>
          <dd className="min-w-0 font-mono text-meta break-all">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** A long value (URL, digest), wrapped, with a copy button that copies the raw value. */
function Copyable({ value, name }: { value: string; name: string }) {
  return (
    <span className="flex min-w-0 items-start gap-1">
      <span className="min-w-0 flex-1 break-all">
        <CaptureText value={value} />
      </span>
      <CopyButton value={value} name={name} />
    </span>
  );
}
