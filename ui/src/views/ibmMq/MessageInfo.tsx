import { useTranslation } from 'react-i18next';
import type { MqMessageInfo } from '../../api/types/MqMessageInfo';
import { missingBytes } from './format';
import { msgTypeLabel, persistenceLabel } from './labels';
import { DL, ExcerptView, Field, Mono } from './parts';
import { CaptureText } from '../../components/CaptureText';

/** Hexadecimal identifier, or nothing when every byte is zero (`MQMI_NONE`, `MQCI_NONE`). */
function identifier(hex: string | null): string | null {
  if (hex === null || /^0*$/.test(hex)) return null;
  return hex;
}

/** Message descriptor (MQMD), transmission queue header and excerpt of a message. */
export function MessageInfo({ message: m }: { message: MqMessageInfo }) {
  const { t } = useTranslation();
  const msgId = identifier(m.msg_id);
  const correlId = identifier(m.correl_id);
  const missing = missingBytes(m);
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <dl className={DL}>
        {m.msg_type !== null && <Field label={t('views.ibmMq.message.type')}>{msgTypeLabel(t, m.msg_type)}</Field>}
        {m.format !== null && (
          <Field label={t('views.ibmMq.message.format')}>
            <Mono>{m.format}</Mono>
          </Field>
        )}
        {m.priority !== null && (
          <Field label={t('views.ibmMq.message.priority')}>
            <span className="num">{m.priority}</span>
          </Field>
        )}
        {m.persistence !== null && <Field label={t('views.ibmMq.message.persistence')}>{persistenceLabel(t, m.persistence)}</Field>}
        {m.expiry !== null && (
          <Field label={t('views.ibmMq.message.expiry')}>
            {m.expiry < 0 ? t('views.ibmMq.message.unlimited') : t('views.ibmMq.message.tenths', { value: m.expiry })}
          </Field>
        )}
        {m.user !== null && (
          <Field label={t('views.ibmMq.message.user')}>
            <Mono>{m.user}</Mono>
          </Field>
        )}
        {m.put_appl_name !== null && (
          <Field label={t('views.ibmMq.message.application')}>
            <CaptureText value={m.put_appl_name} />
            {m.put_appl_type_name !== null && <span className="text-muted">{` (${m.put_appl_type_name})`}</span>}
          </Field>
        )}
        {m.put_datetime !== null && (
          <Field label={t('views.ibmMq.message.putDate')}>
            <span className="num">{t('views.ibmMq.message.putDateValue', { date: m.put_datetime })}</span>
          </Field>
        )}
        {(m.ccsid !== null || m.encoding !== null) && (
          <Field label={t('views.ibmMq.message.ccsid')}>
            <span className="num">{[m.ccsid, m.encoding].filter((v) => v !== null).join(', ')}</span>
          </Field>
        )}
        {(m.reply_to_q !== null || m.reply_to_qmgr !== null) && (
          <Field label={t('views.ibmMq.message.replyTo')}>
            <Mono>{[m.reply_to_q, m.reply_to_qmgr].filter((v) => v !== null).join(' @ ')}</Mono>
          </Field>
        )}
        {msgId !== null && (
          <Field label={t('views.ibmMq.message.msgId')} wide>
            <Mono>{msgId}</Mono>
          </Field>
        )}
        {correlId !== null && (
          <Field label={t('views.ibmMq.message.correlId')} wide>
            <Mono>{correlId}</Mono>
          </Field>
        )}
        {m.remote_q !== null && (
          <Field label={t('views.ibmMq.message.destination')} wide>
            <Mono>{m.remote_qmgr === null ? m.remote_q : `${m.remote_q} @ ${m.remote_qmgr}`}</Mono>
          </Field>
        )}
      </dl>
      <ExcerptView excerpt={m.data} />
      {missing > 0 && <p className="text-meta text-warning">{t('views.ibmMq.operation.missing', { count: missing })}</p>}
    </div>
  );
}
