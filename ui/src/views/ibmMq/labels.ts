// Labels of IBM MQ codes through the dictionaries; the labels stored at import (reason codes,
// calls, application types) are shown as they are.

import type { TFunction } from 'i18next';

const PLATFORMS = ['unix', 'windows', 'zos', 'ibmi', 'ebcdic', 'java', 'nonstop', 'openvms'] as const;
type Platform = (typeof PLATFORMS)[number];
const OBJECT_TYPES = ['1', '2', '3', '5', '8'] as const;
type ObjectType = (typeof OBJECT_TYPES)[number];
const MSG_TYPES = ['1', '2', '4', '8'] as const;
type MsgType = (typeof MSG_TYPES)[number];
const PERSISTENCES = ['0', '1', '2'] as const;
type Persistence = (typeof PERSISTENCES)[number];
const CSP_TYPES = ['0', '1', '2'] as const;
type CspType = (typeof CSP_TYPES)[number];

const isPlatform = (p: string): p is Platform => (PLATFORMS as readonly string[]).includes(p);
const isObjectType = (v: string): v is ObjectType => (OBJECT_TYPES as readonly string[]).includes(v);
const isMsgType = (v: string): v is MsgType => (MSG_TYPES as readonly string[]).includes(v);
const isPersistence = (v: string): v is Persistence => (PERSISTENCES as readonly string[]).includes(v);
const isCspType = (v: string): v is CspType => (CSP_TYPES as readonly string[]).includes(v);

/** Name of a deduced platform (its code when unknown). */
export function platformLabel(t: TFunction, code: string): string {
  return isPlatform(code) ? t(`views.ibmMq.detail.platforms.${code}`) : code;
}

/** Name of an `MQOT_*` object type (its number when unknown). */
export function objectTypeLabel(t: TFunction, value: number | null): string {
  if (value === null) return '';
  const key = String(value);
  return isObjectType(key) ? t(`views.ibmMq.queues.types.${key}`) : key;
}

/** Name of an `MQMT_*` message type (its number when unknown). */
export function msgTypeLabel(t: TFunction, value: number): string {
  const key = String(value);
  return isMsgType(key) ? t(`views.ibmMq.message.types.${key}`) : key;
}

/** Name of an `MQPER_*` persistence (its number when unknown). */
export function persistenceLabel(t: TFunction, value: number): string {
  const key = String(value);
  return isPersistence(key) ? t(`views.ibmMq.message.persistences.${key}`) : key;
}

/** Name of an `MQCSP_AUTH_*` type (its number when unknown). */
export function cspLabel(t: TFunction, value: number): string {
  const key = String(value);
  return isCspType(key) ? t(`views.ibmMq.detail.cspTypes.${key}`) : key;
}

/** A reason code as `NAME (2035)`, or its number alone when no label was stored. */
export function reasonText(code: number, name: string | null): string {
  return name === null ? String(code) : `${name} (${code})`;
}
