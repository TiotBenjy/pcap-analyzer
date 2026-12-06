// Labels of MQTT-SN codes (return codes, message types, topics), through the dictionaries.

import type { TFunction } from 'i18next';
import type { MqttSnMessageInfo } from '../../../api/types/MqttSnMessageInfo';
import { hexCode } from '../labels';

/** Label of a return code (CONNACK, REGACK, PUBACK, SUBACK, WILLTOPICRESP, WILLMSGRESP). */
export function rcLabel(t: TFunction, code: number): string {
  switch (code) {
    case 0:
      return t('views.mqtt.sn.rc.accepted');
    case 1:
      return t('views.mqtt.sn.rc.congestion');
    case 2:
      return t('views.mqtt.sn.rc.invalidTopic');
    case 3:
      return t('views.mqtt.sn.rc.notSupported');
    default:
      return t('views.mqtt.sn.rc.reserved', { code: hexCode(code) });
  }
}

/** Name of a message type as the specification writes it (`PUBLISH`), else its code. */
export function typeName(t: TFunction, m: Pick<MqttSnMessageInfo, 'msg_type' | 'code'>): string {
  return m.msg_type === null ? t('views.mqtt.sn.msg.reserved', { code: hexCode(m.code) }) : m.msg_type.toUpperCase();
}

/** Text of the topic of a message or topic row: its name, else its predefined or unresolved id. */
export function topicText(
  t: TFunction,
  topic: { topic: string | null; topic_type: string | null; topic_id: number | null },
): string {
  if (topic.topic !== null) return topic.topic;
  if (topic.topic_type === 'predefined') return t('views.mqtt.sn.topics.predefined', { id: topic.topic_id ?? 0 });
  return t('views.mqtt.sn.topics.unresolved', { id: topic.topic_id ?? 0 });
}
