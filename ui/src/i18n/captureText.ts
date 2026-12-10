// Strings of the marks of invisible characters (`captureText`: components/CaptureText.tsx), shown
// in every text of a capture. Same keys in both languages (i18n.test.ts).

export const captureTextEn = {
  bidi: 'Bidirectional control character {{code}}',
  control: 'Control character {{code}}',
  format: 'Invisible character {{code}}',
  repeated: '{{label}}, {{count}} times',
};

export const captureTextFr: typeof captureTextEn = {
  bidi: 'Caractère de contrôle bidirectionnel {{code}}',
  control: 'Caractère de contrôle {{code}}',
  format: 'Caractère invisible {{code}}',
  repeated: '{{label}}, {{count}} fois',
};
