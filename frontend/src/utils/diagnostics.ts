const sensitiveKey = /^(?:[a-z0-9]+[_-])*(?:password|passwd|passphrase|secret|clientsecret|apikey|api[_-]key|accesstoken|refreshtoken|authtoken|idtoken|token|authorization|cookie|privatekey|private[_-]key|access[_-]key[_-]id|secret[_-]access[_-]key|credentials?)$/i;
const redacted = '[REDACTED]';

/** Preserve useful diagnostics while removing authentication material. */
export function redactDiagnosticText(value: string): string {
  return value
    .replace(/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z]+ )?PRIVATE KEY-----/g, redacted)
    .replace(/\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_=.-]+/gi, (match) => `${match.split(/\s/, 1)[0]} ${redacted}`)
    .replace(/((?:https?|wss?):\/\/)[^\s/@]+:[^\s/@]+@/gi, `$1${redacted}@`)
    .replace(/(\b(?:authorization|cookie|set-cookie)\s*:\s*)[^\r\n]+/gi, `$1${redacted}`)
    .replace(/(["']?\b(?:[a-z0-9]+[_-])*(?:password|passwd|passphrase|secret|clientsecret|apikey|api[_-]key|accesstoken|refreshtoken|authtoken|idtoken|token|authorization|cookie|privatekey|private[_-]key|access[_-]key[_-]id|secret[_-]access[_-]key|credentials?)["']?\s*[:=]\s*)(?:\[REDACTED\]|"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;&}\]\r\n]+)/gi, `$1${redacted}`)
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, redacted)
    .replace(/\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}\b/g, redacted);
}

/** Redact secret-bearing fields before serializing backend diagnostic metadata. */
export function redactDiagnosticValue(value: unknown): unknown {
  if (typeof value === 'string') return redactDiagnosticText(value);
  if (Array.isArray(value)) return value.map(redactDiagnosticValue);
  if (!value || typeof value !== 'object') return value;
  // A raw model self-confidence placeholder is not the classification score.
  return Object.fromEntries(Object.entries(value).filter(([key, item]) => !(key === 'confidence' && item == null)).map(([key, item]) => [
    key,
    sensitiveKey.test(key) ? redacted : redactDiagnosticValue(item),
  ]));
}
