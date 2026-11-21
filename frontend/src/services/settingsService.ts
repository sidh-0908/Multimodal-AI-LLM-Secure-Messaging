import { ApiError, apiRequest } from './api';
import { withRequestSignal } from './sharedRequest';
import type { SecurityPreferences } from '@/types';

export type SecurityPreferenceUpdate = Partial<Pick<SecurityPreferences,
  'ai_protection_enabled' | 'unknown_sender_scanning_enabled' | 'saved_contact_analysis_enabled' | 'security_notifications_enabled' | 'dark_mode_enabled'
>>;

let settingsRequest: { token: string; promise: Promise<SecurityPreferences> } | null = null;

function validatePreferences(value: SecurityPreferences): SecurityPreferences {
  if (!value || typeof value.ai_protection_enabled !== 'boolean' ||
    typeof value.unknown_sender_scanning_enabled !== 'boolean' ||
    typeof value.security_notifications_enabled !== 'boolean' ||
    typeof value.dark_mode_enabled !== 'boolean' ||
    value.saved_contact_analysis_enabled !== false || value.saved_contact_analysis_supported !== false) {
    throw new ApiError('The server returned invalid protection preferences. Please retry.', 200, 'invalid_response');
  }
  return value;
}

export const settingsService = {
  getSecurityPreferences(options: { signal?: AbortSignal } = {}): Promise<SecurityPreferences> {
    if (options.signal?.aborted) return Promise.reject(new DOMException('Request cancelled.', 'AbortError'));
    const token = localStorage.getItem('securechat_token') ?? '';
    if (!settingsRequest || settingsRequest.token !== token) {
      const promise = apiRequest<SecurityPreferences>('/settings/security', {
        method: 'GET', cache: 'no-store', timeoutMs: 8_000,
      }).then(validatePreferences);
      const entry = { token, promise };
      settingsRequest = entry;
      void promise.finally(() => {
        if (settingsRequest === entry) settingsRequest = null;
      }).catch(() => { /* The settings context exposes the failure. */ });
    }
    return withRequestSignal(settingsRequest.promise, options.signal);
  },

  async saveSecurityPreferences(update: SecurityPreferenceUpdate, options: { signal?: AbortSignal } = {}): Promise<SecurityPreferences> {
    return validatePreferences(await apiRequest<SecurityPreferences>('/settings/security', {
      method: 'PATCH', body: JSON.stringify(update), timeoutMs: 8_000, signal: options.signal,
    }));
  },
};
