import { ApiError, apiRequest } from './api';
import { withRequestSignal } from './sharedRequest';

export interface ApplicationInfo {
  application: string;
  project: string;
  version: string;
  model: string;
  runtime: string;
  ai_type: string;
  project_type: string;
}

interface ApplicationConfiguration extends ApplicationInfo {
  max_upload_bytes: number;
}

let pending: { token: string; promise: Promise<ApplicationConfiguration> } | null = null;
let cached: { token: string; value: ApplicationConfiguration; expiresAt: number } | null = null;

export const applicationService = {
  getInfo(options: { signal?: AbortSignal } = {}): Promise<ApplicationConfiguration> {
    if (options.signal?.aborted) return Promise.reject(new DOMException('Request cancelled.', 'AbortError'));
    const token = localStorage.getItem('securechat_token') ?? '';
    if (cached?.token === token && cached.expiresAt > Date.now()) {
      return withRequestSignal(Promise.resolve(cached.value), options.signal);
    }
    if (!pending || pending.token !== token) {
      const promise = apiRequest<ApplicationConfiguration>('/settings/application', { method: 'GET', cache: 'no-store', timeoutMs: 8_000 })
        .then((value) => {
          const keys: Array<keyof ApplicationInfo> = ['application', 'project', 'version', 'model', 'runtime', 'ai_type', 'project_type'];
          if (!value || keys.some((key) => typeof value[key] !== 'string' || !value[key].trim())
            || !Number.isSafeInteger(value.max_upload_bytes) || value.max_upload_bytes <= 0) {
            throw new ApiError('Application information could not be read. Please retry.', 200, 'invalid_response');
          }
          if ((localStorage.getItem('securechat_token') ?? '') === token) {
            cached = { token, value, expiresAt: Date.now() + 30_000 };
          }
          return value;
        });
      const entry = { token, promise };
      pending = entry;
      void promise.finally(() => { if (pending === entry) pending = null; }).catch(() => { /* The page exposes errors. */ });
    }
    return withRequestSignal(pending.promise, options.signal);
  },
};
