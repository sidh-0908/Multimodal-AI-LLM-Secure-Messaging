import { ApiError, apiRequest } from './api';
import { withRequestSignal } from './sharedRequest';
import type { HealthStatus } from '@/types';

interface HealthSnapshot {
  isConnected: boolean;
  health: HealthStatus | null;
  checking: boolean;
}

let healthRequest: Promise<HealthStatus> | null = null;
let lastCheckAt = 0;
let snapshot: HealthSnapshot = { isConnected: false, health: null, checking: true };
const subscribers = new Set<() => void>();

function publish(update: HealthSnapshot) {
  snapshot = update;
  subscribers.forEach((notify) => notify());
}

export const healthService = {
  getSnapshot: () => snapshot,
  subscribe(notify: () => void) {
    subscribers.add(notify);
    return () => { subscribers.delete(notify); };
  },

  checkHealth(options: { signal?: AbortSignal; force?: boolean } = {}): Promise<HealthStatus> {
    if (options.signal?.aborted) return Promise.reject(new DOMException('Request cancelled.', 'AbortError'));
    if (healthRequest) return withRequestSignal(healthRequest, options.signal);
    if (!options.force && snapshot.health && Date.now() - lastCheckAt < 10_000) {
      return withRequestSignal(Promise.resolve(snapshot.health), options.signal);
    }

    publish({ ...snapshot, checking: true });
    const request = apiRequest<HealthStatus>(
      '/health',
      { method: 'GET', timeoutMs: 5_000, cache: 'no-store' },
    ).then((value) => {
      if (!value || typeof value.status !== 'string') {
        throw new ApiError('The backend returned invalid health information.', 200, 'invalid_response');
      }
      lastCheckAt = Date.now();
      publish({ isConnected: true, health: value, checking: false });
      return value;
    }, (error: unknown) => {
      publish({ isConnected: false, health: null, checking: false });
      throw error;
    }).catch((error: unknown) => {
      // Validation errors must also clear any previous healthy snapshot.
      if (snapshot.checking) publish({ isConnected: false, health: null, checking: false });
      throw error;
    });
    healthRequest = request;
    void request.finally(() => {
      if (healthRequest === request) healthRequest = null;
    }).catch(() => { /* Consumers render unavailable status. */ });
    return withRequestSignal(request, options.signal);
  },

  async checkRoot(): Promise<unknown> {
    return apiRequest('/', { method: 'GET' });
  },
};
