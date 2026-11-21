import { useCallback, useEffect, useSyncExternalStore } from 'react';
import { healthService } from '@/services';

const pollingIntervals = new Map<symbol, number>();
let pollingTimer: number | null = null;

function checkWhenVisible() {
  if (document.visibilityState === 'visible') {
    void healthService.checkHealth().catch(() => { /* Shared snapshot records failure. */ });
  }
}

function schedulePolling() {
  if (pollingTimer !== null) window.clearInterval(pollingTimer);
  pollingTimer = pollingIntervals.size
    ? window.setInterval(checkWhenVisible, Math.min(...pollingIntervals.values()))
    : null;
}

export function useHealthCheck(intervalMs = 30_000) {
  const snapshot = useSyncExternalStore(healthService.subscribe, healthService.getSnapshot, healthService.getSnapshot);
  const recheck = useCallback(async () => {
    try {
      await healthService.checkHealth({ force: true });
    } catch {
      // The shared snapshot exposes an unavailable status to every consumer.
    }
  }, []);

  useEffect(() => {
    const key = Symbol('health-poll');
    const firstConsumer = pollingIntervals.size === 0;
    pollingIntervals.set(key, Math.max(10_000, intervalMs));
    if (firstConsumer) document.addEventListener('visibilitychange', checkWhenVisible);
    schedulePolling();
    checkWhenVisible();
    return () => {
      pollingIntervals.delete(key);
      schedulePolling();
      if (!pollingIntervals.size) document.removeEventListener('visibilitychange', checkWhenVisible);
    };
  }, [intervalMs]);

  return { ...snapshot, recheck };
}
