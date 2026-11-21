/** Cancel one consumer without cancelling a request shared by other components. */
export function withRequestSignal<T>(request: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return request;
  if (signal.aborted) return Promise.reject(new DOMException('Request cancelled.', 'AbortError'));
  return new Promise<T>((resolve, reject) => {
    const cancel = () => {
      signal.removeEventListener('abort', cancel);
      reject(new DOMException('Request cancelled.', 'AbortError'));
    };
    signal.addEventListener('abort', cancel, { once: true });
    request.then(
      (value) => {
        signal.removeEventListener('abort', cancel);
        if (!signal.aborted) resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener('abort', cancel);
        reject(error);
      },
    );
  });
}

/** Small, session-scoped read cache. Mutations advance the revision so an old
 * request can never repopulate a cache invalidated by a confirmed change. */
export class AccountReadCache {
  private session = '';
  private revision = 0;
  private values = new Map<string, { value: unknown; expiresAt: number }>();
  private pending = new Map<string, Promise<unknown>>();

  constructor(private readonly ttlMs: number, private readonly maxEntries = 12) {}

  private account() {
    const token = localStorage.getItem('securechat_token') ?? '';
    if (token !== this.session) {
      this.session = token;
      this.invalidate();
    }
    return token;
  }

  invalidate() {
    this.revision += 1;
    this.values.clear();
    this.pending.clear();
  }

  peek<T>(key: string): T | undefined {
    this.account();
    const entry = this.values.get(key);
    if (entry && entry.expiresAt > Date.now()) return entry.value as T;
    this.values.delete(key);
    return undefined;
  }

  read<T>(key: string, load: () => Promise<T>, options: { signal?: AbortSignal; force?: boolean; cache?: boolean } = {}): Promise<T> {
    if (options.signal?.aborted) return Promise.reject(new DOMException('Request cancelled.', 'AbortError'));
    const token = this.account();
    const revision = this.revision;
    if (!options.force && options.cache !== false) {
      const cached = this.peek<T>(key);
      if (cached !== undefined) return withRequestSignal(Promise.resolve(cached), options.signal);
    }
    let request = this.pending.get(key) as Promise<T> | undefined;
    if (!request) {
      request = load().then((value) => {
        if (options.cache !== false && revision === this.revision && token === (localStorage.getItem('securechat_token') ?? '')) {
          // Remove expired entries and cap retained snapshots, including searches.
          for (const [entryKey, entry] of this.values) if (entry.expiresAt <= Date.now()) this.values.delete(entryKey);
          this.values.delete(key);
          this.values.set(key, { value, expiresAt: Date.now() + this.ttlMs });
          while (this.values.size > this.maxEntries) this.values.delete(this.values.keys().next().value!);
        }
        return value;
      });
      this.pending.set(key, request);
      const active = request;
      void request.finally(() => {
        if (this.pending.get(key) === active) this.pending.delete(key);
      }).catch(() => { /* Every consumer receives the original error. */ });
    }
    return withRequestSignal(request, options.signal);
  }
}
