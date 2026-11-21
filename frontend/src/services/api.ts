const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';

const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_DOWNLOAD_TIMEOUT_MS = 60_000;

type ApiErrorKind = 'http' | 'network' | 'timeout' | 'invalid_response';

interface ApiRequestOptions extends RequestInit {
  timeoutMs?: number;
}

async function fetchWithTimeout<T>(
  url: string,
  options: RequestInit,
  timeoutMs: number,
  consume: (response: Response) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  const callerSignal = options.signal;
  let timedOut = false;
  if (callerSignal?.aborted) throw new DOMException('Request cancelled.', 'AbortError');
  let cancel: (error: Error) => void = () => {};
  const cancellation = new Promise<never>((_resolve, reject) => { cancel = reject; });
  const abortFromCaller = () => {
    controller.abort();
    cancel(new DOMException('Request cancelled.', 'AbortError'));
  };
  callerSignal?.addEventListener('abort', abortFromCaller, { once: true });
  const timeoutId = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
    cancel(new DOMException('Request timed out.', 'TimeoutError'));
  }, timeoutMs);

  try {
    // Keep cancellation and the deadline active through JSON/blob consumption.
    // Headers alone do not mean a request has completed successfully.
    return await Promise.race([
      fetch(url, { ...options, signal: controller.signal }).then(consume),
      cancellation,
    ]);
  } catch (error) {
    if (timedOut) {
      throw new ApiError(
        'The SecureChat server took too long to respond. Retry the request, and check whether the local AI service is responding if this happened during analysis.',
        0,
        'timeout',
      );
    }
    if (callerSignal?.aborted) {
      throw error;
    }
    if (error instanceof TypeError) {
      throw new ApiError(
        'Unable to reach the SecureChat server. Check that the backend is running and retry.',
        0,
        'network',
      );
    }
    throw error;
  } finally {
    window.clearTimeout(timeoutId);
    callerSignal?.removeEventListener('abort', abortFromCaller);
  }
}

function notifyExpiredSession(endpoint: string, status: number, requestToken: string | null) {
  if (
    status === 401 &&
    endpoint !== '/login' &&
    endpoint !== '/register' &&
    typeof window !== 'undefined' &&
    // A response from an earlier account must not log out the current account.
    localStorage.getItem('securechat_token') === requestToken
  ) {
    window.dispatchEvent(new Event('securechat:unauthorized'));
  }
}

export async function apiRequest<T>(
  endpoint: string,
  options: ApiRequestOptions = {},
): Promise<T> {
  const url = `${API_BASE_URL}${endpoint}`;

  const { timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS, ...requestOptions } = options;
  const headers = new Headers(requestOptions.headers);

  // JSON requests need Content-Type.
  // FormData requests must NOT manually set Content-Type because
  // the browser automatically adds the multipart boundary.
  if (requestOptions.body != null && !(requestOptions.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const token = localStorage.getItem('securechat_token');
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  return fetchWithTimeout(url, {
    ...requestOptions,
    headers,
  }, timeoutMs, async (response) => {

  if (!response.ok) {
    notifyExpiredSession(endpoint, response.status, token);
    let errorMessage = `Request failed (${response.status})`;

    try {
      const errorData = await response.json();

      if (typeof errorData?.detail === 'string') {
        errorMessage = errorData.detail;
      } else if (typeof errorData?.message === 'string') {
        errorMessage = errorData.message;
      } else if (typeof errorData?.error === 'string') {
        errorMessage = errorData.error;
      }
    } catch {
      errorMessage = response.statusText || errorMessage;
    }

    throw new ApiError(errorMessage, response.status, 'http');
  }

  const contentType = response.headers.get('content-type');

  if (contentType?.includes('application/json')) {
    try {
      return await response.json() as T;
    } catch (error) {
      if (error instanceof SyntaxError) {
        throw new ApiError(
          'The SecureChat server returned an invalid response. Retry the request.',
          response.status,
          'invalid_response',
        );
      }
      throw error;
    }
  }

  return {} as T;
  });
}

export async function apiBlob(
  endpoint: string,
  options: Pick<ApiRequestOptions, 'signal' | 'timeoutMs'> = {},
): Promise<Blob> {
  const { timeoutMs = DEFAULT_DOWNLOAD_TIMEOUT_MS, signal } = options;
  const token = localStorage.getItem('securechat_token');
  return fetchWithTimeout(`${API_BASE_URL}${endpoint}`, {
    method: 'GET',
    headers: token
      ? { Authorization: `Bearer ${token}` }
      : {},
    signal,
  }, timeoutMs, async (response) => {

  if (!response.ok) {
    notifyExpiredSession(endpoint, response.status, token);
    let message = `Request failed (${response.status})`;
    try {
      const errorData = await response.json();
      if (typeof errorData?.detail === 'string') {
        message = errorData.detail;
      }
    } catch {
      message = response.statusText || message;
    }
    throw new ApiError(message, response.status, 'http');
  }

  return response.blob();
  });
}

export class ApiError extends Error {
  statusCode: number;
  kind: ApiErrorKind;

  constructor(message: string, statusCode: number, kind: ApiErrorKind = 'http') {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.kind = kind;
  }
}

export { API_BASE_URL };
