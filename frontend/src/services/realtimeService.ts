import { API_BASE_URL } from './api';

export interface RealtimeEvent {
  type: 'ready' | 'disconnected' | 'message.created' | 'chat.changed' | 'chat.read' | 'analysis.updated' | 'report.changed';
  chat_id?: number;
  message_id?: number;
  sender_id?: number;
  recipient_id?: number;
  status?: string;
  report_id?: number;
  contact_user_id?: number;
}

/** One authenticated connection per signed-in browser, shared by every section. */
export class RealtimeClient {
  private socket: WebSocket | null = null;
  private token = '';
  private owners = 0;
  private connected = false;
  private attempts = 0;
  private generation = 0;
  private retry?: ReturnType<typeof setTimeout>;
  private releaseTimer?: ReturnType<typeof setTimeout>;
  private heartbeat?: ReturnType<typeof setTimeout>;
  private pongDeadline?: ReturnType<typeof setTimeout>;
  private listeners = new Set<(event: RealtimeEvent) => void>();

  constructor(
    private createSocket = (url: string) => new WebSocket(url),
    private origin = API_BASE_URL,
  ) {}

  isConnected = () => this.connected;

  subscribe = (listener: (event: RealtimeEvent) => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  private emit(event: RealtimeEvent) {
    for (const listener of this.listeners) listener(event);
  }

  acquire(token: string) {
    clearTimeout(this.releaseTimer);
    if (!token) return () => {};
    if (this.token !== token) {
      this.stop();
      this.token = token;
      this.owners = 0;
      this.attempts = 0;
    }
    this.owners += 1;
    this.connect();
    let released = false;
    return () => {
      if (released || this.token !== token) return;
      released = true;
      this.owners -= 1;
      // StrictMode briefly releases and reacquires the same provider.
      this.releaseTimer = setTimeout(() => {
        if (this.owners === 0 && this.token === token) { this.stop(); this.token = ''; }
      }, 100);
    };
  }

  reconnect = (force = false) => {
    if (!this.owners || this.connected && !force) return;
    if (force) this.stop();
    clearTimeout(this.retry);
    if (this.socket) { this.generation += 1; this.socket.close(); this.socket = null; }
    this.connect();
  };

  private stop() {
    this.generation += 1;
    clearTimeout(this.retry);
    clearTimeout(this.heartbeat);
    clearTimeout(this.pongDeadline);
    this.socket?.close();
    this.socket = null;
    this.connected = false;
  }

  private connect() {
    if (this.socket || !this.owners || !this.token) return;
    const generation = ++this.generation;
    let socket: WebSocket;
    try {
      const url = new URL(this.origin, window.location.href);
      url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
      url.pathname = `${url.pathname.replace(/\/$/, '')}/ws/messages`;
      url.search = '';
      socket = this.createSocket(url.toString());
    } catch {
      this.scheduleReconnect();
      return;
    }
    this.socket = socket;
    socket.addEventListener('open', () => {
      if (generation !== this.generation) return;
      // The JWT is sent in the first frame, never in a URL or access log.
      socket.send(JSON.stringify({ type: 'authenticate', token: this.token }));
      this.pongDeadline = setTimeout(() => socket.close(), 10_000);
    });
    socket.addEventListener('message', (message) => {
      if (generation !== this.generation) return;
      let event: RealtimeEvent | { type: 'pong' };
      try {
        const parsed: unknown = JSON.parse(String(message.data));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !('type' in parsed) || typeof parsed.type !== 'string') return;
        event = parsed as typeof event;
      } catch { return; }
      if (event.type === 'ready') {
        clearTimeout(this.pongDeadline);
        this.connected = true;
        this.attempts = 0;
        this.emit(event);
        this.scheduleHeartbeat(socket, generation);
      } else if (event.type === 'pong') {
        clearTimeout(this.pongDeadline);
      } else if (this.connected && ['message.created', 'chat.changed', 'chat.read', 'analysis.updated', 'report.changed'].includes(event.type)) {
        this.emit(event as RealtimeEvent);
      }
    });
    socket.addEventListener('close', (event) => {
      if (generation !== this.generation) return;
      this.socket = null;
      this.connected = false;
      clearTimeout(this.heartbeat);
      clearTimeout(this.pongDeadline);
      this.emit({ type: 'disconnected' });
      if (event.code === 4401 || event.code === 4403) {
        if (localStorage.getItem('securechat_token') === this.token) window.dispatchEvent(new Event('securechat:unauthorized'));
        return;
      }
      this.scheduleReconnect();
    });
    socket.addEventListener('error', () => {
      // close handles failures, including the disconnected state and retry.
      if (generation === this.generation) socket.close();
    });
  }

  private scheduleReconnect() {
    if (!this.owners || !this.token) return;
    clearTimeout(this.retry);
    const delay = Math.min(500 * 2 ** Math.min(this.attempts++, 5), 15_000);
    this.retry = setTimeout(() => this.connect(), delay);
  }

  private scheduleHeartbeat(socket: WebSocket, generation: number) {
    clearTimeout(this.heartbeat);
    this.heartbeat = setTimeout(() => {
      if (generation !== this.generation || socket.readyState !== 1) return;
      socket.send(JSON.stringify({ type: 'ping' }));
      this.pongDeadline = setTimeout(() => socket.close(), 10_000);
      this.scheduleHeartbeat(socket, generation);
    }, 20_000);
  }
}

export const realtimeService = new RealtimeClient();
