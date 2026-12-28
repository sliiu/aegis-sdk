import type {
  InAppMessage,
  InAppWsAllReadSyncedEvent,
  InAppWsConnectedEvent,
  InAppWsNotificationEvent,
  InAppWsReadSyncedEvent,
  InAppWsServerEvent,
  InboxSummary,
  WebSocketConstructor,
  WebSocketLike
} from './types.js';

export interface SubscribeInAppOptions {
  /** Target user ID to subscribe to */
  userId: string;
  /** Optional tenant app ID or app code (defaults to client's appId / appCode) */
  appId?: string;
  /** Optional Bearer API Key override (passed as ?apiKey= for strict multi-tenant WS auth) */
  apiKey?: string;
  /** Optional OIDC JWT access token or dynamic async token provider (resolved fresh on every connect/reconnect) */
  accessToken?: string | (() => string | undefined | Promise<string | undefined>);
  /** Connect immediately upon creation (default: true) */
  autoConnect?: boolean;
  /** Automatically reconnect with exponential backoff on unexpected disconnects (default: true) */
  autoReconnect?: boolean;
  /** Base reconnect delay in ms (default: 500) */
  reconnectBaseDelayMs?: number;
  /** Max reconnect delay cap in ms (default: 15000) */
  reconnectMaxDelayMs?: number;
  /** Apply randomized 0.5..1.0x jitter to reconnect backoff delays to prevent thundering herds (default: true) */
  reconnectJitter?: boolean;
  /** Maximum reconnect attempts before giving up (default: Infinity) */
  maxReconnectAttempts?: number;
  /** Application-level JSON ping interval in ms (default: 20000; set 0 to disable) */
  heartbeatIntervalMs?: number;
  /** Maximum time in ms to wait for a server pong/frame after ping before closing half-open socket (default: 10000; set 0 to disable) */
  heartbeatTimeoutMs?: number;
  /** Connection handshake timeout in ms (default: 8000) */
  connectTimeoutMs?: number;
  /** Queue `sendReadAck` calls made while offline and flush automatically upon `'connected'` (default: true) */
  queueOfflineAcks?: boolean;
  /** Automatically pull the user's unread ledger via HTTP each time the WS connects/reconnects (default: false) */
  autoPullUnreadOnConnect?: boolean;
  /** Optional inline notification handler */
  onNotification?: (
    message: InAppMessage,
    event: InAppWsNotificationEvent
  ) => void;
  /** Optional inline unread ledger snapshot handler (invoked when autoPullUnreadOnConnect=true) */
  onUnreadSnapshot?: (inbox: InboxSummary) => void;
  /** Optional inline connected handler */
  onConnected?: (event: InAppWsConnectedEvent) => void;
  /** Optional inline read-ack sync handler */
  onReadSynced?: (event: InAppWsReadSyncedEvent) => void;
  /** Optional inline read-all sync handler */
  onAllReadSynced?: (event: InAppWsAllReadSyncedEvent) => void;
  /** Optional inline error handler */
  onError?: (error: unknown) => void;
  /** Optional inline close handler */
  onClose?: (info: {
    code?: number;
    reason?: string;
    willReconnect: boolean;
  }) => void;
}

export interface InAppSubscriptionInternalDeps {
  baseUrl: string;
  defaultAppId?: string;
  defaultApiKey?: string;
  /** Dynamic async credential resolver (resolves fresh OIDC accessToken or apiKey on every connect/reconnect; returns undefined for browser cookie mode) */
  resolveAuthToken?: () => Promise<string | undefined>;
  WebSocketImpl?: WebSocketConstructor;
  pullUnreadLedger?: (userId: string, appId?: string) => Promise<InboxSummary>;
}

const WS_OPEN_STATE = 1;
const MAX_PENDING_READ_ACKS = 256;
const wsDecoder = /*#__PURE__*/ new TextDecoder();

export function toWebSocketUrl(
  baseUrl: string,
  params: { userId: string; appId?: string; apiKey?: string }
): string {
  const trimmed = baseUrl.trim().replace(/\/+$/, '');
  const wsProto = ['ws', '://'].join('');
  const wssProto = ['wss', '://'].join('');

  let wsBase: string;
  if (/^https:/i.test(trimmed)) {
    wsBase = trimmed.replace(/^https:\/\//i, wssProto);
  } else if (/^http:/i.test(trimmed)) {
    wsBase = trimmed.replace(/^http:\/\//i, wsProto);
  } else if (/^wss?:/i.test(trimmed)) {
    wsBase = trimmed;
  } else if (
    !trimmed &&
    typeof globalThis.location === 'object' &&
    globalThis.location?.host
  ) {
    const proto =
      globalThis.location.protocol === 'https:' ? wssProto : wsProto;
    wsBase = `${proto}${globalThis.location.host}`;
  } else {
    wsBase = `${wsProto}${trimmed}`;
  }

  const qs = new URLSearchParams();
  qs.set('userId', params.userId.trim());
  if (params.appId?.trim()) {
    qs.set('appId', params.appId.trim());
  }
  if (params.apiKey?.trim()) {
    qs.set('apiKey', params.apiKey.trim());
  }

  return `${wsBase}/ws/in-app?${qs.toString()}`;
}

async function decodeWsMessageData(data: unknown): Promise<string | null> {
  if (typeof data === 'string') return data;
  if (data instanceof ArrayBuffer) {
    return wsDecoder.decode(new Uint8Array(data));
  }
  if (ArrayBuffer.isView(data)) {
    return wsDecoder.decode(
      new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    );
  }
  if (typeof Blob !== 'undefined' && data instanceof Blob) {
    return data.text();
  }
  if (
    data &&
    typeof data === 'object' &&
    typeof (data as { arrayBuffer?: unknown }).arrayBuffer === 'function'
  ) {
    const buf = await (data as { arrayBuffer: () => Promise<ArrayBuffer> }).arrayBuffer();
    return wsDecoder.decode(new Uint8Array(buf));
  }
  return null;
}

export class InAppSubscriptionClient {
  private readonly deps: InAppSubscriptionInternalDeps;
  private readonly options: SubscribeInAppOptions;

  private ws: WebSocketLike | null = null;
  private inflightConnect: Promise<InAppWsConnectedEvent> | null = null;
  private lastConnectedEvent: InAppWsConnectedEvent | null = null;
  private lastResolvedUrl: string | null = null;
  private manuallyClosed = false;
  private disposed = false;
  private reconnectAttempts = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private pongTimeoutTimer: ReturnType<typeof setTimeout> | null = null;
  private clientId: string | null = null;
  private messageChain: Promise<void> = Promise.resolve();
  private readonly pendingReadAcks = new Set<string>();

  private readonly notificationListeners = new Set<
    (message: InAppMessage, event: InAppWsNotificationEvent) => void
  >();
  private readonly unreadSnapshotListeners = new Set<
    (inbox: InboxSummary) => void
  >();
  private readonly connectedListeners = new Set<
    (event: InAppWsConnectedEvent) => void
  >();
  private readonly readSyncedListeners = new Set<
    (event: InAppWsReadSyncedEvent) => void
  >();
  private readonly allReadSyncedListeners = new Set<
    (event: InAppWsAllReadSyncedEvent) => void
  >();
  private readonly rawEventListeners = new Set<
    (event: InAppWsServerEvent) => void
  >();
  private readonly errorListeners = new Set<(error: unknown) => void>();
  private readonly closeListeners = new Set<
    (info: { code?: number; reason?: string; willReconnect: boolean }) => void
  >();

  constructor(
    deps: InAppSubscriptionInternalDeps,
    options: SubscribeInAppOptions
  ) {
    if (!options.userId?.trim()) {
      throw new Error('subscribeInApp requires a non-empty userId');
    }
    this.deps = deps;
    this.options = options;

    if (options.onNotification) {
      this.notificationListeners.add(options.onNotification);
    }
    if (options.onUnreadSnapshot) {
      this.unreadSnapshotListeners.add(options.onUnreadSnapshot);
    }
    if (options.onConnected) {
      this.connectedListeners.add(options.onConnected);
    }
    if (options.onReadSynced) {
      this.readSyncedListeners.add(options.onReadSynced);
    }
    if (options.onAllReadSynced) {
      this.allReadSyncedListeners.add(options.onAllReadSynced);
    }
    if (options.onError) {
      this.errorListeners.add(options.onError);
    }
    if (options.onClose) {
      this.closeListeners.add(options.onClose);
    }

    if (options.autoConnect !== false) {
      void this.connect().catch((err) => {
        this.emitError(err);
      });
    }
  }

  get isConnected(): boolean {
    return Boolean(this.ws && this.ws.readyState === WS_OPEN_STATE);
  }

  get currentClientId(): string | null {
    return this.clientId;
  }

  get pendingReadAckCount(): number {
    return this.pendingReadAcks.size;
  }

  get url(): string {
    if (this.lastResolvedUrl) {
      return this.lastResolvedUrl;
    }
    const syncToken =
      this.options.apiKey?.trim() ||
      (typeof this.options.accessToken === 'string'
        ? this.options.accessToken.trim()
        : undefined) ||
      this.deps.defaultApiKey?.trim() ||
      undefined;
    return toWebSocketUrl(this.deps.baseUrl, {
      userId: this.options.userId,
      appId: this.options.appId ?? this.deps.defaultAppId,
      apiKey: syncToken
    });
  }

  onNotification(
    listener: (message: InAppMessage, event: InAppWsNotificationEvent) => void
  ): () => void {
    this.notificationListeners.add(listener);
    return () => this.notificationListeners.delete(listener);
  }

  onUnreadSnapshot(listener: (inbox: InboxSummary) => void): () => void {
    this.unreadSnapshotListeners.add(listener);
    return () => this.unreadSnapshotListeners.delete(listener);
  }

  onConnected(listener: (event: InAppWsConnectedEvent) => void): () => void {
    this.connectedListeners.add(listener);
    return () => this.connectedListeners.delete(listener);
  }

  onReadSynced(listener: (event: InAppWsReadSyncedEvent) => void): () => void {
    this.readSyncedListeners.add(listener);
    return () => this.readSyncedListeners.delete(listener);
  }

  onAllReadSynced(
    listener: (event: InAppWsAllReadSyncedEvent) => void
  ): () => void {
    this.allReadSyncedListeners.add(listener);
    return () => this.allReadSyncedListeners.delete(listener);
  }

  onEvent(listener: (event: InAppWsServerEvent) => void): () => void {
    this.rawEventListeners.add(listener);
    return () => this.rawEventListeners.delete(listener);
  }

  onError(listener: (error: unknown) => void): () => void {
    this.errorListeners.add(listener);
    return () => this.errorListeners.delete(listener);
  }

  onClose(
    listener: (info: {
      code?: number;
      reason?: string;
      willReconnect: boolean;
    }) => void
  ): () => void {
    this.closeListeners.add(listener);
    return () => this.closeListeners.delete(listener);
  }

  private async resolveDynamicWsUrl(): Promise<string> {
    let resolvedToken: string | undefined;
    if (this.options.apiKey?.trim()) {
      resolvedToken = this.options.apiKey.trim();
    } else if (this.options.accessToken !== undefined) {
      const raw =
        typeof this.options.accessToken === 'function'
          ? await this.options.accessToken()
          : this.options.accessToken;
      resolvedToken = raw?.trim() || undefined;
    } else if (this.deps.resolveAuthToken) {
      const raw = await this.deps.resolveAuthToken();
      resolvedToken = raw?.trim() || undefined;
    } else if (this.deps.defaultApiKey?.trim()) {
      resolvedToken = this.deps.defaultApiKey.trim();
    }

    const wsUrl = toWebSocketUrl(this.deps.baseUrl, {
      userId: this.options.userId,
      appId: this.options.appId ?? this.deps.defaultAppId,
      apiKey: resolvedToken
    });
    this.lastResolvedUrl = wsUrl;
    return wsUrl;
  }

  /**
   * Opens the WebSocket subscription and resolves when the server's initial
   * `{ type: 'connected', clientId, userId, appId }` welcome frame is received.
   * Concurrent `connect()` calls safely share the same in-flight handshake promise.
   */
  connect(): Promise<InAppWsConnectedEvent> {
    if (this.disposed) {
      return Promise.reject(
        new Error('InAppSubscriptionClient has been disposed')
      );
    }
    if (this.inflightConnect) {
      return this.inflightConnect;
    }
    if (this.isConnected && this.lastConnectedEvent) {
      return Promise.resolve(this.lastConnectedEvent);
    }

    this.manuallyClosed = false;
    this.clearReconnectTimer();

    const WsCtor =
      this.deps.WebSocketImpl ??
      (globalThis.WebSocket as unknown as WebSocketConstructor | undefined);
    if (!WsCtor) {
      return Promise.reject(
        new Error(
          'No global WebSocket implementation found; pass options.WebSocket in environments without native WebSocket'
        )
      );
    }

    const attemptPromise = (async (): Promise<InAppWsConnectedEvent> => {
      const targetUrl = await this.resolveDynamicWsUrl();
      if (this.manuallyClosed || this.disposed) {
        throw new Error('In-App WebSocket connection canceled before open');
      }

      if (this.ws) {
        try {
          this.ws.onclose = null;
          this.ws.onerror = null;
          this.ws.onmessage = null;
          this.ws.close();
        } catch {
          // ignore
        }
        this.ws = null;
      }

      const connectTimeoutMs = this.options.connectTimeoutMs ?? 8000;

      return new Promise<InAppWsConnectedEvent>((resolve, reject) => {
        let settled = false;
        const socket = new WsCtor(targetUrl);
        this.ws = socket;

        const timeoutTimer =
          connectTimeoutMs > 0
            ? setTimeout(() => {
                if (!settled) {
                  settled = true;
                  const err = new Error(
                    `In-App WebSocket handshake timed out after ${connectTimeoutMs}ms`
                  );
                  try {
                    socket.close(4001, 'Handshake timeout');
                  } catch {
                    // ignore
                  }
                  reject(err);
                }
              }, connectTimeoutMs)
            : null;

        socket.onopen = () => {
          this.startHeartbeat();
        };

        socket.onmessage = (ev) => {
          this.clearPongTimeout();
          const rawData = ev.data;
          // Fast synchronous path for string/ArrayBuffer/TypedArray frames; async chain only for Blob
          if (typeof rawData === 'string') {
            this.processDecodedFrame(
              rawData,
              socket,
              () => settled,
              (val) => {
                settled = val;
              },
              timeoutTimer,
              resolve
            );
            return;
          }
          if (rawData instanceof ArrayBuffer || ArrayBuffer.isView(rawData)) {
            const text =
              rawData instanceof ArrayBuffer
                ? wsDecoder.decode(new Uint8Array(rawData))
                : wsDecoder.decode(
                    new Uint8Array(
                      rawData.buffer,
                      rawData.byteOffset,
                      rawData.byteLength
                    )
                  );
            this.processDecodedFrame(
              text,
              socket,
              () => settled,
              (val) => {
                settled = val;
              },
              timeoutTimer,
              resolve
            );
            return;
          }

          this.messageChain = this.messageChain
            .then(async () => {
              const text = await decodeWsMessageData(rawData);
              if (!text || this.ws !== socket) return;
              this.processDecodedFrame(
                text,
                socket,
                () => settled,
                (val) => {
                  settled = val;
                },
                timeoutTimer,
                resolve
              );
            })
            .catch((err) => this.emitError(err));
        };

        socket.onerror = (err) => {
          this.emitError(err);
          if (!settled) {
            settled = true;
            if (timeoutTimer) clearTimeout(timeoutTimer);
            reject(
              err instanceof Error
                ? err
                : new Error('In-App WebSocket connection error')
            );
          }
        };

        socket.onclose = (ev) => {
          this.stopHeartbeat();
          if (this.ws === socket) {
            this.ws = null;
          }
          if (!settled) {
            settled = true;
            if (timeoutTimer) clearTimeout(timeoutTimer);
            reject(
              new Error(
                `In-App WebSocket closed before handshake completed (code=${ev?.code ?? 0})`
              )
            );
          }

          const maxReconnects = this.options.maxReconnectAttempts ?? Infinity;
          const willReconnect =
            !this.manuallyClosed &&
            !this.disposed &&
            this.options.autoReconnect !== false &&
            this.reconnectAttempts < maxReconnects;

          this.invokeListenersSafely(this.closeListeners, (listener) =>
            listener({
              code: ev?.code,
              reason: ev?.reason,
              willReconnect
            })
          );

          if (willReconnect) {
            this.scheduleReconnect();
          }
        };
      });
    })();

    const trackedPromise = attemptPromise.finally(() => {
      if (this.inflightConnect === trackedPromise) {
        this.inflightConnect = null;
      }
    });
    this.inflightConnect = trackedPromise;

    return trackedPromise;
  }

  private processDecodedFrame(
    text: string,
    socket: WebSocketLike,
    isSettled: () => boolean,
    setSettled: (val: boolean) => void,
    timeoutTimer: ReturnType<typeof setTimeout> | null,
    resolve: (evt: InAppWsConnectedEvent) => void
  ): void {
    if (!text || this.ws !== socket) return;
    let parsed: InAppWsServerEvent;
    try {
      parsed = JSON.parse(text) as InAppWsServerEvent;
    } catch {
      return;
    }

    this.invokeListenersSafely(this.rawEventListeners, (listener) =>
      listener(parsed)
    );

    if (parsed.type === 'connected') {
      const connectedEvt = parsed as InAppWsConnectedEvent;
      this.clientId = connectedEvt.clientId;
      this.lastConnectedEvent = connectedEvt;
      // Reset reconnect backoff counter ONLY once authenticated 'connected' welcome arrives!
      this.reconnectAttempts = 0;

      if (!isSettled()) {
        setSettled(true);
        if (timeoutTimer) clearTimeout(timeoutTimer);
        resolve(connectedEvt);
      }

      this.flushPendingReadAcks();

      this.invokeListenersSafely(this.connectedListeners, (listener) =>
        listener(connectedEvt)
      );

      if (this.options.autoPullUnreadOnConnect && this.deps.pullUnreadLedger) {
        void this.deps
          .pullUnreadLedger(
            this.options.userId,
            this.options.appId ?? this.deps.defaultAppId
          )
          .then((inbox) => {
            this.invokeListenersSafely(
              this.unreadSnapshotListeners,
              (listener) => listener(inbox)
            );
          })
          .catch((err) => this.emitError(err));
      }
      return;
    }

    if (parsed.type === 'in_app_notification') {
      const notifEvt = parsed as InAppWsNotificationEvent;
      this.invokeListenersSafely(this.notificationListeners, (listener) =>
        listener(notifEvt.message, notifEvt)
      );
      return;
    }

    if (parsed.type === 'in_app_read_synced') {
      const readEvt = parsed as InAppWsReadSyncedEvent;
      this.pendingReadAcks.delete(readEvt.messageId);
      this.invokeListenersSafely(this.readSyncedListeners, (listener) =>
        listener(readEvt)
      );
      return;
    }

    if (parsed.type === 'in_app_all_read_synced') {
      const allReadEvt = parsed as InAppWsAllReadSyncedEvent;
      this.pendingReadAcks.clear();
      this.invokeListenersSafely(this.allReadSyncedListeners, (listener) =>
        listener(allReadEvt)
      );
    }
  }

  private flushPendingReadAcks(): void {
    if (
      this.pendingReadAcks.size === 0 ||
      !this.ws ||
      this.ws.readyState !== WS_OPEN_STATE
    ) {
      return;
    }
    const queued = Array.from(this.pendingReadAcks);
    this.pendingReadAcks.clear();
    for (const messageId of queued) {
      try {
        this.ws.send(JSON.stringify({ type: 'read', messageId }));
      } catch {
        this.enqueueOfflineAck(messageId);
        break;
      }
    }
  }

  private enqueueOfflineAck(cleanId: string): void {
    if (
      this.manuallyClosed ||
      this.disposed ||
      this.options.queueOfflineAcks === false
    ) {
      return;
    }
    if (this.pendingReadAcks.has(cleanId)) return;
    if (this.pendingReadAcks.size >= MAX_PENDING_READ_ACKS) {
      const oldest = this.pendingReadAcks.values().next().value;
      if (oldest !== undefined) {
        this.pendingReadAcks.delete(oldest);
      }
    }
    this.pendingReadAcks.add(cleanId);
  }

  /**
   * Sends a `{ type: 'read', messageId }` frame over the live WebSocket.
   * On the server, this immediately marks the message READ in the Unread Ledger,
   * transitions the parent NotificationOrder to ACKED (halting paid fallback steps),
   * and broadcasts `in_app_read_synced` to all connected sessions of the user.
   * When offline (and `queueOfflineAcks !== false`), queues the ACK to flush upon `'connected'`.
   */
  sendReadAck(messageId: string): boolean {
    const cleanId = messageId.trim();
    if (!cleanId) return false;
    if (!this.ws || this.ws.readyState !== WS_OPEN_STATE) {
      this.enqueueOfflineAck(cleanId);
      return false;
    }
    try {
      this.ws.send(JSON.stringify({ type: 'read', messageId: cleanId }));
      return true;
    } catch {
      this.enqueueOfflineAck(cleanId);
      return false;
    }
  }

  /**
   * Sends an application-level `{ type: 'ping' }` frame (server replies with `{ type: 'pong' }`)
   * and arms `heartbeatTimeoutMs` pong deadline detection to close dead half-open sockets.
   */
  ping(): boolean {
    if (!this.ws || this.ws.readyState !== WS_OPEN_STATE) {
      return false;
    }
    const activeSocket = this.ws;
    try {
      activeSocket.send(JSON.stringify({ type: 'ping' }));
    } catch {
      return false;
    }

    const pongDeadlineMs = this.options.heartbeatTimeoutMs ?? 10_000;
    if (pongDeadlineMs > 0 && !this.pongTimeoutTimer) {
      this.pongTimeoutTimer = setTimeout(() => {
        this.pongTimeoutTimer = null;
        if (this.ws === activeSocket && !this.manuallyClosed) {
          this.emitError(
            new Error(
              `In-App WebSocket pong timeout after ${pongDeadlineMs}ms; closing dead socket`
            )
          );
          try {
            activeSocket.close(4000, 'Heartbeat pong timeout');
          } catch {
            // ignore
          }
          // Ensure cleanup & reconnect even if broken custom socket did not fire onclose synchronously
          if (this.ws === activeSocket) {
            this.stopHeartbeat();
            this.ws = null;
            const maxReconnects = this.options.maxReconnectAttempts ?? Infinity;
            const willReconnect =
              !this.manuallyClosed &&
              !this.disposed &&
              this.options.autoReconnect !== false &&
              this.reconnectAttempts < maxReconnects;
            this.invokeListenersSafely(this.closeListeners, (listener) =>
              listener({
                code: 4000,
                reason: 'Heartbeat pong timeout',
                willReconnect
              })
            );
            if (willReconnect) {
              this.scheduleReconnect();
            }
          }
        }
      }, pongDeadlineMs);
    }
    return true;
  }

  /**
   * Permanently closes the WebSocket subscription and stops automatic reconnection.
   */
  close(code = 1000, reason = 'Client closed subscription'): void {
    this.manuallyClosed = true;
    this.lastConnectedEvent = null;
    this.clearReconnectTimer();
    this.stopHeartbeat();
    if (this.ws) {
      const active = this.ws;
      this.ws = null;
      try {
        active.close(code, reason);
      } catch {
        // ignore
      }
    }
  }

  /**
   * Closes the socket, clears any queued offline ACKs, and removes all registered event listeners.
   */
  dispose(): void {
    this.disposed = true;
    this.close(1000, 'Client disposed');
    this.pendingReadAcks.clear();
    this.notificationListeners.clear();
    this.unreadSnapshotListeners.clear();
    this.connectedListeners.clear();
    this.readSyncedListeners.clear();
    this.allReadSyncedListeners.clear();
    this.rawEventListeners.clear();
    this.errorListeners.clear();
    this.closeListeners.clear();
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    const baseMs = Math.max(20, this.options.reconnectBaseDelayMs ?? 500);
    const maxMs = Math.max(baseMs, this.options.reconnectMaxDelayMs ?? 15_000);
    const expDelay = Math.min(maxMs, baseMs * Math.pow(2, this.reconnectAttempts));
    const jitterFactor =
      this.options.reconnectJitter === false ? 1 : 0.5 + Math.random() * 0.5;
    const delayMs = Math.max(15, Math.round(expDelay * jitterFactor));
    this.reconnectAttempts += 1;

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.manuallyClosed || this.disposed) return;
      void this.connect().catch((err) => {
        this.emitError(err);
      });
    }, delayMs);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    const intervalMs = this.options.heartbeatIntervalMs ?? 20_000;
    if (intervalMs <= 0) return;
    this.heartbeatTimer = setInterval(() => {
      this.ping();
    }, intervalMs);
  }

  private clearPongTimeout(): void {
    if (this.pongTimeoutTimer) {
      clearTimeout(this.pongTimeoutTimer);
      this.pongTimeoutTimer = null;
    }
  }

  private stopHeartbeat(): void {
    this.clearPongTimeout();
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private invokeListenersSafely<T>(
    listeners: Set<T>,
    invoke: (listener: T) => void
  ): void {
    for (const listener of Array.from(listeners)) {
      try {
        invoke(listener);
      } catch (err) {
        if (listeners !== (this.errorListeners as unknown as Set<T>)) {
          this.emitError(err);
        }
      }
    }
  }

  private emitError(err: unknown): void {
    for (const listener of Array.from(this.errorListeners)) {
      try {
        listener(err);
      } catch {
        // Never allow an error listener to crash the client loop
      }
    }
  }
}
