import {
  encodeBytesToBase64,
  encodeUtf8,
  toExactArrayBuffer
} from './base64.js';
import {
  solveAltchaPowChallenge,
  solveAltchaPowInWorker,
  type AltchaPowChallenge,
  type CaptchaPassTokenConsumeResult,
  type CaptchaVerificationLog,
  type CaptchaVerifyDecision,
  type CaptchaVerifyResult,
  type CaptchaWidgetBootstrap,
  type ConsumeCaptchaPassTokenRequest,
  type VerifyCaptchaRequest
} from './captcha.js';
import {
  buildHmacAuthHeaders,
  verifyWebhookCallbackSignature,
  type HmacSignedHeaders,
  type VerifyCallbackResult
} from './hmac.js';
import type {
  AegisAuthMode,
  AegisClientOptions,
  AegisCredentialsUpdate,
  AegisRequestOptions,
  AssetCandidateLink,
  BatchOperationResult,
  BatchRescheduleRequest,
  BatchSummary,
  CompleteAssetUploadRequest,
  ConfirmTokenUnsubscribeRequest,
  CreateRecurringScheduleRequest,
  CronPreview,
  DirectUploadAssetRequest,
  FastestAssetRaceOptions,
  FastestAssetRaceResult,
  GatewayUploadAssetRequest,
  InAppMessage,
  InboxQueryOptions,
  InboxSummary,
  MediaAsset,
  MediaAssetStatus,
  NotificationOrder,
  OidcStepUpChallengePayload,
  OrderStatus,
  PauseRecurringScheduleRequest,
  PresignAssetUploadRequest,
  PresignedAssetUpload,
  PriorityTier,
  PublicUnsubscribeRequest,
  PublicUnsubscribeResult,
  RecurringRun,
  RecurringSchedule,
  RecurringScheduleStatus,
  ResolveAssetQueryOptions,
  ResolvedAssetAccess,
  RotatedTenantAppCredentials,
  SendBatchRequest,
  SendBatchResult,
  SendNotificationRequest,
  SendNotificationResult,
  StorageNetworkZone,
  TokenUnsubscribeResult,
  TriggerAssetSyncRequest,
  TriggerRecurringScheduleRequest,
  UnsubscribeTokenInspection,
  UpdateRecurringScheduleRequest,
  UpdateScheduledOrderRequest,
  UpsertUserPreferenceRequest,
  UserPreference,
  VerifyStepUpTokenRequest,
  VerifyStepUpTokenResult,
  WebhookCallbackDelivery,
  WebhookCallbackEventType,
  WebhookCallbackListResponse,
  WebhookCallbackReplayResult,
  WebhookCallbackStatus
} from './types.js';
import {
  InAppSubscriptionClient,
  type SubscribeInAppOptions
} from './ws-client.js';

export const STEP_UP_TOKEN_HEADER = 'X-Step-Up-Token';

const DEFAULT_HTTP_TIMEOUT_MS = 10_000;
const DEFAULT_UPLOAD_TIMEOUT_MS = 120_000;
const MAX_ORIGIN_LATENCY_CACHE_ENTRIES = 128;
const MAX_ERROR_BODY_PREVIEW_CHARS = 300;
const RETRYABLE_HTTP_STATUSES = /*#__PURE__*/ new Set([429, 502, 503, 504]);

export class AegisApiError extends Error {
  readonly statusCode: number;
  readonly errorCode: string;
  readonly details?: unknown;

  constructor(
    statusCode: number,
    errorCode: string,
    message: string,
    details?: unknown
  ) {
    super(message);
    this.name = 'AegisApiError';
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.details = details;
  }
}

/** Backward-compatible alias for `AegisApiError` */
export { AegisApiError as NotifyApiError };

export class StepUpRequiredError extends AegisApiError {
  readonly stepUp: OidcStepUpChallengePayload;
  readonly wwwAuthenticate?: string;

  constructor(
    errorCode: string,
    message: string,
    stepUp: OidcStepUpChallengePayload,
    details?: unknown,
    wwwAuthenticate?: string
  ) {
    super(428, errorCode, message, details);
    this.name = 'StepUpRequiredError';
    this.stepUp = stepUp;
    this.wwwAuthenticate = wwwAuthenticate;
  }
}

function generateIdempotencyKey(prefix = 'sdk'): string {
  const randUuid = globalThis.crypto?.randomUUID?.();
  if (randUuid) {
    return `${prefix}_${randUuid}`;
  }
  const randPart = Math.random().toString(36).slice(2, 12);
  return `${prefix}_${Date.now()}_${randPart}`;
}

function normalizeIsoTimestamp(
  val: string | Date | null | undefined
): string | null | undefined {
  if (val === undefined) return undefined;
  if (val === null) return null;
  return val instanceof Date ? val.toISOString() : val;
}

function toUint8Array(data: Uint8Array | ArrayBuffer | string): Uint8Array {
  if (typeof data === 'string') {
    return encodeUtf8(data);
  }
  if (data instanceof Uint8Array) {
    return data;
  }
  return new Uint8Array(data);
}

export async function computeSha256Hex(bytes: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto SubtleCrypto is required to compute SHA-256');
  }
  const digest = await subtle.digest('SHA-256', toExactArrayBuffer(bytes));
  const out = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < out.length; i++) {
    hex += out[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

function candidateCacheKey(c: AssetCandidateLink): string {
  try {
    const u = new URL(c.url);
    return `${c.bucketCode}::${u.origin}`;
  } catch {
    return c.bucketCode;
  }
}

function isSignedGetCandidate(cand: AssetCandidateLink): boolean {
  if (cand.signed) return true;
  const qIdx = cand.url.indexOf('?');
  if (qIdx < 0) return false;
  const qs = cand.url.slice(qIdx + 1);
  return /(?:^|&)(?:X-Amz-Signature|OSSAccessKeyId|q-signature|_upt|token)=/i.test(
    qs
  );
}

function truncateNonJsonErrorMessage(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= MAX_ERROR_BODY_PREVIEW_CHARS) {
    return trimmed;
  }
  return `${trimmed.slice(0, MAX_ERROR_BODY_PREVIEW_CHARS - 3)}...`;
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(
        signal.reason instanceof Error
          ? signal.reason
          : new Error('Request aborted during retry backoff')
      );
      return;
    }
    const onAbort = () => {
      clearTimeout(timer);
      reject(
        signal?.reason instanceof Error
          ? signal.reason
          : new Error('Request aborted during retry backoff')
      );
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export class AegisClient {
  private readonly baseUrl: string;
  private appCode?: string;
  private appId?: string;
  private apiKey?: string;
  private accessToken?: string | (() => string | Promise<string>);
  private signingSecret?: string;
  private authMode: AegisAuthMode;
  private readonly timeoutMs: number;
  private readonly uploadTimeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryBaseDelayMs: number;
  private readonly credentialsMode?: RequestCredentials;
  private readonly onStepUpRequired?: (
    challenge: OidcStepUpChallengePayload
  ) => Promise<string | null | undefined>;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly WebSocketImpl: AegisClientOptions['WebSocket'];
  private readonly nowProvider: () => number;

  private inflightAccessToken: Promise<string> | null = null;
  private readonly inflightStepUpByAction = new Map<
    string,
    Promise<string | null | undefined>
  >();
  private readonly originLatencyCache = new Map<
    string,
    { latencyMs: number; expiresAtMs: number }
  >();

  constructor(options: AegisClientOptions) {
    const cleanBase = options.baseUrl?.trim().replace(/\/+$/, '');
    if (!cleanBase) {
      throw new Error('AegisClient requires a non-empty baseUrl');
    }
    const fetchFn = options.fetch ?? globalThis.fetch;
    if (!fetchFn) {
      throw new Error(
        'No global fetch found; pass options.fetch in runtimes without native fetch'
      );
    }

    this.baseUrl = cleanBase;
    this.appCode = options.appCode?.trim() || undefined;
    this.appId = options.appId?.trim() || undefined;
    this.apiKey = options.apiKey?.trim() || undefined;
    this.accessToken =
      typeof options.accessToken === 'string'
        ? options.accessToken.trim() || undefined
        : options.accessToken;
    this.signingSecret = options.signingSecret?.trim() || undefined;
    this.authMode = options.authMode ?? 'auto';
    this.timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS);
    this.uploadTimeoutMs = Math.max(
      500,
      options.uploadTimeoutMs ?? DEFAULT_UPLOAD_TIMEOUT_MS
    );
    this.maxRetries = Math.max(0, Math.floor(options.maxRetries ?? 0));
    this.retryBaseDelayMs = Math.max(20, options.retryBaseDelayMs ?? 200);
    this.credentialsMode = options.credentials;
    this.onStepUpRequired = options.onStepUpRequired;
    this.defaultHeaders = { ...(options.headers ?? {}) };
    this.fetchImpl = fetchFn.bind(globalThis);
    this.WebSocketImpl = options.WebSocket;
    this.nowProvider = options.now ?? (() => Date.now());
  }

  /**
   * Hot-updates tenant/OIDC credentials in place (e.g. immediately after `rotateAppSecret`).
   */
  updateCredentials(patch: AegisCredentialsUpdate): void {
    if ('appCode' in patch) {
      this.appCode = patch.appCode?.trim() || undefined;
    }
    if ('appId' in patch) {
      this.appId = patch.appId?.trim() || undefined;
    }
    if ('apiKey' in patch) {
      this.apiKey = patch.apiKey?.trim() || undefined;
    }
    if ('accessToken' in patch) {
      this.accessToken =
        typeof patch.accessToken === 'string'
          ? patch.accessToken.trim() || undefined
          : patch.accessToken;
      this.inflightAccessToken = null;
    }
    if ('signingSecret' in patch) {
      this.signingSecret = patch.signingSecret?.trim() || undefined;
    }
    if (patch.authMode !== undefined) {
      this.authMode = patch.authMode;
    }
  }

  /**
   * Computes `X-App-Code`, `X-Timestamp`, `X-Nonce`, and `X-Signature` (Tenant HMAC-SHA256 v2)
   * headers for `(method, pathAndQuery, rawBody)` using the client's `signingSecret`.
   */
  async signRequestHeaders(
    method: string,
    pathAndQuery: string,
    rawBody = '',
    options?: { timestampMs?: number; nonce?: string } | number
  ): Promise<HmacSignedHeaders> {
    const appIdentifier = this.appCode || this.appId || '';
    if (!this.signingSecret || !appIdentifier) {
      throw new Error(
        'Cannot generate HMAC-SHA256 v2 headers: both signingSecret and (appCode or appId) must be configured on AegisClient'
      );
    }
    const timestampMs =
      typeof options === 'number'
        ? options
        : (options?.timestampMs ?? this.nowProvider());
    const nonce = typeof options === 'object' ? options?.nonce : undefined;

    return buildHmacAuthHeaders({
      appIdentifier,
      signingSecret: this.signingSecret,
      method,
      pathAndQuery,
      rawBody,
      timestampMs,
      nonce
    });
  }

  /**
   * Verifies an incoming Aegis status webhook callback (`webhookCallbackUrl`)
   * using Web Crypto `crypto.subtle.verify('HMAC', ...)` against `X-Notify-Timestamp` and `X-Notify-Signature`.
   */
  async verifyCallback(
    rawBody: string,
    headers: Record<string, string | string[] | undefined> | Headers,
    maxSkewMs?: number
  ): Promise<VerifyCallbackResult> {
    if (!this.signingSecret) {
      throw new Error(
        'AegisClient.verifyCallback requires signingSecret to be configured'
      );
    }
    return verifyWebhookCallbackSignature({
      signingSecret: this.signingSecret,
      rawBody,
      headers,
      maxSkewMs,
      nowMs: this.nowProvider()
    });
  }

  // ==========================================================================
  // 1. Single & Batch Notification Ingestion
  // ==========================================================================

  /**
   * Sends a single notification (`POST /api/v1/notifications/send`), supporting
   * immediate routing, scheduled `sendAt` delivery, `batchCode` tagging, and automatic idempotency keys.
   */
  async send(
    input: SendNotificationRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<SendNotificationResult> {
    const payload = this.normalizeSendItem(input);
    return this.request<SendNotificationResult>(
      'POST',
      '/api/v1/notifications/send',
      payload,
      requestOptions,
      { idempotent: true }
    );
  }

  /**
   * Sends a batch of notifications (`POST /api/v1/notifications/batch`).
   * Accepts either an array of notification requests or `{ batchCode?, items, autoChunk? }`.
   * Automatically chunks batches larger than 100 items under a shared `batchCode` when `autoChunk !== false`.
   */
  async sendBatch(
    itemsOrRequest: SendNotificationRequest[] | SendBatchRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<SendBatchResult> {
    const req: SendBatchRequest = Array.isArray(itemsOrRequest)
      ? { items: itemsOrRequest }
      : itemsOrRequest;

    if (!Array.isArray(req.items) || req.items.length === 0) {
      throw new Error('sendBatch requires at least 1 notification item');
    }

    const autoChunk = req.autoChunk !== false;
    const normalizedItems = req.items.map((item, idx) =>
      this.normalizeSendItem(item, idx)
    );

    if (normalizedItems.length <= 100 || !autoChunk) {
      return this.request<SendBatchResult>(
        'POST',
        '/api/v1/notifications/batch',
        {
          ...(req.batchCode?.trim() ? { batchCode: req.batchCode.trim() } : {}),
          items: normalizedItems
        },
        requestOptions,
        { idempotent: true }
      );
    }

    // Auto-chunk > 100 items while keeping every chunk unified under the same batchCode
    let sharedBatchCode = req.batchCode?.trim();
    const combinedResults: SendNotificationResult[] = [];

    for (let offset = 0; offset < normalizedItems.length; offset += 100) {
      const chunk = normalizedItems.slice(offset, offset + 100);
      const chunkResp = await this.request<SendBatchResult>(
        'POST',
        '/api/v1/notifications/batch',
        {
          ...(sharedBatchCode ? { batchCode: sharedBatchCode } : {}),
          items: chunk
        },
        requestOptions,
        { idempotent: true }
      );
      if (!sharedBatchCode) {
        sharedBatchCode = chunkResp.batchCode;
      }
      combinedResults.push(...chunkResp.results);
    }

    return {
      batchCode: sharedBatchCode || '',
      accepted: combinedResults.length,
      results: combinedResults
    };
  }

  // ==========================================================================
  // 2. Order Inspection, ACK, Scheduled Lifecycle & Batch Operations
  // ==========================================================================

  async listOrders(
    filter?: {
      appId?: string;
      batchCode?: string;
      status?: OrderStatus;
      priority?: PriorityTier;
      limit?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<NotificationOrder[]> {
    const qs = new URLSearchParams();
    const targetApp = filter?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (filter?.batchCode?.trim()) qs.set('batchCode', filter.batchCode.trim());
    if (filter?.status) qs.set('status', filter.status);
    if (filter?.priority) qs.set('priority', filter.priority);
    if (filter?.limit !== undefined) qs.set('limit', String(filter.limit));
    return this.request<NotificationOrder[]>(
      'GET',
      this.withQuery('/api/v1/notifications', qs),
      undefined,
      requestOptions
    );
  }

  async getOrder(
    orderId: string,
    requestOptions?: AegisRequestOptions
  ): Promise<NotificationOrder> {
    return this.request<NotificationOrder>(
      'GET',
      `/api/v1/notifications/${encodeURIComponent(orderId)}`,
      undefined,
      requestOptions
    );
  }

  async ackOrder(
    orderId: string,
    requestOptions?: AegisRequestOptions
  ): Promise<NotificationOrder> {
    return this.request<NotificationOrder>(
      'POST',
      `/api/v1/notifications/${encodeURIComponent(orderId)}/ack`,
      {},
      requestOptions,
      { idempotent: true }
    );
  }

  async updateScheduledOrder(
    orderId: string,
    patch: UpdateScheduledOrderRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<NotificationOrder> {
    const body: Record<string, unknown> = {};
    if (patch.sendAt !== undefined) {
      body.sendAt = normalizeIsoTimestamp(patch.sendAt);
    }
    if (patch.priority !== undefined) body.priority = patch.priority;
    if (patch.recipient !== undefined) body.recipient = patch.recipient;
    if (patch.variables !== undefined) body.variables = patch.variables;
    return this.request<NotificationOrder>(
      'PATCH',
      `/api/v1/notifications/${encodeURIComponent(orderId)}`,
      body,
      requestOptions
    );
  }

  async cancelScheduledOrder(
    orderId: string,
    reason?: string,
    requestOptions?: AegisRequestOptions
  ): Promise<NotificationOrder> {
    return this.request<NotificationOrder>(
      'POST',
      `/api/v1/notifications/${encodeURIComponent(orderId)}/cancel`,
      reason ? { reason } : {},
      requestOptions
    );
  }

  async getBatch(
    batchCode: string,
    requestOptions?: AegisRequestOptions
  ): Promise<BatchSummary> {
    return this.request<BatchSummary>(
      'GET',
      `/api/v1/notifications/batches/${encodeURIComponent(batchCode.trim())}`,
      undefined,
      requestOptions
    );
  }

  async rescheduleBatch(
    batchCode: string,
    input: BatchRescheduleRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<BatchOperationResult> {
    const body: Record<string, unknown> = {};
    if (input.delayMinutes !== undefined) body.delayMinutes = input.delayMinutes;
    if (input.sendAt !== undefined) {
      body.sendAt = normalizeIsoTimestamp(input.sendAt);
    }
    if (input.priority !== undefined) body.priority = input.priority;
    if (input.variablesPatch !== undefined) {
      body.variablesPatch = input.variablesPatch;
    }
    return this.request<BatchOperationResult>(
      'POST',
      `/api/v1/notifications/batches/${encodeURIComponent(batchCode.trim())}/reschedule`,
      body,
      requestOptions
    );
  }

  async cancelBatch(
    batchCode: string,
    reason?: string,
    requestOptions?: AegisRequestOptions
  ): Promise<BatchOperationResult> {
    return this.request<BatchOperationResult>(
      'POST',
      `/api/v1/notifications/batches/${encodeURIComponent(batchCode.trim())}/cancel`,
      reason ? { reason } : {},
      requestOptions
    );
  }

  // ==========================================================================
  // 2B. Cron Recurring Schedules, User Preferences & Token Unsubscribe
  // ==========================================================================

  async previewCronSchedule(
    input: { cronExpr: string; timezone?: string; count?: number },
    requestOptions?: AegisRequestOptions
  ): Promise<CronPreview> {
    return this.request<CronPreview>(
      'POST',
      '/api/v1/schedules/preview-cron',
      {
        cronExpr: input.cronExpr.trim(),
        ...(input.timezone ? { timezone: input.timezone.trim() } : {}),
        ...(input.count !== undefined ? { count: input.count } : {})
      },
      requestOptions,
      { idempotent: true }
    );
  }

  async listSchedules(
    filter?: { appId?: string; status?: RecurringScheduleStatus },
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringSchedule[]> {
    const qs = new URLSearchParams();
    const targetApp = filter?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (filter?.status) qs.set('status', filter.status);
    return this.request<RecurringSchedule[]>(
      'GET',
      this.withQuery('/api/v1/schedules', qs),
      undefined,
      requestOptions
    );
  }

  async createSchedule(
    input: CreateRecurringScheduleRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringSchedule> {
    const resolvedApp = input.appId?.trim() || this.defaultQueryAppId();
    return this.request<RecurringSchedule>(
      'POST',
      '/api/v1/schedules',
      {
        ...(resolvedApp ? { appId: resolvedApp } : {}),
        ...input
      },
      requestOptions
    );
  }

  async getSchedule(
    scheduleId: string,
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringSchedule> {
    return this.request<RecurringSchedule>(
      'GET',
      `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}`,
      undefined,
      requestOptions
    );
  }

  async updateSchedule(
    scheduleId: string,
    patch: UpdateRecurringScheduleRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringSchedule> {
    return this.request<RecurringSchedule>(
      'PATCH',
      `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}`,
      patch,
      requestOptions
    );
  }

  async pauseSchedule(
    scheduleId: string,
    options?: PauseRecurringScheduleRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<{ schedule: RecurringSchedule; canceledOrdersCount: number }> {
    return this.request<{
      schedule: RecurringSchedule;
      canceledOrdersCount: number;
    }>(
      'POST',
      `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}/pause`,
      options ?? {},
      requestOptions
    );
  }

  async resumeSchedule(
    scheduleId: string,
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringSchedule> {
    return this.request<RecurringSchedule>(
      'POST',
      `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}/resume`,
      {},
      requestOptions
    );
  }

  async triggerSchedule(
    scheduleId: string,
    options?: TriggerRecurringScheduleRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringRun> {
    const body: Record<string, unknown> = {};
    if (options?.sendAt !== undefined) {
      body.sendAt = normalizeIsoTimestamp(options.sendAt);
    }
    if (options?.overrideVariables !== undefined) {
      body.overrideVariables = options.overrideVariables;
    }
    return this.request<RecurringRun>(
      'POST',
      `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}/trigger`,
      body,
      requestOptions
    );
  }

  async listScheduleRuns(
    scheduleId: string,
    filter?: { appId?: string; limit?: number },
    requestOptions?: AegisRequestOptions
  ): Promise<RecurringRun[]> {
    const qs = new URLSearchParams();
    const targetApp = filter?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (filter?.limit !== undefined) qs.set('limit', String(filter.limit));
    return this.request<RecurringRun[]>(
      'GET',
      this.withQuery(
        `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}/runs`,
        qs
      ),
      undefined,
      requestOptions
    );
  }

  async deleteSchedule(
    scheduleId: string,
    options?: { cancelPendingBatch?: boolean },
    requestOptions?: AegisRequestOptions
  ): Promise<{ deletedId: string; canceledOrdersCount: number }> {
    const qs = new URLSearchParams();
    if (options?.cancelPendingBatch !== undefined) {
      qs.set('cancelPendingBatch', String(options.cancelPendingBatch));
    }
    return this.request<{ deletedId: string; canceledOrdersCount: number }>(
      'DELETE',
      this.withQuery(
        `/api/v1/schedules/${encodeURIComponent(scheduleId.trim())}`,
        qs
      ),
      undefined,
      requestOptions
    );
  }

  async getUserPreferences(
    userId: string,
    options?: { appId?: string },
    requestOptions?: AegisRequestOptions
  ): Promise<UserPreference> {
    const cleanUser = userId.trim();
    if (!cleanUser) {
      throw new Error('getUserPreferences requires a non-empty userId');
    }
    const qs = new URLSearchParams();
    const targetApp = options?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    return this.request<UserPreference>(
      'GET',
      this.withQuery(
        `/api/v1/users/${encodeURIComponent(cleanUser)}/preferences`,
        qs
      ),
      undefined,
      requestOptions
    );
  }

  async upsertUserPreferences(
    userId: string,
    input: UpsertUserPreferenceRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<UserPreference> {
    const cleanUser = userId.trim();
    if (!cleanUser) {
      throw new Error('upsertUserPreferences requires a non-empty userId');
    }
    const resolvedApp =
      input.appId !== undefined
        ? input.appId
        : (this.defaultQueryAppId() ?? undefined);
    return this.request<UserPreference>(
      'PUT',
      `/api/v1/users/${encodeURIComponent(cleanUser)}/preferences`,
      {
        ...input,
        ...(resolvedApp !== undefined ? { appId: resolvedApp } : {})
      },
      requestOptions
    );
  }

  /**
   * Inspects a passwordless `ut1.*` HMAC unsubscribe token (`GET /api/v1/unsubscribe/verify`).
   */
  async inspectUnsubscribeToken(
    token: string,
    requestOptions?: AegisRequestOptions
  ): Promise<UnsubscribeTokenInspection> {
    const qs = new URLSearchParams({ token: token.trim() });
    return this.request<UnsubscribeTokenInspection>(
      'GET',
      this.withQuery('/api/v1/unsubscribe/verify', qs),
      undefined,
      requestOptions
    );
  }

  /**
   * Executes or undoes a passwordless `ut1.*` token unsubscribe (`POST /api/v1/unsubscribe/confirm`).
   */
  async executeTokenUnsubscribe(
    input: ConfirmTokenUnsubscribeRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<TokenUnsubscribeResult> {
    return this.request<TokenUnsubscribeResult>(
      'POST',
      '/api/v1/unsubscribe/confirm',
      {
        token: input.token.trim(),
        ...(input.scope ? { scope: input.scope } : {}),
        ...(input.action ? { action: input.action } : {})
      },
      requestOptions
    );
  }

  /**
   * Executes a tenant-authenticated direct unsubscribe or channel blacklist entry (`POST /api/v1/unsubscribe`).
   */
  async unsubscribe(
    input: PublicUnsubscribeRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<PublicUnsubscribeResult> {
    const resolvedApp =
      input.appId !== undefined
        ? input.appId
        : (this.defaultQueryAppId() ?? undefined);
    return this.request<PublicUnsubscribeResult>(
      'POST',
      '/api/v1/unsubscribe',
      {
        ...input,
        ...(resolvedApp !== undefined ? { appId: resolvedApp } : {})
      },
      requestOptions
    );
  }

  // ==========================================================================
  // 3. In-App Notification Unread Ledger & Realtime WebSocket Subscription
  // ==========================================================================

  /**
   * Fetches a user's In-App inbox summary and messages (`GET /api/v1/inbox`).
   */
  async getInbox(
    params: InboxQueryOptions,
    requestOptions?: AegisRequestOptions
  ): Promise<InboxSummary> {
    const userId = params.userId?.trim();
    if (!userId) {
      throw new Error('getInbox requires a non-empty userId');
    }
    const qs = new URLSearchParams({ userId });
    const targetApp = params.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (params.status) qs.set('status', params.status);
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    return this.request<InboxSummary>(
      'GET',
      this.withQuery('/api/v1/inbox', qs),
      undefined,
      requestOptions
    );
  }

  /**
   * Pulls a user's unread In-App notification ledger (`status=UNREAD`),
   * returning `unreadCount`, `totalCount`, `onlineConnections`, and unread `messages`.
   */
  async pullUnreadLedger(
    userId: string,
    options?: { limit?: number; appId?: string },
    requestOptions?: AegisRequestOptions
  ): Promise<InboxSummary> {
    return this.getInbox(
      {
        userId,
        appId: options?.appId,
        status: 'UNREAD',
        limit: options?.limit
      },
      requestOptions
    );
  }

  /**
   * Marks a single In-App message as READ (`POST /api/v1/inbox/:messageId/read`),
   * which also ACKs the parent NotificationOrder to halt paid fallback escalation.
   */
  async markMessageRead(
    messageId: string,
    userId?: string,
    requestOptions?: AegisRequestOptions
  ): Promise<InAppMessage> {
    return this.request<InAppMessage>(
      'POST',
      `/api/v1/inbox/${encodeURIComponent(messageId.trim())}/read`,
      userId?.trim() ? { userId: userId.trim() } : {},
      requestOptions,
      { idempotent: true }
    );
  }

  /**
   * Marks all unread In-App messages for a user as READ (`POST /api/v1/inbox/read-all`).
   */
  async markAllMessagesRead(
    userId: string,
    appId?: string,
    requestOptions?: AegisRequestOptions
  ): Promise<{ markedCount: number }> {
    const cleanUser = userId.trim();
    if (!cleanUser) {
      throw new Error('markAllMessagesRead requires a non-empty userId');
    }
    const targetApp = appId?.trim() || this.defaultQueryAppId();
    return this.request<{ markedCount: number }>(
      'POST',
      '/api/v1/inbox/read-all',
      {
        userId: cleanUser,
        ...(targetApp ? { appId: targetApp } : {})
      },
      requestOptions,
      { idempotent: true }
    );
  }

  /**
   * Creates a live In-App WebSocket subscription client (`/ws/in-app`) with
   * dynamic OIDC/API-key/cookie authentication on every connect & reconnect,
   * heartbeat ping/pong deadline detection, real-time `sendReadAck` offline queueing,
   * and optional unread ledger auto-sync on connect.
   */
  subscribeInApp(
    userIdOrOptions: string | SubscribeInAppOptions
  ): InAppSubscriptionClient {
    const opts: SubscribeInAppOptions =
      typeof userIdOrOptions === 'string'
        ? { userId: userIdOrOptions }
        : userIdOrOptions;

    return new InAppSubscriptionClient(
      {
        baseUrl: this.baseUrl,
        defaultAppId: this.appId || this.appCode,
        defaultApiKey: this.apiKey,
        resolveAuthToken: async () => {
          if (opts.apiKey?.trim()) {
            return opts.apiKey.trim();
          }
          if (opts.accessToken !== undefined) {
            const tok =
              typeof opts.accessToken === 'function'
                ? await opts.accessToken()
                : opts.accessToken;
            return tok?.trim() || undefined;
          }
          if (this.authMode === 'none') {
            return undefined;
          }
          if (this.authMode === 'bearer') {
            return this.apiKey;
          }
          if (this.authMode === 'oidc') {
            return this.resolveOidcAccessToken();
          }
          // In 'auto' or 'hmac' mode: prefer OIDC accessToken if configured, else apiKey, else undefined (cookie mode)
          if (this.accessToken) {
            return this.resolveOidcAccessToken();
          }
          return this.apiKey;
        },
        WebSocketImpl: this.WebSocketImpl,
        pullUnreadLedger: (uid, aid) =>
          this.pullUnreadLedger(uid, { appId: aid })
      },
      opts
    );
  }

  // ==========================================================================
  // 4. Tenant Persistent Status Callbacks Inspection & Replay
  // ==========================================================================

  async listCallbacks(
    filter?: {
      appId?: string;
      orderId?: string;
      batchCode?: string;
      status?: WebhookCallbackStatus;
      eventType?: WebhookCallbackEventType;
      limit?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<WebhookCallbackListResponse> {
    const qs = new URLSearchParams();
    const targetApp = filter?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (filter?.orderId?.trim()) qs.set('orderId', filter.orderId.trim());
    if (filter?.batchCode?.trim()) qs.set('batchCode', filter.batchCode.trim());
    if (filter?.status) qs.set('status', filter.status);
    if (filter?.eventType) qs.set('eventType', filter.eventType);
    if (filter?.limit !== undefined) qs.set('limit', String(filter.limit));
    return this.request<WebhookCallbackListResponse>(
      'GET',
      this.withQuery('/api/v1/callbacks', qs),
      undefined,
      requestOptions
    );
  }

  async getCallback(
    callbackId: string,
    requestOptions?: AegisRequestOptions
  ): Promise<WebhookCallbackDelivery> {
    return this.request<WebhookCallbackDelivery>(
      'GET',
      `/api/v1/callbacks/${encodeURIComponent(callbackId.trim())}`,
      undefined,
      requestOptions
    );
  }

  async replayCallback(
    callbackId: string,
    options?: {
      overrideTargetUrl?: string | null;
      useLatestAppUrl?: boolean;
      force?: boolean;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<WebhookCallbackDelivery> {
    return this.request<WebhookCallbackDelivery>(
      'POST',
      `/api/v1/callbacks/${encodeURIComponent(callbackId.trim())}/replay`,
      options ?? {},
      requestOptions
    );
  }

  async replayFailedCallbacks(
    options?: {
      appId?: string;
      callbackIds?: string[];
      overrideTargetUrl?: string | null;
      useLatestAppUrl?: boolean;
      limit?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<WebhookCallbackReplayResult> {
    const targetApp = options?.appId?.trim() || this.defaultQueryAppId();
    return this.request<WebhookCallbackReplayResult>(
      'POST',
      '/api/v1/callbacks/replay-failed',
      {
        ...(options ?? {}),
        ...(targetApp ? { appId: targetApp } : {})
      },
      requestOptions
    );
  }

  // ==========================================================================
  // 5. Multi-Cloud Asset Management, Dual-Mode Upload & Fastest-Link Racing
  // ==========================================================================

  async listAssets(
    filter?: {
      appId?: string;
      bucketId?: string;
      category?: string;
      status?: MediaAssetStatus;
      search?: string;
      limit?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<MediaAsset[]> {
    const qs = new URLSearchParams();
    const targetApp = filter?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (filter?.bucketId?.trim()) qs.set('bucketId', filter.bucketId.trim());
    if (filter?.category?.trim()) qs.set('category', filter.category.trim());
    if (filter?.status) qs.set('status', filter.status);
    if (filter?.search?.trim()) qs.set('search', filter.search.trim());
    if (filter?.limit !== undefined) qs.set('limit', String(filter.limit));
    return this.request<MediaAsset[]>(
      'GET',
      this.withQuery('/api/v1/assets', qs),
      undefined,
      requestOptions
    );
  }

  async getAsset(
    assetIdOrCode: string,
    requestOptions?: AegisRequestOptions
  ): Promise<MediaAsset> {
    return this.request<MediaAsset>(
      'GET',
      `/api/v1/assets/${encodeURIComponent(assetIdOrCode.trim())}`,
      undefined,
      requestOptions
    );
  }

  async deleteAsset(
    assetIdOrCode: string,
    requestOptions?: AegisRequestOptions
  ): Promise<{ deletedId: string; removedReplicas: number }> {
    return this.request<{ deletedId: string; removedReplicas: number }>(
      'DELETE',
      `/api/v1/assets/${encodeURIComponent(assetIdOrCode.trim())}`,
      undefined,
      requestOptions
    );
  }

  /**
   * Mode 1: Gateway Proxy Upload (`POST /api/v1/assets/upload`).
   * Accepts `bytes` (`Uint8Array | ArrayBuffer`), `contentBase64`, or `textContent`,
   * writes to the matched primary bucket, and automatically triggers multi-bucket replication.
   */
  async uploadAsset(
    input: GatewayUploadAssetRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<MediaAsset> {
    const resolvedApp = input.appId?.trim() || this.defaultQueryAppId();
    let contentBase64 = input.contentBase64;
    if (contentBase64 === undefined && input.bytes !== undefined) {
      contentBase64 = encodeBytesToBase64(toUint8Array(input.bytes));
    }
    if (contentBase64 === undefined && input.textContent === undefined) {
      throw new Error(
        'uploadAsset requires bytes, contentBase64, or textContent'
      );
    }

    return this.request<MediaAsset>(
      'POST',
      '/api/v1/assets/upload',
      {
        ...(resolvedApp ? { appId: resolvedApp } : {}),
        ...(input.code?.trim() ? { code: input.code.trim() } : {}),
        fileName: input.fileName,
        ...(input.mimeType ? { mimeType: input.mimeType } : {}),
        ...(input.category ? { category: input.category } : {}),
        ...(input.channel ? { channel: input.channel } : {}),
        ...(input.objectKey ? { objectKey: input.objectKey } : {}),
        ...(input.bucketId ? { bucketId: input.bucketId } : {}),
        ...(input.policyCode ? { policyCode: input.policyCode } : {}),
        ...(input.visibility ? { visibility: input.visibility } : {}),
        ...(contentBase64 !== undefined ? { contentBase64 } : {}),
        ...(input.textContent !== undefined
          ? { textContent: input.textContent }
          : {}),
        metadata: input.metadata ?? {}
      },
      requestOptions
    );
  }

  /**
   * Mode 2 (Step 1): Requests a short-lived presigned direct-upload credential bundle
   * (`POST /api/v1/assets/presign-upload`) enforcing Bucket × App ACL, MIME, prefix & quota limits.
   */
  async presignAssetUpload(
    input: PresignAssetUploadRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<PresignedAssetUpload> {
    const resolvedApp = input.appId?.trim() || this.defaultQueryAppId();
    return this.request<PresignedAssetUpload>(
      'POST',
      '/api/v1/assets/presign-upload',
      {
        ...(resolvedApp ? { appId: resolvedApp } : {}),
        ...(input.code?.trim() ? { code: input.code.trim() } : {}),
        fileName: input.fileName,
        ...(input.mimeType ? { mimeType: input.mimeType } : {}),
        sizeBytes: input.sizeBytes,
        ...(input.sha256 ? { sha256: input.sha256 } : {}),
        ...(input.category ? { category: input.category } : {}),
        ...(input.channel ? { channel: input.channel } : {}),
        ...(input.objectKey ? { objectKey: input.objectKey } : {}),
        ...(input.bucketId ? { bucketId: input.bucketId } : {}),
        ...(input.policyCode ? { policyCode: input.policyCode } : {}),
        ...(input.visibility ? { visibility: input.visibility } : {}),
        ...(input.expiresInSeconds !== undefined
          ? { expiresInSeconds: input.expiresInSeconds }
          : {}),
        metadata: input.metadata ?? {}
      },
      requestOptions
    );
  }

  /**
   * Mode 2 (Step 3): Confirms direct upload completion (`POST /api/v1/assets/:id/complete-upload`),
   * verifying object size/SHA-256 on the primary bucket and dispatching multi-bucket replication.
   */
  async completeAssetUpload(
    assetId: string,
    input?: CompleteAssetUploadRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<MediaAsset> {
    return this.request<MediaAsset>(
      'POST',
      `/api/v1/assets/${encodeURIComponent(assetId.trim())}/complete-upload`,
      input ?? {},
      requestOptions
    );
  }

  /**
   * Mode 2 (End-to-End One-Shot): Computes SHA-256, obtains a presigned PUT or multipart POST
   * credential bundle, streams zero-copy binary bytes directly to the target cloud bucket
   * with dedicated `uploadTimeoutMs` (default 120s), and finalizes `completeAssetUpload`.
   */
  async uploadAssetDirect(
    input: DirectUploadAssetRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<MediaAsset> {
    const bytes = toUint8Array(input.data);
    if (bytes.byteLength === 0) {
      throw new Error('uploadAssetDirect cannot upload empty 0-byte content');
    }
    const effectiveSignal = input.signal ?? requestOptions?.signal;
    if (effectiveSignal?.aborted) {
      throw effectiveSignal.reason instanceof Error
        ? effectiveSignal.reason
        : new Error('Direct asset upload aborted');
    }

    const sha256 =
      input.verifySha256 !== false ? await computeSha256Hex(bytes) : undefined;
    const mimeType = input.mimeType?.trim() || 'application/octet-stream';

    const presigned = await this.presignAssetUpload(
      {
        appId: input.appId,
        code: input.code,
        fileName: input.fileName,
        mimeType,
        sizeBytes: bytes.byteLength,
        sha256,
        category: input.category,
        channel: input.channel,
        objectKey: input.objectKey,
        bucketId: input.bucketId,
        policyCode: input.policyCode,
        visibility: input.visibility,
        expiresInSeconds: input.expiresInSeconds,
        metadata: input.metadata
      },
      { ...requestOptions, signal: effectiveSignal }
    );

    const uploadTimeoutMs = Math.max(
      500,
      input.uploadTimeoutMs ?? requestOptions?.timeoutMs ?? this.uploadTimeoutMs
    );
    const controller = new AbortController();
    let timedOut = false;

    const onExternalAbort = () => {
      controller.abort(effectiveSignal?.reason);
    };
    if (effectiveSignal) {
      effectiveSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, uploadTimeoutMs);

    let etag: string | undefined;
    try {
      const exactBuffer = toExactArrayBuffer(bytes);
      let body: BodyInit;
      let headers: Record<string, string>;

      if (
        presigned.uploadMethod === 'POST' &&
        presigned.uploadFormFields &&
        typeof FormData !== 'undefined' &&
        typeof Blob !== 'undefined'
      ) {
        const form = new FormData();
        for (const [k, v] of Object.entries(presigned.uploadFormFields)) {
          form.append(k, v);
        }
        form.append(
          'file',
          new Blob([exactBuffer], { type: mimeType }),
          input.fileName
        );
        body = form;
        headers = {};
        for (const [k, v] of Object.entries(presigned.uploadHeaders ?? {})) {
          if (k.toLowerCase() !== 'content-type') {
            headers[k] = v;
          }
        }
      } else {
        body = exactBuffer;
        headers = { ...(presigned.uploadHeaders ?? {}) };
      }

      const uploadResp = await this.fetchImpl(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers,
        body,
        signal: controller.signal
      });
      if (!uploadResp.ok) {
        const errText = await uploadResp.text().catch(() => '');
        throw new AegisApiError(
          uploadResp.status,
          'DIRECT_PUT_UPLOAD_FAILED',
          `Direct presigned ${presigned.uploadMethod} failed (${uploadResp.status}): ${truncateNonJsonErrorMessage(errText)}`
        );
      }
      etag = uploadResp.headers.get('etag') || undefined;
    } catch (err) {
      if (timedOut && !effectiveSignal?.aborted) {
        throw new AegisApiError(
          408,
          'REQUEST_TIMEOUT',
          `Direct asset upload timed out after ${uploadTimeoutMs}ms`
        );
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (effectiveSignal) {
        effectiveSignal.removeEventListener('abort', onExternalAbort);
      }
    }

    return this.completeAssetUpload(
      presigned.asset.id,
      {
        etag,
        sha256,
        sizeBytes: bytes.byteLength
      },
      { ...requestOptions, signal: effectiveSignal }
    );
  }

  /**
   * Triggers on-demand or forced multi-bucket replication (`POST /api/v1/assets/:id/sync`).
   */
  async syncAsset(
    assetIdOrCode: string,
    input?: TriggerAssetSyncRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<MediaAsset> {
    return this.request<MediaAsset>(
      'POST',
      `/api/v1/assets/${encodeURIComponent(assetIdOrCode.trim())}/sync`,
      input ?? {},
      requestOptions
    );
  }

  /**
   * Resolves ranked healthy multi-cloud replica links (`GET /api/v1/assets/:id/resolve`),
   * scored by server EWMA latency × geographic zone affinity × notification channel bonus.
   */
  async resolveAsset(
    assetIdOrCode: string,
    options?: ResolveAssetQueryOptions,
    requestOptions?: AegisRequestOptions
  ): Promise<ResolvedAssetAccess> {
    const qs = new URLSearchParams();
    const targetApp = this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (options?.zone) qs.set('zone', options.zone);
    if (options?.channel) qs.set('channel', options.channel);
    if (options?.strategy) qs.set('strategy', options.strategy);
    if (options?.expiresInSeconds !== undefined) {
      qs.set('expiresInSeconds', String(options.expiresInSeconds));
    }
    return this.request<ResolvedAssetAccess>(
      'GET',
      this.withQuery(
        `/api/v1/assets/${encodeURIComponent(assetIdOrCode.trim())}/resolve`,
        qs
      ),
      undefined,
      requestOptions
    );
  }

  /**
   * Clears the SDK's client-side bucket origin RTT cache.
   */
  clearAssetLatencyCache(): void {
    this.originLatencyCache.clear();
  }

  private setOriginLatencyCacheEntry(
    key: string,
    latencyMs: number,
    expiresAtMs: number,
    nowMs: number
  ): void {
    if (this.originLatencyCache.has(key)) {
      this.originLatencyCache.delete(key);
    } else if (this.originLatencyCache.size >= MAX_ORIGIN_LATENCY_CACHE_ENTRIES) {
      for (const [k, entry] of this.originLatencyCache.entries()) {
        if (entry.expiresAtMs <= nowMs) {
          this.originLatencyCache.delete(k);
        }
      }
      while (this.originLatencyCache.size >= MAX_ORIGIN_LATENCY_CACHE_ENTRIES) {
        const oldestKey = this.originLatencyCache.keys().next().value;
        if (oldestKey === undefined) break;
        this.originLatencyCache.delete(oldestKey);
      }
    }
    this.originLatencyCache.set(key, { latencyMs, expiresAtMs });
  }

  /**
   * Resolves the fastest downloadable URL for an asset by combining server-side
   * multi-bucket scoring with client-side concurrent `AbortController` racing
   * (`HEAD` for public URLs, `GET` + `Range: bytes=0-0` for SigV4/signed private URLs),
   * `OPEN` circuit filtering, and bounded TTL origin latency caching.
   */
  async resolveFastestAssetUrl(
    assetIdOrCode: string,
    options?: FastestAssetRaceOptions,
    requestOptions?: AegisRequestOptions
  ): Promise<FastestAssetRaceResult> {
    const access = await this.resolveAsset(
      assetIdOrCode,
      options,
      requestOptions
    );
    const allCandidates = access.candidates ?? [];
    const nonOpenCandidates = allCandidates.filter(
      (c) => c.circuitState !== 'OPEN'
    );
    const candidates =
      nonOpenCandidates.length > 0 ? nonOpenCandidates : allCandidates;
    const fallbackSelected =
      access.selected.circuitState === 'OPEN' && nonOpenCandidates.length > 0
        ? nonOpenCandidates[0]!
        : access.selected;

    if (options?.raceHead === false || candidates.length <= 1) {
      const chosen = candidates[0] ?? fallbackSelected;
      return {
        url: chosen.url,
        selectedCandidate: chosen,
        access,
        raced: false,
        fromLatencyCache: false,
        measuredLatencyMs: null
      };
    }

    const nowMs = this.nowProvider();
    const useCache = options?.useLatencyCache !== false;
    const cacheTtlMs = Math.max(1000, options?.cacheTtlMs ?? 60_000);
    const maxProbes = Math.max(
      2,
      Math.min(candidates.length, options?.maxConcurrentProbes ?? 4)
    );
    const pool = candidates.slice(0, maxProbes);

    if (useCache) {
      let allCached = true;
      let bestCand: AssetCandidateLink | null = null;
      let bestMs = Number.POSITIVE_INFINITY;

      for (const cand of pool) {
        const key = candidateCacheKey(cand);
        const entry = this.originLatencyCache.get(key);
        if (!entry || entry.expiresAtMs <= nowMs) {
          if (entry && entry.expiresAtMs <= nowMs) {
            this.originLatencyCache.delete(key);
          }
          allCached = false;
          break;
        }
        if (entry.latencyMs < bestMs) {
          bestMs = entry.latencyMs;
          bestCand = cand;
        }
      }

      if (allCached && bestCand) {
        return {
          url: bestCand.url,
          selectedCandidate: bestCand,
          access,
          raced: false,
          fromLatencyCache: true,
          measuredLatencyMs: bestMs
        };
      }
    }

    const probeTimeoutMs = Math.max(150, options?.probeTimeoutMs ?? 2000);
    const controllers = pool.map(() => new AbortController());
    const timer = setTimeout(() => {
      for (const c of controllers) c.abort();
    }, probeTimeoutMs);

    try {
      const winner = await Promise.any(
        pool.map(async (cand, idx) => {
          const startedAt = this.nowProvider();
          const signedGet = isSignedGetCandidate(cand);
          const resp = await this.fetchImpl(
            cand.url,
            signedGet
              ? {
                  method: 'GET',
                  headers: { Range: 'bytes=0-0' },
                  signal: controllers[idx]!.signal
                }
              : {
                  method: 'HEAD',
                  signal: controllers[idx]!.signal
                }
          );
          const isOk =
            resp.ok ||
            resp.status === 206 ||
            (resp.status >= 200 && resp.status < 400);
          if (!isOk) {
            try {
              void resp.body?.cancel?.();
            } catch {
              // ignore
            }
            throw new Error(`Probe HTTP ${resp.status}`);
          }

          const finishedAt = this.nowProvider();
          const rttMs = Math.max(1, finishedAt - startedAt);

          // Immediately cancel unread response body (for GET Range 0-0) and abort slower contenders
          if (signedGet) {
            try {
              void resp.body?.cancel?.();
            } catch {
              // ignore
            }
          }
          controllers.forEach((ctrl, otherIdx) => {
            if (otherIdx !== idx) ctrl.abort();
          });

          if (useCache) {
            const expiresAtMs = finishedAt + cacheTtlMs;
            const winnerKey = candidateCacheKey(cand);
            this.setOriginLatencyCacheEntry(
              winnerKey,
              rttMs,
              expiresAtMs,
              finishedAt
            );
            const penaltyMs = rttMs + 50;
            for (let otherIdx = 0; otherIdx < pool.length; otherIdx++) {
              if (otherIdx === idx) continue;
              const otherKey = candidateCacheKey(pool[otherIdx]!);
              if (otherKey === winnerKey) continue;
              const existing = this.originLatencyCache.get(otherKey);
              if (
                !existing ||
                existing.expiresAtMs <= finishedAt ||
                existing.latencyMs <= rttMs
              ) {
                this.setOriginLatencyCacheEntry(
                  otherKey,
                  Math.max(existing?.latencyMs ?? 0, penaltyMs),
                  expiresAtMs,
                  finishedAt
                );
              }
            }
          }

          return { cand, rttMs };
        })
      );

      return {
        url: winner.cand.url,
        selectedCandidate: winner.cand,
        access,
        raced: true,
        fromLatencyCache: false,
        measuredLatencyMs: winner.rttMs
      };
    } catch {
      return {
        url: fallbackSelected.url,
        selectedCandidate: fallbackSelected,
        access,
        raced: false,
        fromLatencyCache: false,
        measuredLatencyMs: null
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // ==========================================================================
  // 6. Multi-Provider CAPTCHA Widget Bootstrap, Verification & Web Crypto PoW
  // ==========================================================================

  /**
   * Fetches public CAPTCHA widget bootstrap metadata (`GET /api/v1/captcha/widget-config`)
   * for a given application and business scene (`siteKey`, `widgetScriptUrl`, `required`, `powChallenge`).
   */
  async getCaptchaWidgetConfig(
    params?: {
      appCode?: string;
      appId?: string;
      sceneCode?: string;
      zone?: StorageNetworkZone;
      providerCode?: string;
      riskSubjectKey?: string;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<CaptchaWidgetBootstrap> {
    const qs = new URLSearchParams();
    const appCode = params?.appCode?.trim() || this.appCode;
    const appId = params?.appId?.trim() || this.appId;
    if (appCode) qs.set('appCode', appCode);
    else if (appId) qs.set('appId', appId);
    if (params?.sceneCode?.trim()) qs.set('sceneCode', params.sceneCode.trim());
    if (params?.zone) qs.set('zone', params.zone);
    if (params?.providerCode?.trim()) {
      qs.set('providerCode', params.providerCode.trim());
    }
    if (params?.riskSubjectKey?.trim()) {
      qs.set('riskSubjectKey', params.riskSubjectKey.trim());
    }
    return this.request<CaptchaWidgetBootstrap>(
      'GET',
      this.withQuery('/api/v1/captcha/widget-config', qs),
      undefined,
      requestOptions
    );
  }

  /**
   * Requests a fresh self-hosted ALTCHA `SHA-256` Proof-of-Work challenge (`POST /api/v1/captcha/pow-challenge`).
   */
  async createCaptchaPowChallenge(
    params?: {
      appCode?: string;
      appId?: string;
      sceneCode?: string;
      providerCode?: string;
      maxNumber?: number;
      ttlSeconds?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<AltchaPowChallenge> {
    const resolvedAppCode =
      params?.appCode?.trim() ||
      params?.appId?.trim() ||
      this.appCode ||
      this.appId;
    return this.request<AltchaPowChallenge>(
      'POST',
      '/api/v1/captcha/pow-challenge',
      {
        ...(resolvedAppCode ? { appCode: resolvedAppCode } : {}),
        ...(params?.sceneCode?.trim()
          ? { sceneCode: params.sceneCode.trim() }
          : {}),
        ...(params?.providerCode?.trim()
          ? { providerCode: params.providerCode.trim() }
          : {}),
        ...(params?.maxNumber !== undefined
          ? { maxNumber: params.maxNumber }
          : {}),
        ...(params?.ttlSeconds !== undefined
          ? { ttlSeconds: params.ttlSeconds }
          : {})
      },
      requestOptions,
      { idempotent: true }
    );
  }

  /**
   * Verifies a frontend CAPTCHA response token (`POST /api/v1/captcha/verify`)
   * across Cloudflare Turnstile, hCaptcha, Google reCAPTCHA v3, GeeTest v4,
   * Aliyun Captcha 2.0, Tencent Captcha, or self-hosted ALTCHA PoW.
   */
  async verifyCaptcha(
    input: VerifyCaptchaRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<CaptchaVerifyResult> {
    const resolvedApp = input.appId?.trim() || this.defaultQueryAppId();
    return this.request<CaptchaVerifyResult>(
      'POST',
      '/api/v1/captcha/verify',
      {
        ...(resolvedApp ? { appId: resolvedApp } : {}),
        ...input
      },
      requestOptions
    );
  }

  /**
   * End-to-end self-hosted zero-external-network human/device verification:
   * dynamically discovers the tenant/scene's configured `altcha_pow` provider (never hardcoding `'altcha-pow-fallback'`),
   * solves the `SHA-256` PoW challenge via Web Crypto, and verifies on the server.
   */
  async solveAndVerifyPow(params?: {
    appCode?: string;
    appId?: string;
    sceneCode?: string;
    providerCode?: string;
    maxNumber?: number;
    issuePassToken?: boolean;
    useWorker?: boolean;
    signal?: AbortSignal;
  }): Promise<
    CaptchaVerifyResult & { solvedNumber: number; solveElapsedMs: number }
  > {
    const reqOpts: AegisRequestOptions | undefined = params?.signal
      ? { signal: params.signal }
      : undefined;

    let resolvedProviderCode = params?.providerCode?.trim() || undefined;
    let challenge: AltchaPowChallenge | undefined;

    if (!resolvedProviderCode) {
      try {
        const widgetCfg = await this.getCaptchaWidgetConfig(
          {
            appCode: params?.appCode,
            appId: params?.appId,
            sceneCode: params?.sceneCode
          },
          reqOpts
        );
        const allItems = [
          ...(widgetCfg.selected ? [widgetCfg.selected] : []),
          ...(widgetCfg.candidates ?? [])
        ];
        const powItem = allItems.find((item) => item.provider === 'altcha_pow');
        if (powItem) {
          resolvedProviderCode = powItem.providerCode?.trim() || undefined;
          if (powItem.powChallenge && params?.maxNumber === undefined) {
            challenge = powItem.powChallenge;
          }
        }
      } catch {
        // Gracefully proceed to createCaptchaPowChallenge when widget-config is unavailable
      }
    }

    if (!challenge) {
      challenge = await this.createCaptchaPowChallenge(
        {
          appCode: params?.appCode,
          appId: params?.appId,
          sceneCode: params?.sceneCode,
          providerCode: resolvedProviderCode,
          maxNumber: params?.maxNumber
        },
        reqOpts
      );
    }

    const solver = params?.useWorker
      ? solveAltchaPowInWorker
      : solveAltchaPowChallenge;
    const solved = await solver(challenge, {
      signal: params?.signal
    });

    const targetAppId = params?.appId?.trim() || params?.appCode?.trim();
    const verified = await this.verifyCaptcha(
      {
        ...(targetAppId ? { appId: targetAppId } : {}),
        sceneCode: params?.sceneCode?.trim() || 'default',
        ...(resolvedProviderCode ? { providerCode: resolvedProviderCode } : {}),
        token: solved.token,
        issuePassToken: params?.issuePassToken
      },
      reqOpts
    );

    return {
      ...verified,
      solvedNumber: solved.number,
      solveElapsedMs: solved.elapsedMs
    };
  }

  /**
   * Consumes a single-use signed `cpt1.*` CAPTCHA pass token (`POST /api/v1/captcha/pass-token/consume`).
   */
  async consumeCaptchaPassToken(
    input: ConsumeCaptchaPassTokenRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<CaptchaPassTokenConsumeResult> {
    const resolvedApp = input.appId?.trim() || this.defaultQueryAppId();
    return this.request<CaptchaPassTokenConsumeResult>(
      'POST',
      '/api/v1/captcha/pass-token/consume',
      {
        ...(resolvedApp ? { appId: resolvedApp } : {}),
        ...input
      },
      requestOptions
    );
  }

  /**
   * Queries tenant CAPTCHA verification audit logs (`GET /api/v1/captcha/logs`).
   */
  async listCaptchaLogs(
    filter?: {
      appId?: string;
      sceneCode?: string;
      decision?: CaptchaVerifyDecision;
      success?: boolean;
      limit?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<CaptchaVerificationLog[]> {
    const qs = new URLSearchParams();
    const targetApp = filter?.appId?.trim() || this.defaultQueryAppId();
    if (targetApp) qs.set('appId', targetApp);
    if (filter?.sceneCode?.trim()) qs.set('sceneCode', filter.sceneCode.trim());
    if (filter?.decision) qs.set('decision', filter.decision);
    if (filter?.success !== undefined) {
      qs.set('success', String(filter.success));
    }
    if (filter?.limit !== undefined) qs.set('limit', String(filter.limit));
    return this.request<CaptchaVerificationLog[]>(
      'GET',
      this.withQuery('/api/v1/captcha/logs', qs),
      undefined,
      requestOptions
    );
  }

  // ==========================================================================
  // 7. High-Risk Operation Step-Up Token Verification & Tenant Secret Rotation
  // ==========================================================================

  /**
   * Verifies (and optionally single-use consumes) an `X-Step-Up-Token` (`stp1.*`)
   * issued by the OIDC Identity Center (`POST /api/v1/oidc/step-up/verify-token`),
   * allowing downstream business apps to protect their own high-risk mutations.
   */
  async verifyStepUpToken(
    input: VerifyStepUpTokenRequest,
    requestOptions?: AegisRequestOptions
  ): Promise<VerifyStepUpTokenResult> {
    return this.request<VerifyStepUpTokenResult>(
      'POST',
      '/api/v1/oidc/step-up/verify-token',
      {
        stepUpToken: input.stepUpToken.trim(),
        ...(input.expectedUserId
          ? { expectedUserId: input.expectedUserId.trim() }
          : {}),
        ...(input.requiredAction
          ? { requiredAction: input.requiredAction.trim() }
          : {}),
        consumeSingleUse: Boolean(input.consumeSingleUse)
      },
      requestOptions
    );
  }

  /**
   * Rotates a tenant application's API Key and HMAC Signing Secret
   * (`POST /api/v1/apps/:id/rotate-secret`), forwarding `X-Step-Up-Token` (`stp1.*`).
   * Automatically forces OIDC Bearer auth when `accessToken` is configured (since `/rotate-secret`
   * requires OIDC user identity rather than tenant HMAC).
   * Throws `StepUpRequiredError` (HTTP 428) if Step-Up authentication is missing or expired.
   */
  async rotateAppSecret(
    options?: {
      appId?: string;
      stepUpToken?: string;
      signal?: AbortSignal;
      timeoutMs?: number;
    },
    requestOptions?: AegisRequestOptions
  ): Promise<RotatedTenantAppCredentials> {
    const targetApp =
      options?.appId?.trim() || this.appId || this.appCode || '';
    if (!targetApp) {
      throw new Error(
        'rotateAppSecret requires appId (in options or AegisClient constructor)'
      );
    }
    const mergedReqOptions: AegisRequestOptions = {
      ...requestOptions,
      ...(options?.signal ? { signal: options.signal } : {}),
      ...(options?.timeoutMs !== undefined
        ? { timeoutMs: options.timeoutMs }
        : {}),
      ...(options?.stepUpToken?.trim()
        ? { stepUpToken: options.stepUpToken.trim() }
        : {})
    };
    return this.request<RotatedTenantAppCredentials>(
      'POST',
      `/api/v1/apps/${encodeURIComponent(targetApp)}/rotate-secret`,
      {},
      mergedReqOptions,
      {
        forceAuthMode: this.accessToken ? 'oidc' : undefined
      }
    );
  }

  // ==========================================================================
  // Internal HTTP Transport, Singleflight Auth, Retry & Step-Up Resolution
  // ==========================================================================

  private normalizeSendItem(
    input: SendNotificationRequest,
    indexHint?: number
  ): Record<string, unknown> {
    const idem =
      input.idempotencyKey?.trim() ||
      generateIdempotencyKey(
        indexHint !== undefined ? `sdk_b${indexHint}` : 'sdk'
      );

    const resolvedApp = input.appId?.trim() || this.defaultQueryAppId();

    return {
      ...(resolvedApp ? { appId: resolvedApp } : {}),
      ...(input.batchCode !== undefined ? { batchCode: input.batchCode } : {}),
      idempotencyKey: idem,
      sceneCode: input.sceneCode,
      ...(input.priority ? { priority: input.priority } : {}),
      ...(input.sendAt !== undefined
        ? { sendAt: normalizeIsoTimestamp(input.sendAt) }
        : {}),
      recipient: input.recipient,
      variables: input.variables ?? {},
      ...(input.faultInjection ? { faultInjection: input.faultInjection } : {})
    };
  }

  private resolveEffectiveAuthMode(): 'hmac' | 'oidc' | 'bearer' | 'none' {
    if (this.authMode !== 'auto') {
      return this.authMode;
    }
    if (this.signingSecret && (this.appCode || this.appId)) {
      return 'hmac';
    }
    if (this.accessToken) {
      return 'oidc';
    }
    if (this.apiKey) {
      return 'bearer';
    }
    return 'none';
  }

  private defaultQueryAppId(): string | undefined {
    const mode = this.resolveEffectiveAuthMode();
    if (mode === 'none' || mode === 'oidc') {
      return this.appId || this.appCode;
    }
    return undefined;
  }

  private withQuery(path: string, qs: URLSearchParams): string {
    const str = qs.toString();
    return str ? `${path}?${str}` : path;
  }

  /**
   * Singleflight OIDC access token resolver: deduplicates concurrent `accessToken()`
   * invocations so parallel SDK calls never trigger an OAuth refresh storm.
   */
  private async resolveOidcAccessToken(): Promise<string> {
    if (!this.accessToken) {
      throw new Error(
        'OIDC authentication mode selected, but accessToken is not configured on AegisClient'
      );
    }
    if (typeof this.accessToken === 'string') {
      const clean = this.accessToken.trim();
      if (!clean) {
        throw new Error('OIDC accessToken is empty');
      }
      return clean;
    }
    if (this.inflightAccessToken) {
      return this.inflightAccessToken;
    }
    const pending = Promise.resolve(this.accessToken())
      .then((raw) => {
        const clean = (raw ?? '').trim();
        if (!clean) {
          throw new Error('OIDC accessToken provider returned an empty token');
        }
        return clean;
      })
      .finally(() => {
        if (this.inflightAccessToken === pending) {
          this.inflightAccessToken = null;
        }
      });
    this.inflightAccessToken = pending;
    return pending;
  }

  private attachConfiguredTenantHeaders(headers: Record<string, string>): void {
    if (this.appCode) {
      headers['X-App-Code'] = this.appCode;
    } else if (this.appId) {
      headers['X-App-Id'] = this.appId;
    }
  }

  private async buildAuthHeaders(
    method: string,
    pathAndQuery: string,
    rawBody: string,
    forceMode?: 'hmac' | 'oidc' | 'bearer' | 'none'
  ): Promise<Record<string, string>> {
    const mode = forceMode ?? this.resolveEffectiveAuthMode();
    if (mode === 'hmac') {
      const signed = await this.signRequestHeaders(method, pathAndQuery, rawBody);
      return { ...signed };
    }
    if (mode === 'oidc') {
      const resolvedToken = await this.resolveOidcAccessToken();
      const headers: Record<string, string> = {
        Authorization: `Bearer ${resolvedToken}`
      };
      this.attachConfiguredTenantHeaders(headers);
      return headers;
    }
    if (mode === 'bearer') {
      if (!this.apiKey) {
        throw new Error(
          'Bearer authentication mode selected, but apiKey is not configured on AegisClient'
        );
      }
      return {
        Authorization: `Bearer ${this.apiKey}`
      };
    }
    const noneHeaders: Record<string, string> = {};
    this.attachConfiguredTenantHeaders(noneHeaders);
    return noneHeaders;
  }

  private resolveSingleflightStepUp(
    challenge: OidcStepUpChallengePayload
  ): Promise<string | null | undefined> {
    if (!this.onStepUpRequired) {
      return Promise.resolve(undefined);
    }
    // Single-use tokens cannot be shared across distinct concurrent mutations
    if (challenge.singleUse) {
      return this.onStepUpRequired(challenge);
    }
    const actionKey = challenge.action || '__default__';
    const existing = this.inflightStepUpByAction.get(actionKey);
    if (existing) {
      return existing;
    }
    const pending = this.onStepUpRequired(challenge).finally(() => {
      if (this.inflightStepUpByAction.get(actionKey) === pending) {
        this.inflightStepUpByAction.delete(actionKey);
      }
    });
    this.inflightStepUpByAction.set(actionKey, pending);
    return pending;
  }

  private computeRetryDelayMs(
    attemptIndex: number,
    retryAfterHeader: string | null
  ): number {
    if (retryAfterHeader) {
      const sec = Number(retryAfterHeader.trim());
      if (Number.isFinite(sec) && sec > 0) {
        return Math.min(30_000, Math.round(sec * 1000));
      }
    }
    const exp = this.retryBaseDelayMs * Math.pow(2, attemptIndex);
    const jitter = 0.5 + Math.random() * 0.5;
    return Math.min(15_000, Math.max(15, Math.round(exp * jitter)));
  }

  private async request<T>(
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE',
    path: string,
    body?: unknown,
    requestOptions?: AegisRequestOptions,
    internalMeta?: {
      idempotent?: boolean;
      forceAuthMode?: 'hmac' | 'oidc' | 'bearer' | 'none';
      isStepUpRetry?: boolean;
    }
  ): Promise<T> {
    const hasBody = body !== undefined;
    const rawBody = hasBody ? JSON.stringify(body) : '';
    const effectiveTimeoutMs = Math.max(
      100,
      requestOptions?.timeoutMs ?? this.timeoutMs
    );
    const maxRetries = Math.max(
      0,
      Math.floor(requestOptions?.maxRetries ?? this.maxRetries)
    );
    const isIdempotent =
      Boolean(internalMeta?.idempotent) ||
      method === 'GET' ||
      method === 'PUT' ||
      method === 'DELETE';

    for (let attempt = 0; ; attempt++) {
      if (requestOptions?.signal?.aborted) {
        throw requestOptions.signal.reason instanceof Error
          ? requestOptions.signal.reason
          : new Error('Aegis API request aborted');
      }

      // Build auth headers fresh on every attempt so HMAC v2 generates a new X-Nonce on retry
      const authHeaders = await this.buildAuthHeaders(
        method,
        path,
        rawBody,
        internalMeta?.forceAuthMode
      );

      const headers: Record<string, string> = {
        Accept: 'application/json',
        ...this.defaultHeaders,
        ...authHeaders,
        ...(requestOptions?.headers ?? {})
      };
      if (requestOptions?.stepUpToken?.trim()) {
        headers[STEP_UP_TOKEN_HEADER] = requestOptions.stepUpToken.trim();
      }
      if (hasBody) {
        headers['Content-Type'] = 'application/json';
      }

      const controller = new AbortController();
      let timedOut = false;
      const onExternalAbort = () => {
        controller.abort(requestOptions?.signal?.reason);
      };
      if (requestOptions?.signal) {
        requestOptions.signal.addEventListener('abort', onExternalAbort, {
          once: true
        });
      }
      const timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
      }, effectiveTimeoutMs);

      try {
        const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
          method,
          headers,
          ...(this.credentialsMode ? { credentials: this.credentialsMode } : {}),
          ...(hasBody ? { body: rawBody } : {}),
          signal: controller.signal
        });

        if (resp.status === 204) {
          return undefined as T;
        }

        if (
          !resp.ok &&
          isIdempotent &&
          attempt < maxRetries &&
          RETRYABLE_HTTP_STATUSES.has(resp.status)
        ) {
          const delayMs = this.computeRetryDelayMs(
            attempt,
            resp.headers.get('retry-after')
          );
          try {
            void resp.body?.cancel?.();
          } catch {
            // ignore
          }
          await sleepWithAbort(delayMs, requestOptions?.signal);
          continue;
        }

        const text = await resp.text();
        let parsed: unknown = {};
        let isJsonBody = false;
        if (text) {
          try {
            parsed = JSON.parse(text);
            isJsonBody = true;
          } catch {
            const truncated = truncateNonJsonErrorMessage(text);
            parsed = { message: truncated };
          }
        }

        if (!resp.ok) {
          const errObj =
            parsed && typeof parsed === 'object'
              ? (parsed as Record<string, unknown>)
              : {};
          const errorCode = String(errObj.error || `HTTP_${resp.status}`);
          const rawMsg = errObj.message ?? errObj.error_description;
          const message = rawMsg
            ? isJsonBody
              ? String(rawMsg)
              : truncateNonJsonErrorMessage(String(rawMsg))
            : `Aegis API error (${resp.status})`;

          if (
            resp.status === 428 &&
            errObj.stepUp &&
            typeof errObj.stepUp === 'object'
          ) {
            const challenge = errObj.stepUp as OidcStepUpChallengePayload;
            if (
              this.onStepUpRequired &&
              !internalMeta?.isStepUpRetry &&
              !requestOptions?.stepUpToken
            ) {
              const resolvedStepUp =
                await this.resolveSingleflightStepUp(challenge);
              if (resolvedStepUp?.trim()) {
                return await this.request<T>(
                  method,
                  path,
                  body,
                  {
                    ...requestOptions,
                    stepUpToken: resolvedStepUp.trim()
                  },
                  {
                    ...internalMeta,
                    isStepUpRetry: true
                  }
                );
              }
            }
            throw new StepUpRequiredError(
              errorCode,
              message,
              challenge,
              parsed,
              resp.headers.get('www-authenticate') || undefined
            );
          }
          throw new AegisApiError(resp.status, errorCode, message, parsed);
        }

        return parsed as T;
      } catch (err) {
        if (timedOut && !requestOptions?.signal?.aborted) {
          const timeoutErr = new AegisApiError(
            408,
            'REQUEST_TIMEOUT',
            `Aegis API request (${method} ${path}) timed out after ${effectiveTimeoutMs}ms`
          );
          if (isIdempotent && attempt < maxRetries) {
            await sleepWithAbort(
              this.computeRetryDelayMs(attempt, null),
              requestOptions?.signal
            );
            continue;
          }
          throw timeoutErr;
        }
        if (
          isIdempotent &&
          attempt < maxRetries &&
          !(err instanceof AegisApiError) &&
          !requestOptions?.signal?.aborted
        ) {
          await sleepWithAbort(
            this.computeRetryDelayMs(attempt, null),
            requestOptions?.signal
          );
          continue;
        }
        throw err;
      } finally {
        clearTimeout(timer);
        if (requestOptions?.signal) {
          requestOptions.signal.removeEventListener('abort', onExternalAbort);
        }
      }
    }
  }
}

/** Backward-compatible alias for `AegisClient` */
export { AegisClient as NotifyClient };

export function createAegisClient(options: AegisClientOptions): AegisClient {
  return new AegisClient(options);
}

/** Backward-compatible alias for `createAegisClient` */
export const createNotifyClient = createAegisClient;
