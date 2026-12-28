import {
  AegisApiError,
  AegisClient,
  InAppSubscriptionClient,
  NotifyApiError,
  NotifyClient,
  OidcProtocolError,
  STEP_UP_TOKEN_HEADER,
  StepUpRequiredError,
  TENANT_HMAC_NONCE_REGEX,
  buildHmacAuthHeaders,
  buildOidcAuthorizeUrl,
  buildTenantHmacCanonicalPayload,
  computeHmacSha256Hex,
  computeSha256Hex,
  createAegisClient,
  createNotifyClient,
  createOidcJwtVerifier,
  createVirtualPasskeyAuthenticator,
  decodeBase64Url,
  encodeBase64Url,
  endOidcSession,
  exchangeOidcAuthorizationCode,
  exchangeOidcOtpToken,
  exchangeOidcPasskeyToken,
  fetchOidcClientCredentialsToken,
  generateHmacNonce,
  generatePkcePair,
  generateWebCryptoTotpCode,
  inspectOidcDeviceCode,
  introspectOidcToken,
  listOidcCountries,
  pollOidcDeviceToken,
  requestOidcPasskeyAuthenticationOptions,
  requestOidcPasskeyRegistrationOptions,
  sendOidcVerificationCode,
  signHmacSha256Payload,
  signTenantHmacRequest,
  solveAltchaPowChallenge,
  solveAltchaPowInWorker,
  startOidcDeviceAuthorization,
  timingSafeEqualString,
  toWebSocketUrl,
  verifyOidcDeviceCode,
  verifyOidcPasskeyAuthentication,
  verifyOidcPasskeyRegistration,
  verifyOidcStepUpOtp,
  verifyOidcStepUpPasskey,
  verifyWebhookCallbackSignature,
  type AltchaPowChallenge,
  type InAppMessage,
  type OidcJwk,
  type WebSocketLike
} from '../index.js';

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function assertEqual<T>(actual: T, expected: T, label: string): void {
  if (actual !== expected) {
    throw new Error(
      `Assertion failed [${label}]: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`
    );
  }
}

async function assertRejects(
  fn: () => Promise<unknown>,
  label: string,
  expectedSubstring?: string
): Promise<Error> {
  let caught: unknown;
  try {
    await fn();
  } catch (err) {
    caught = err;
  }
  assert(caught !== undefined, `Expected rejection [${label}]`);
  const errObj = caught instanceof Error ? caught : new Error(String(caught));
  if (expectedSubstring) {
    assert(
      errObj.message.includes(expectedSubstring),
      `Expected error [${label}] "${errObj.message}" to include "${expectedSubstring}"`
    );
  }
  return errObj;
}

class MockSocket implements WebSocketLike {
  static instances: MockSocket[] = [];

  readonly url: string;
  readyState = 0; // CONNECTING
  onopen: ((ev: unknown) => unknown) | null = null;
  onmessage: ((ev: { data: unknown }) => unknown) | null = null;
  onerror: ((ev: unknown) => unknown) | null = null;
  onclose: ((ev: { code?: number; reason?: string }) => unknown) | null = null;
  readonly sentFrames: string[] = [];

  constructor(url: string) {
    this.url = url;
    MockSocket.instances.push(this);
  }

  send(data: string): void {
    this.sentFrames.push(data);
  }

  close(code = 1000, reason = ''): void {
    this.readyState = 3; // CLOSED
    this.onclose?.({ code, reason });
  }

  simulateServerOpenAndWelcome(
    clientId: string,
    userId: string,
    appId: string
  ): void {
    this.readyState = 1; // OPEN
    this.onopen?.({});
    this.simulateServerJson({
      type: 'connected',
      clientId,
      userId,
      appId,
      timestamp: new Date().toISOString()
    });
  }

  simulateServerJson(payload: Record<string, unknown>): void {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }
}

async function testDualEsmAndCjsSubpathExports(): Promise<void> {
  const dynamicImport = new Function(
    'specifier',
    'return import(specifier)'
  ) as (specifier: string) => Promise<Record<string, unknown>>;

  const nodeModule = (await dynamicImport('node:module')) as {
    createRequire: (filenameOrUrl: string) => {
      (id: string): Record<string, unknown>;
      resolve: (id: string) => string;
    };
  };
  const cjsRequire = nodeModule.createRequire(import.meta.url);

  const subpaths: Array<{
    specifier: string;
    expectedFnKeys: string[];
    expectedEsmSuffix: string;
    expectedCjsSuffix: string;
  }> = [
    {
      specifier: '@sliiu/aegis-sdk',
      expectedFnKeys: [
        'createAegisClient',
        'createOidcJwtVerifier',
        'solveAltchaPowChallenge',
        'InAppSubscriptionClient',
        'signTenantHmacRequest'
      ],
      expectedEsmSuffix: '/dist/esm/index.js',
      expectedCjsSuffix: '/dist/cjs/index.js'
    },
    {
      specifier: '@sliiu/aegis-sdk/client',
      expectedFnKeys: ['AegisClient', 'createAegisClient', 'AegisApiError'],
      expectedEsmSuffix: '/dist/esm/client.js',
      expectedCjsSuffix: '/dist/cjs/client.js'
    },
    {
      specifier: '@sliiu/aegis-sdk/oidc',
      expectedFnKeys: [
        'createOidcJwtVerifier',
        'generatePkcePair',
        'generateWebCryptoTotpCode',
        'listOidcCountries',
        'introspectOidcToken'
      ],
      expectedEsmSuffix: '/dist/esm/oidc.js',
      expectedCjsSuffix: '/dist/cjs/oidc.js'
    },
    {
      specifier: '@sliiu/aegis-sdk/captcha',
      expectedFnKeys: ['solveAltchaPowChallenge', 'solveAltchaPowInWorker'],
      expectedEsmSuffix: '/dist/esm/captcha.js',
      expectedCjsSuffix: '/dist/cjs/captcha.js'
    },
    {
      specifier: '@sliiu/aegis-sdk/ws',
      expectedFnKeys: ['InAppSubscriptionClient', 'toWebSocketUrl'],
      expectedEsmSuffix: '/dist/esm/ws-client.js',
      expectedCjsSuffix: '/dist/cjs/ws-client.js'
    },
    {
      specifier: '@sliiu/aegis-sdk/hmac',
      expectedFnKeys: [
        'buildHmacAuthHeaders',
        'signTenantHmacRequest',
        'verifyWebhookCallbackSignature'
      ],
      expectedEsmSuffix: '/dist/esm/hmac.js',
      expectedCjsSuffix: '/dist/cjs/hmac.js'
    },
    {
      specifier: '@sliiu/aegis-sdk/types',
      expectedFnKeys: [],
      expectedEsmSuffix: '/dist/esm/types.js',
      expectedCjsSuffix: '/dist/cjs/types.js'
    }
  ];

  for (const sub of subpaths) {
    const esmMod = await dynamicImport(sub.specifier);
    const cjsResolvedPath = cjsRequire
      .resolve(sub.specifier)
      .replace(/\\/g, '/');
    assert(
      cjsResolvedPath.endsWith(sub.expectedCjsSuffix),
      `CJS resolve(${sub.specifier}) -> ${cjsResolvedPath} ends with ${sub.expectedCjsSuffix}`
    );
    const cjsMod = cjsRequire(sub.specifier);

    for (const fnKey of sub.expectedFnKeys) {
      assertEqual(
        typeof esmMod[fnKey],
        'function',
        `ESM ${sub.specifier} exports function ${fnKey}`
      );
      assertEqual(
        typeof cjsMod[fnKey],
        'function',
        `CJS ${sub.specifier} exports function ${fnKey}`
      );
    }
  }
}

async function testTenantHmacV2AndCallbackVerification(): Promise<void> {
  const secret = 'nsec_unit_test_secret_2026';
  const rawBody =
    '{"sceneCode":"otp_security_code","recipient":{"phone":"+8613800138000"}}';
  const ts = 1766550000000;
  const fixedNonce = '0123456789abcdef0123456789abcdef';

  const generatedNonce = generateHmacNonce();
  assert(
    TENANT_HMAC_NONCE_REGEX.test(generatedNonce),
    'generateHmacNonce produces CSPRNG nonce matching server regex'
  );
  assertEqual(generatedNonce.length, 32, '16-byte CSPRNG nonce is 32 hex chars');

  // Outbound status callback signing stays `${timestamp}.${rawBody}`
  const cbSig1 = await signHmacSha256Payload(secret, ts, rawBody);
  const cbSig2 = await computeHmacSha256Hex(secret, `${ts}.${rawBody}`);
  assertEqual(
    cbSig1,
    cbSig2,
    'signHmacSha256Payload matches computeHmacSha256Hex'
  );
  assertEqual(cbSig1.length, 64, 'SHA-256 hex digest length is 64');
  assert(
    timingSafeEqualString(cbSig1, cbSig2),
    'timingSafeEqualString matches equal digests'
  );
  assert(
    !timingSafeEqualString(cbSig1, '0'.repeat(64)),
    'timingSafeEqualString rejects unequal'
  );

  // Inbound Tenant HMAC v2 canonical signing
  const canonical = buildTenantHmacCanonicalPayload({
    method: 'post',
    pathAndQuery: '/api/v1/notifications/send?dryRun=false',
    appIdentifier: 'sliiu-cast',
    timestamp: ts,
    nonce: fixedNonce,
    rawBody
  });
  assertEqual(
    canonical,
    `POST\n/api/v1/notifications/send?dryRun=false\nsliiu-cast\n${ts}\n${fixedNonce}\n${rawBody}`,
    'Tenant HMAC v2 canonical payload format'
  );

  const v2Sig = await signTenantHmacRequest({
    signingSecret: secret,
    method: 'POST',
    pathAndQuery: '/api/v1/notifications/send?dryRun=false',
    appIdentifier: 'sliiu-cast',
    timestamp: ts,
    nonce: fixedNonce,
    rawBody
  });
  assertEqual(
    v2Sig,
    await computeHmacSha256Hex(secret, canonical),
    'signTenantHmacRequest matches canonical HMAC-SHA256'
  );

  const headers = await buildHmacAuthHeaders({
    appIdentifier: 'sliiu-cast',
    signingSecret: secret,
    method: 'POST',
    pathAndQuery: '/api/v1/notifications/send?dryRun=false',
    rawBody,
    timestampMs: ts,
    nonce: fixedNonce
  });
  assertEqual(headers['X-App-Code'], 'sliiu-cast', 'X-App-Code header');
  assertEqual(headers['X-Timestamp'], String(ts), 'X-Timestamp header');
  assertEqual(headers['X-Nonce'], fixedNonce, 'X-Nonce header');
  assertEqual(headers['X-Signature'], v2Sig, 'X-Signature v2 header');

  await assertRejects(
    () =>
      buildHmacAuthHeaders({
        appIdentifier: 'sliiu-cast',
        signingSecret: secret,
        method: 'POST',
        pathAndQuery: '/api/v1/notifications/send',
        nonce: 'short'
      }),
    'rejects short <16-char nonce'
  );

  // Verify incoming tenant webhook status callback via crypto.subtle.verify
  const validCb = await verifyWebhookCallbackSignature({
    signingSecret: secret,
    rawBody,
    headers: {
      'X-Notify-Callback-Id': 'wcb_test_01',
      'X-Notify-Event': 'notification.delivered',
      'X-Notify-Attempt': '2',
      'X-Notify-Replay-Count': '   ', // Empty/whitespace header must NOT become 0 or NaN!
      'X-Notify-Timestamp': String(ts),
      'X-Notify-Signature': cbSig1
    },
    nowMs: ts + 30_000
  });
  assert(validCb.valid, 'valid callback signature passes');
  assertEqual(validCb.callbackId, 'wcb_test_01', 'parsed callbackId');
  assertEqual(validCb.eventType, 'notification.delivered', 'parsed eventType');
  assertEqual(validCb.attempt, 2, 'parsed attempt');
  assertEqual(
    validCb.replayCount,
    undefined,
    'whitespace X-Notify-Replay-Count safely ignored instead of 0/NaN'
  );

  const nanAttemptCb = await verifyWebhookCallbackSignature({
    signingSecret: secret,
    rawBody,
    headers: {
      'X-Notify-Attempt': 'not-a-number',
      'X-Notify-Timestamp': String(ts),
      'X-Notify-Signature': cbSig1
    },
    nowMs: ts + 1000
  });
  assert(nanAttemptCb.valid, 'NaN attempt header still verifies signature');
  assertEqual(nanAttemptCb.attempt, undefined, 'NaN attempt header becomes undefined');

  const tamperedCb = await verifyWebhookCallbackSignature({
    signingSecret: secret,
    rawBody: '{"tampered":true}',
    headers: {
      'x-notify-timestamp': String(ts),
      'x-notify-signature': cbSig1
    },
    nowMs: ts + 1000
  });
  assert(!tamperedCb.valid, 'tampered body rejected');
  assertEqual(tamperedCb.reason, 'SIGNATURE_MISMATCH', 'tampered reason');

  const expiredCb = await verifyWebhookCallbackSignature({
    signingSecret: secret,
    rawBody,
    headers: {
      'x-notify-timestamp': String(ts),
      'x-notify-signature': cbSig1
    },
    nowMs: ts + 10 * 60 * 1000
  });
  assert(!expiredCb.valid, 'expired callback rejected');
  assertEqual(expiredCb.reason, 'TIMESTAMP_EXPIRED', 'expired reason');

  // Exercise bounded CryptoKey cache eviction (>16 distinct secrets)
  for (let i = 0; i < 20; i++) {
    const digest = await computeHmacSha256Hex(`secret_lru_${i}`, 'ping');
    assertEqual(digest.length, 64, `LRU cached HMAC key #${i}`);
  }
}

async function testClientSendBatchAutoChunkAndTransportErgonomics(): Promise<void> {
  const httpScheme = ['http', '://'].join('');
  const capturedCalls: Array<{
    url: string;
    pathAndQuery: string;
    method: string;
    headers: Record<string, string>;
    rawBody: string;
  }> = [];

  const fixedNow = 1766551234567;
  const secret = 'nsec_client_auto_hmac_2026';

  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : String(input);
    const parsedUrl = new URL(url);
    const pathAndQuery = `${parsedUrl.pathname}${parsedUrl.search}`;
    const method = init?.method || 'GET';
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const rawBody = typeof init?.body === 'string' ? init.body : '';
    capturedCalls.push({ url, pathAndQuery, method, headers, rawBody });

    if (url.endsWith('/api/v1/notifications/send')) {
      return new Response(
        JSON.stringify({
          orderId: 'ord_single_01',
          idempotentReused: false,
          status: 'QUEUED',
          priority: 'P0',
          routingMode: 'WATERFALL',
          queuedAt: new Date(fixedNow).toISOString()
        }),
        { status: 202 }
      );
    }

    if (url.endsWith('/api/v1/notifications/batch')) {
      const bodyObj = JSON.parse(rawBody) as {
        batchCode?: string;
        items: Array<{ idempotencyKey: string }>;
      };
      const assignedBatch = bodyObj.batchCode || 'bat_auto_generated_01';
      return new Response(
        JSON.stringify({
          batchCode: assignedBatch,
          accepted: bodyObj.items.length,
          results: bodyObj.items.map((_, i) => ({
            orderId: `ord_batch_${i + 1}`,
            batchCode: assignedBatch,
            idempotentReused: false,
            status: 'QUEUED',
            priority: 'P1',
            routingMode: 'WATERFALL',
            queuedAt: new Date(fixedNow).toISOString()
          }))
        }),
        { status: 202 }
      );
    }

    if (url.includes('/api/v1/inbox?')) {
      return new Response(
        JSON.stringify({
          userId: 'user_pax',
          unreadCount: 2,
          totalCount: 5,
          onlineConnections: 1,
          messages: [
            {
              id: 'iam_unread_1',
              orderId: 'ord_1',
              appId: 'app_1',
              userId: 'user_pax',
              sceneCode: 'smart_user_reach_4stage',
              priority: 'P1',
              title: '未读消息 #1',
              body: 'SDK 拉取未读账本测试',
              variables: {},
              status: 'UNREAD',
              wsDelivered: true,
              createdAt: new Date(fixedNow).toISOString()
            }
          ]
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/notifications/ord_html_502')) {
      return new Response(`<html><body>502 Bad Gateway ${'X'.repeat(800)}</body></html>`, {
        status: 502
      });
    }

    if (url.endsWith('/api/v1/notifications/ord_slow_timeout')) {
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, 600);
        init?.signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(t);
            reject(new Error('Aborted'));
          },
          { once: true }
        );
      });
      return new Response('{}', { status: 200 });
    }

    if (url.endsWith('/api/v1/notifications/ord_missing')) {
      return new Response(
        JSON.stringify({
          error: 'ORDER_NOT_FOUND',
          message: '未找到通知单: ord_missing'
        }),
        { status: 404 }
      );
    }

    return new Response(JSON.stringify({ markedCount: 2 }), { status: 200 });
  };

  assert(
    AegisClient === NotifyClient,
    'NotifyClient backward-compatible alias equals AegisClient'
  );
  assert(
    createAegisClient === createNotifyClient,
    'createNotifyClient backward-compatible alias equals createAegisClient'
  );
  assert(
    AegisApiError === NotifyApiError,
    'NotifyApiError backward-compatible alias equals AegisApiError'
  );

  const client: AegisClient = createAegisClient({
    baseUrl: `${httpScheme}127.0.0.1:3080/`,
    appCode: 'sliiu-cast',
    signingSecret: secret,
    fetch: mockFetch,
    now: () => fixedNow
  });

  // 1. Single send with auto-generated idempotencyKey & Tenant HMAC-SHA256 v2 headers
  const singleRes = await client.send({
    sceneCode: 'otp_security_code',
    priority: 'P0',
    recipient: { phone: '+8613800138000' },
    variables: { code: '886644' }
  });
  assertEqual(singleRes.orderId, 'ord_single_01', 'single send orderId');

  const firstCall = capturedCalls[0]!;
  assert(
    TENANT_HMAC_NONCE_REGEX.test(firstCall.headers['X-Nonce'] || ''),
    'auto HMAC v2 attaches valid X-Nonce'
  );
  const expectedFirstSig = await signTenantHmacRequest({
    signingSecret: secret,
    method: 'POST',
    pathAndQuery: '/api/v1/notifications/send',
    appIdentifier: 'sliiu-cast',
    timestamp: fixedNow,
    nonce: firstCall.headers['X-Nonce']!,
    rawBody: firstCall.rawBody
  });
  assertEqual(
    firstCall.headers['X-App-Code'],
    'sliiu-cast',
    'auto HMAC X-App-Code'
  );
  assertEqual(
    firstCall.headers['X-Timestamp'],
    String(fixedNow),
    'auto HMAC X-Timestamp'
  );
  assertEqual(
    firstCall.headers['X-Signature'],
    expectedFirstSig,
    'auto HMAC v2 X-Signature'
  );

  // 2. Batch send with 135 items (> 100 ceiling) -> auto-chunks into 100 + 35 with distinct nonces!
  const items135 = Array.from({ length: 135 }, (_, idx) => ({
    sceneCode: 'smart_user_reach_4stage',
    recipient: { userId: `u_${idx + 1}` },
    variables: { title: `Batch #${idx + 1}` }
  }));
  const batchRes = await client.sendBatch(items135);
  assertEqual(batchRes.accepted, 135, 'auto-chunked batch total accepted');
  assertEqual(
    batchRes.batchCode,
    'bat_auto_generated_01',
    'unified batchCode across chunks'
  );
  assert(
    capturedCalls[1]!.headers['X-Nonce'] !==
      capturedCalls[2]!.headers['X-Nonce'],
    'Each HTTP request generates a fresh unique X-Nonce'
  );

  // 3. Unread ledger pull signs bodyless GET request including exact path + query string!
  const unread = await client.pullUnreadLedger('user_pax', { limit: 20 });
  assertEqual(unread.unreadCount, 2, 'unreadCount from ledger');
  const getCall = capturedCalls[3]!;
  assertEqual(
    getCall.headers['X-Signature'],
    await signTenantHmacRequest({
      signingSecret: secret,
      method: 'GET',
      pathAndQuery: getCall.pathAndQuery,
      appIdentifier: 'sliiu-cast',
      timestamp: fixedNow,
      nonce: getCall.headers['X-Nonce']!,
      rawBody: ''
    }),
    'GET request HMAC v2 binds exact pathAndQuery'
  );

  // 4. Non-JSON 502 HTML error body truncated to <= 300 chars
  let html502Err: AegisApiError | null = null;
  try {
    await client.getOrder('ord_html_502');
  } catch (err) {
    if (err instanceof AegisApiError) html502Err = err;
  }
  assert(html502Err !== null, 'throws AegisApiError on 502 HTML');
  assertEqual(html502Err.statusCode, 502, '502 statusCode');
  assert(
    html502Err.message.length <= 300,
    `502 HTML body truncated to <= 300 chars (got ${html502Err.message.length})`
  );

  // 5. Request timeout maps to AegisApiError(408, 'REQUEST_TIMEOUT', ...)
  let timeoutErr: AegisApiError | null = null;
  try {
    await client.getOrder('ord_slow_timeout', { timeoutMs: 110 });
  } catch (err) {
    if (err instanceof AegisApiError) timeoutErr = err;
  }
  assert(timeoutErr !== null, 'throws AegisApiError on timeout');
  assertEqual(timeoutErr.statusCode, 408, 'timeout statusCode is 408');
  assertEqual(
    timeoutErr.errorCode,
    'REQUEST_TIMEOUT',
    'timeout errorCode is REQUEST_TIMEOUT'
  );

  // 6. Singleflight OIDC accessToken() deduplication + X-App-Code propagation + idempotent retry + updateCredentials
  let tokenProviderCalls = 0;
  let transient503Count = 0;
  const oidcHeadersSeen: Array<Record<string, string>> = [];

  const retryClient = createAegisClient({
    baseUrl: `${httpScheme}127.0.0.1:3080`,
    appCode: 'sliiu-cast',
    maxRetries: 2,
    retryBaseDelayMs: 20,
    accessToken: async () => {
      tokenProviderCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return `jwt_singleflight_${tokenProviderCalls}`;
    },
    fetch: async (_input, init) => {
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      oidcHeadersSeen.push(hdrs);
      if (transient503Count < 1) {
        transient503Count += 1;
        return new Response('Service Unavailable', { status: 503 });
      }
      return new Response(
        JSON.stringify({
          id: 'ord_ok',
          appId: 'sliiu-cast',
          idempotencyKey: 'k1',
          sceneCode: 's1',
          priority: 'P1',
          routingMode: 'WATERFALL',
          status: 'DELIVERED',
          recipient: { userId: 'u1' },
          variables: {},
          currentStepIndex: 0,
          totalSteps: 1,
          failoverTriggered: false,
          fallbackTriggered: false,
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }),
        { status: 200 }
      );
    }
  });

  const [p1, p2, p3] = await Promise.all([
    retryClient.getOrder('ord_ok'),
    retryClient.getOrder('ord_ok'),
    retryClient.getOrder('ord_ok')
  ]);
  assertEqual(p1.id, 'ord_ok', 'parallel call #1 succeeded after 503 retry');
  assertEqual(p2.id, 'ord_ok', 'parallel call #2 succeeded');
  assertEqual(p3.id, 'ord_ok', 'parallel call #3 succeeded');
  assertEqual(
    tokenProviderCalls,
    2,
    '3 concurrent initial requests coalesced into 1 accessToken() call + 1 call on subsequent 503 retry (instead of 4)'
  );
  // Pure concurrent burst with no retries -> strictly 1 singleflight accessToken() call!
  await Promise.all([
    retryClient.getOrder('ord_ok'),
    retryClient.getOrder('ord_ok'),
    retryClient.getOrder('ord_ok'),
    retryClient.getOrder('ord_ok')
  ]);
  assertEqual(
    tokenProviderCalls,
    3,
    '4 concurrent 200-OK requests singleflight-deduplicated accessToken() to 1 call'
  );
  assertEqual(
    oidcHeadersSeen[0]?.['X-App-Code'],
    'sliiu-cast',
    'OIDC mode propagates X-App-Code header (P0-2)'
  );

  retryClient.updateCredentials({
    appCode: 'sliiu-pay',
    accessToken: 'jwt_updated_static'
  });
  await retryClient.getOrder('ord_ok');
  const lastHdr = oidcHeadersSeen[oidcHeadersSeen.length - 1]!;
  assertEqual(
    lastHdr['X-App-Code'],
    'sliiu-pay',
    'updateCredentials updates X-App-Code in place'
  );
  assertEqual(
    lastHdr.Authorization,
    'Bearer jwt_updated_static',
    'updateCredentials updates Authorization Bearer token in place'
  );
}

async function testWebSocketDynamicAuthPongTimeoutOfflineAckAndBlob(): Promise<void> {
  MockSocket.instances = [];
  const httpsScheme = ['https', '://'].join('');
  const wssScheme = ['wss', '://'].join('');

  // 1. Cookie mode (neither apiKey nor accessToken configured): omits ?apiKey= cleanly!
  const cookieClient = createAegisClient({
    baseUrl: `${httpsScheme}notify.sliiu.local`,
    appCode: 'sliiu-cast',
    authMode: 'none',
    fetch: async () => new Response('{}', { status: 200 }),
    WebSocket: MockSocket
  });
  const cookieSub = cookieClient.subscribeInApp({
    userId: 'user_cookie',
    autoConnect: false,
    autoReconnect: false
  });
  const cookieConn = cookieSub.connect();
  await new Promise((r) => setTimeout(r, 5));
  const cookieSock = MockSocket.instances[0]!;
  assertEqual(
    cookieSock.url,
    `${wssScheme}notify.sliiu.local/ws/in-app?userId=user_cookie&appId=sliiu-cast`,
    'Cookie WS mode connects cleanly without ?apiKey='
  );
  cookieSock.simulateServerOpenAndWelcome(
    'ws_cookie_1',
    'user_cookie',
    'sliiu-cast'
  );
  await cookieConn;
  cookieSub.dispose();

  // 2. Dynamic OIDC token refresh across initial connect + reconnect, offline sendReadAck queue,
  //    Blob frame decoding, listener fault isolation, and pong timeout dead-socket detection!
  MockSocket.instances = [];
  let tokenVersion = 0;
  const oidcClient = createAegisClient({
    baseUrl: `${httpsScheme}notify.sliiu.local`,
    appCode: 'sliiu-cast',
    accessToken: async () => {
      tokenVersion += 1;
      return `oidc_ws_jwt_v${tokenVersion}`;
    },
    fetch: async () =>
      new Response(
        JSON.stringify({
          userId: 'user_pax',
          unreadCount: 1,
          totalCount: 1,
          onlineConnections: 1,
          messages: []
        }),
        { status: 200 }
      ),
    WebSocket: MockSocket
  });

  const receivedMessages: InAppMessage[] = [];
  const capturedErrors: unknown[] = [];

  const sub = oidcClient.subscribeInApp({
    userId: 'user_pax',
    autoConnect: false,
    reconnectBaseDelayMs: 30,
    heartbeatIntervalMs: 0,
    heartbeatTimeoutMs: 45,
    onNotification: (msg) => {
      receivedMessages.push(msg);
    },
    onError: (err) => {
      capturedErrors.push(err);
    }
  });

  // Register a throwing listener BEFORE another listener to verify try/catch fault isolation
  let secondListenerCalled = false;
  sub.onNotification(() => {
    throw new Error('Consumer listener bug');
  });
  sub.onNotification(() => {
    secondListenerCalled = true;
  });

  // Queue an offline read ACK BEFORE connecting
  assertEqual(
    sub.sendReadAck('iam_queued_offline_1'),
    false,
    'Offline sendReadAck returns false while queueing'
  );
  assertEqual(sub.pendingReadAckCount, 1, '1 offline ACK queued');

  // Concurrent connect() calls share the exact same inflight handshake promise
  const pConn1 = sub.connect();
  const pConn2 = sub.connect();
  assert(pConn1 === pConn2, 'Concurrent connect() calls share inflightConnect');

  await new Promise((r) => setTimeout(r, 5));
  assertEqual(MockSocket.instances.length, 1, 'Single socket created');
  const sock1 = MockSocket.instances[0]!;
  assert(
    sock1.url.includes('apiKey=oidc_ws_jwt_v1'),
    'Initial WS connect resolved fresh OIDC token v1'
  );

  sock1.simulateServerOpenAndWelcome('ws_c1', 'user_pax', 'sliiu-cast');
  await pConn1;
  assertEqual(
    sub.pendingReadAckCount,
    0,
    'Queued offline read ACK flushed automatically upon connected welcome'
  );
  assertEqual(
    sock1.sentFrames[0],
    '{"type":"read","messageId":"iam_queued_offline_1"}',
    'Flushed read ACK wire frame'
  );

  // Deliver a browser Blob frame!
  const blobPayload = new Blob([
    JSON.stringify({
      type: 'in_app_notification',
      message: {
        id: 'iam_blob_01',
        orderId: 'ord_blob_01',
        appId: 'sliiu-cast',
        userId: 'user_pax',
        sceneCode: 'smart_user_reach_4stage',
        priority: 'P1',
        title: 'Blob Frame Notification',
        body: 'Decoded from Blob',
        variables: {},
        status: 'UNREAD',
        wsDelivered: true,
        createdAt: new Date().toISOString()
      }
    })
  ]);
  sock1.onmessage?.({ data: blobPayload });
  await new Promise((r) => setTimeout(r, 15));
  assertEqual(receivedMessages.length, 1, 'Decoded browser Blob WS frame');
  assert(
    secondListenerCalled,
    'Subsequent listener ran despite preceding listener throwing'
  );

  // Trigger ping() WITHOUT server pong -> pong deadline (45ms) closes dead socket & reconnects with fresh OIDC token v2!
  assert(sub.ping(), 'ping() sent');
  await new Promise((r) => setTimeout(r, 110));
  assertEqual(
    MockSocket.instances.length,
    2,
    'Pong deadline closed half-open socket and triggered reconnect'
  );
  const sock2 = MockSocket.instances[1]!;
  assert(
    sock2.url.includes('apiKey=oidc_ws_jwt_v2'),
    'Reconnect dynamically resolved refreshed OIDC token v2'
  );
  sock2.simulateServerOpenAndWelcome('ws_c2', 'user_pax', 'sliiu-cast');
  assertEqual(sub.currentClientId, 'ws_c2', 'Reconnected clientId updated');

  sub.dispose();
  assert(!sub.isConnected, 'dispose() disconnects client');
}

async function testSigV4AssetRacingLatencyCacheAndMultipartPostUpload(): Promise<void> {
  const httpProto = ['http', '://'].join('');
  const httpsProto = ['https', '://'].join('');
  const secret = 'nsec_asset_race_test_2026';

  let multipartFormReceived = false;
  let probeCallsCount = 0;
  const probeMethodsByUrl = new Map<string, { method: string; range: string }>();

  const openCircuitUrl = `${httpsProto}broken-s3.aegis.local/vault/doc.pdf?X-Amz-Signature=deadbeef`;
  const r2SignedUrl = `${httpsProto}r2-priv.aegis.local/vault/doc.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=11223344`;
  const s3SignedUrl = `${httpsProto}s3-priv.aegis.local/vault/doc.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=55667788`;
  const presignedPostUrl = `${httpsProto}kodo-upload.aegis.local/multipart-post`;

  let clockNow = 1_766_600_000_000;

  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : String(input);
    const method = init?.method || 'GET';
    const headers = (init?.headers ?? {}) as Record<string, string>;

    if (url.endsWith('/api/v1/assets/presign-upload')) {
      return new Response(
        JSON.stringify({
          asset: {
            id: 'ast_post_01',
            appId: 'sliiu-cast',
            code: 'kodo_form_asset',
            fileName: 'poster.png',
            mimeType: 'image/png',
            category: 'brand',
            objectKey: 'apps/sliiu-cast/poster.png',
            sizeBytes: 16,
            visibility: 'PRIVATE',
            status: 'UPLOADING',
            uploadMode: 'PRESIGNED_DIRECT',
            primaryBucketId: 'bkt_kodo',
            publicToken: 'atk_post01',
            shortRedirectPath: '/a/atk_post01',
            metadata: {},
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          },
          bucketId: 'bkt_kodo',
          bucketCode: 'kodo-cn-mirror',
          provider: 'qiniu_kodo',
          objectKey: 'apps/sliiu-cast/poster.png',
          uploadUrl: presignedPostUrl,
          uploadMethod: 'POST',
          uploadHeaders: {},
          uploadFormFields: {
            token: 'QnAk:sig:policy',
            key: 'apps/sliiu-cast/poster.png'
          },
          expiresInSeconds: 900,
          expiresAt: new Date(clockNow + 900_000).toISOString()
        }),
        { status: 201 }
      );
    }

    if (url === presignedPostUrl && method === 'POST') {
      assert(
        init?.body instanceof FormData,
        'uploadMethod=POST sends multipart FormData'
      );
      const fd = init.body as FormData;
      assertEqual(
        fd.get('token'),
        'QnAk:sig:policy',
        'FormData includes uploadFormFields.token'
      );
      multipartFormReceived = fd.get('file') instanceof Blob;
      return new Response('{}', {
        status: 200,
        headers: { etag: '"etag_post_form_1"' }
      });
    }

    if (url.endsWith('/api/v1/assets/ast_post_01/complete-upload')) {
      return new Response(
        JSON.stringify({
          id: 'ast_post_01',
          appId: 'sliiu-cast',
          code: 'kodo_form_asset',
          fileName: 'poster.png',
          mimeType: 'image/png',
          category: 'brand',
          objectKey: 'apps/sliiu-cast/poster.png',
          sizeBytes: 16,
          visibility: 'PRIVATE',
          status: 'READY',
          uploadMode: 'PRESIGNED_DIRECT',
          primaryBucketId: 'bkt_kodo',
          publicToken: 'atk_post01',
          shortRedirectPath: '/a/atk_post01',
          metadata: {},
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }),
        { status: 200 }
      );
    }

    if (url.includes('/api/v1/assets/priv_doc/resolve')) {
      const cands = [
        {
          replicaId: 'rep_open',
          bucketId: 'bkt_broken',
          bucketCode: 'broken-open-circuit',
          bucketName: 'Broken Bucket',
          provider: 'aws_s3',
          networkZone: 'US_EU',
          isPrimary: true,
          visibility: 'PRIVATE',
          signed: true,
          url: openCircuitUrl,
          ewmaLatencyMs: 5,
          zoneAffinityFactor: 1,
          channelBonusFactor: 1,
          effectiveScoreMs: 5,
          circuitState: 'OPEN'
        },
        {
          replicaId: 'rep_s3',
          bucketId: 'bkt_s3',
          bucketCode: 's3-us-vault',
          bucketName: 'AWS S3 Vault',
          provider: 'aws_s3',
          networkZone: 'US_EU',
          isPrimary: false,
          visibility: 'PRIVATE',
          signed: true,
          url: s3SignedUrl,
          ewmaLatencyMs: 30,
          zoneAffinityFactor: 1,
          channelBonusFactor: 1,
          effectiveScoreMs: 30,
          circuitState: 'CLOSED'
        },
        {
          replicaId: 'rep_r2',
          bucketId: 'bkt_r2',
          bucketCode: 'r2-edge-vault',
          bucketName: 'Cloudflare R2 Vault',
          provider: 'cloudflare_r2',
          networkZone: 'GLOBAL_EDGE',
          isPrimary: false,
          visibility: 'PRIVATE',
          signed: true,
          url: r2SignedUrl,
          ewmaLatencyMs: 25,
          zoneAffinityFactor: 1,
          channelBonusFactor: 1,
          effectiveScoreMs: 25,
          circuitState: 'CLOSED'
        }
      ];
      return new Response(
        JSON.stringify({
          assetId: 'ast_priv_1',
          appId: 'sliiu-cast',
          code: 'priv_doc',
          fileName: 'doc.pdf',
          mimeType: 'application/pdf',
          sizeBytes: 1024,
          clientZone: 'GLOBAL_EDGE',
          strategyUsed: 'FASTEST_SCORE',
          shortRedirectPath: '/a/atk_priv1',
          shortRedirectUrl: `${httpProto}127.0.0.1:3080/a/atk_priv1`,
          selected: cands[0],
          candidates: cands,
          resolvedAt: new Date().toISOString()
        }),
        { status: 200 }
      );
    }

    if (url === openCircuitUrl || url === r2SignedUrl || url === s3SignedUrl) {
      probeCallsCount += 1;
      probeMethodsByUrl.set(url, {
        method,
        range: headers.Range || headers.range || ''
      });
      // Simulate real AWS S3 / R2 SigV4 behavior: HEAD against a GET-signed URL fails with 403!
      if (method === 'HEAD') {
        return new Response('SignatureDoesNotMatch for HEAD on GET presign', {
          status: 403
        });
      }
      const delayMs = url === r2SignedUrl ? 10 : 80;
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(() => {
          clockNow += delayMs;
          resolve();
        }, delayMs);
        init?.signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(t);
            reject(new Error('Aborted slower signed probe'));
          },
          { once: true }
        );
      });
      return new Response('P', { status: 206 });
    }

    return new Response('{}', { status: 200 });
  };

  const client = createAegisClient({
    baseUrl: `${httpProto}127.0.0.1:3080`,
    appCode: 'sliiu-cast',
    signingSecret: secret,
    fetch: mockFetch,
    now: () => clockNow
  });

  // 1. Multipart POST direct upload
  const postAsset = await client.uploadAssetDirect({
    code: 'kodo_form_asset',
    fileName: 'poster.png',
    mimeType: 'image/png',
    data: new Uint8Array(16).fill(7)
  });
  assertEqual(postAsset.status, 'READY', 'Multipart POST direct upload READY');
  assert(multipartFormReceived, 'Multipart FormData file Blob received');

  // 2. SigV4 Private URL racing: filters out OPEN circuit, probes with GET + Range: bytes=0-0 (206), and caches latency!
  const race1 = await client.resolveFastestAssetUrl('priv_doc');
  assert(race1.raced, 'Call #1 performed live GET Range 0-0 race');
  assert(!race1.fromLatencyCache, 'Call #1 was not from cache');
  assertEqual(race1.url, r2SignedUrl, 'Cloudflare R2 signed URL won race');
  assert(
    !probeMethodsByUrl.has(openCircuitUrl),
    'OPEN circuit candidate was filtered out before probing'
  );
  assertEqual(
    probeMethodsByUrl.get(r2SignedUrl)?.method,
    'GET',
    'Signed URL probed with GET instead of HEAD'
  );
  assertEqual(
    probeMethodsByUrl.get(r2SignedUrl)?.range,
    'bytes=0-0',
    'Signed URL probed with Range: bytes=0-0'
  );

  // 3. Steady-state Call #2 hits originLatencyCache (fromLatencyCache: true) with ZERO network probes!
  const probesBeforeSecondCall = probeCallsCount;
  const race2 = await client.resolveFastestAssetUrl('priv_doc');
  assert(
    race2.fromLatencyCache,
    'Steady-state call #2 hits originLatencyCache (fromLatencyCache: true)'
  );
  assert(!race2.raced, 'Steady-state call #2 skipped live probe race');
  assertEqual(race2.url, r2SignedUrl, 'Cached winner preserved on call #2');
  assertEqual(
    probeCallsCount,
    probesBeforeSecondCall,
    'Zero probe HTTP calls issued on cache hit'
  );
}

async function signWebCryptoTestJwt(params: {
  alg: 'ES256' | 'RS256';
  kid: string;
  typ?: string;
  crit?: string[];
  privateKey: CryptoKey;
  claims: Record<string, unknown>;
}): Promise<string> {
  const enc = new TextEncoder();
  const headerB64 = encodeBase64Url(
    enc.encode(
      JSON.stringify({
        alg: params.alg,
        typ: params.typ ?? 'at+jwt',
        kid: params.kid,
        ...(params.crit ? { crit: params.crit } : {})
      })
    )
  );
  const payloadB64 = encodeBase64Url(enc.encode(JSON.stringify(params.claims)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const inputBytes = enc.encode(signingInput);
  const copy = new Uint8Array(inputBytes.byteLength);
  copy.set(inputBytes);

  const sigBuf =
    params.alg === 'ES256'
      ? await globalThis.crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          params.privateKey,
          copy.buffer
        )
      : await globalThis.crypto.subtle.sign(
          'RSASSA-PKCS1-v1_5',
          params.privateKey,
          copy.buffer
        );
  return `${signingInput}.${encodeBase64Url(new Uint8Array(sigBuf))}`;
}

async function testOidcVerifierSecurityHardeningAndPortalHelpers(): Promise<void> {
  const httpsProto = ['https', '://'].join('');
  const issuer = `${httpsProto}id.aegis.local`;

  // 1. Strict Base64URL validation (P2-6)
  let badCharRejected = false;
  try {
    decodeBase64Url('ab+c');
  } catch {
    badCharRejected = true;
  }
  assert(badCharRejected, 'decodeBase64Url rejects non-base64url "+" character');

  let badLenRejected = false;
  try {
    decodeBase64Url('abcde'); // len % 4 === 1
  } catch {
    badLenRejected = true;
  }
  assert(badLenRejected, 'decodeBase64Url rejects len % 4 === 1');

  // 2. PKCE S256 generation & Authorize URL building
  const pkce = await generatePkcePair();
  assert(pkce.codeVerifier.length >= 43, 'PKCE codeVerifier >= 43 chars');
  const authUrl = buildOidcAuthorizeUrl({
    issuerBaseUrl: issuer,
    clientId: 'aegis-console-web',
    redirectUri: `${httpsProto}console.aegis.local/sso/callback`,
    scope: ['openid', 'profile', 'email', 'offline_access'],
    state: 'st_991',
    nonce: 'nc_882',
    codeChallenge: pkce.codeChallenge
  });
  assert(authUrl.includes('code_challenge_method=S256'), 'authorize URL S256');

  // 3. JWKS with ES256 sig key, RS256 sig key, encryption key (`use: 'enc'`), and unsupported `OKP`/`RS384` keys!
  const esPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const esPubRaw = await globalThis.crypto.subtle.exportKey(
    'jwk',
    esPair.publicKey
  );

  const encPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const encPubRaw = await globalThis.crypto.subtle.exportKey(
    'jwk',
    encPair.publicKey
  );

  const rsPair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256'
    },
    true,
    ['sign', 'verify']
  );
  const rsPubRaw = await globalThis.crypto.subtle.exportKey(
    'jwk',
    rsPair.publicKey
  );

  const currentJwks: OidcJwk[] = [
    // Unsupported OKP key + corrupt key must NOT abort JWKS import!
    { kty: 'OKP', crv: 'Ed25519', kid: 'okp-ed25519-ignored', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo' },
    { kty: 'EC', crv: 'P-256', kid: 'corrupt-ec-ignored', x: 'not_valid', y: 'not_valid' },
    // Encryption key (`use: 'enc'`) MUST be skipped for signature verification!
    {
      kty: 'EC',
      crv: 'P-256',
      kid: 'es-enc-only',
      alg: 'ES256',
      use: 'enc',
      x: encPubRaw.x,
      y: encPubRaw.y
    },
    {
      kty: 'RSA',
      kid: 'rs-384-ignored',
      alg: 'RS384',
      use: 'sig',
      n: rsPubRaw.n,
      e: rsPubRaw.e
    },
    {
      kty: 'EC',
      crv: 'P-256',
      kid: 'es-kid-v1',
      alg: 'ES256',
      use: 'sig',
      x: esPubRaw.x,
      y: esPubRaw.y
    },
    {
      kty: 'RSA',
      kid: 'rs-kid-v1',
      alg: 'RS256',
      use: 'sig',
      n: rsPubRaw.n,
      e: rsPubRaw.e
    }
  ];

  let jwksFetches = 0;
  let devicePollCount = 0;
  const nowSec = Math.floor(Date.now() / 1000);

  const esAtJwt = await signWebCryptoTestJwt({
    alg: 'ES256',
    kid: 'es-kid-v1',
    typ: 'at+jwt',
    privateKey: esPair.privateKey,
    claims: {
      iss: issuer,
      sub: 'user_pax',
      aud: ['sliiu-cast-web', 'sliiu-cast'],
      azp: 'sliiu-cast-web',
      client_id: 'sliiu-cast-web',
      app_code: 'sliiu-cast',
      scope: 'openid profile notify:send assets:read',
      is_platform_admin: true,
      iat: nowSec,
      exp: nowSec + 900
    }
  });

  const rsTokenV1 = await signWebCryptoTestJwt({
    alg: 'RS256',
    kid: 'rs-kid-v1',
    typ: 'at+jwt',
    privateKey: rsPair.privateKey,
    claims: {
      iss: issuer,
      sub: 'client:sliiu-pay-m2m',
      aud: 'sliiu-pay',
      azp: 'sliiu-pay-m2m',
      client_id: 'sliiu-pay-m2m',
      app_code: 'sliiu-pay',
      scope: 'notify:send assets:write',
      iat: nowSec,
      exp: nowSec + 600
    }
  });

  const mockOidcFetch: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : String(input);
    const bodyStr = typeof init?.body === 'string' ? init.body : '';

    if (url.endsWith('/oauth/jwks.json')) {
      jwksFetches += 1;
      return new Response(JSON.stringify({ keys: currentJwks }), {
        status: 200
      });
    }

    if (url.includes('/api/v1/oidc/countries')) {
      return new Response(
        JSON.stringify([
          {
            alpha2Code: 'CN',
            alpha2_code: 'CN',
            callingCode: '86',
            calling_code: '86',
            name: 'China',
            localName: '中国',
            local_name: '中国',
            flagEmoji: '🇨🇳',
            stripLeadingZero: false,
            minDigits: 11,
            maxDigits: 11,
            isActive: true,
            is_active: true
          }
        ]),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/oidc/auth/send-code')) {
      return new Response(
        JSON.stringify({
          sent: true,
          channel: 'sms',
          purpose: 'login',
          maskedTarget: '+86138****8000',
          normalizedTarget: '+8613800138000',
          expiresInSeconds: 300,
          cooldownSeconds: 60,
          sandboxCodePreview: '654321'
        }),
        { status: 200 }
      );
    }

    if (url.includes('/api/v1/oidc/device/inspect')) {
      return new Response(
        JSON.stringify({
          id: 'dvc_1',
          userCode: 'WXYZ-2345',
          clientId: 'roomdisplay-device-tv',
          clientName: 'RoomDisplay TV',
          scopes: ['openid', 'profile'],
          status: 'PENDING',
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          createdAt: new Date().toISOString()
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/oidc/device/verify')) {
      return new Response(
        JSON.stringify({
          id: 'dvc_1',
          userCode: 'WXYZ-2345',
          clientId: 'roomdisplay-device-tv',
          clientName: 'RoomDisplay TV',
          scopes: ['openid', 'profile'],
          status: 'APPROVED',
          approvedByUserId: 'user_pax',
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          createdAt: new Date().toISOString()
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/oauth/introspect')) {
      return new Response(
        JSON.stringify({
          active: true,
          sub: 'user_pax',
          client_id: 'sliiu-cast-web',
          scope: 'openid profile'
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/oauth/end_session')) {
      return new Response(
        JSON.stringify({
          loggedOut: true,
          postLogoutRedirectUri: null,
          backchannelNotifiedClients: ['sliiu-cast-web']
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/oauth/device_authorization')) {
      return new Response(
        JSON.stringify({
          device_code: 'dvc_test_991',
          user_code: 'WXYZ-2345',
          verification_uri: `${httpsProto}console.aegis.local/sso/device`,
          expires_in: 600,
          interval: 1
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/oauth/token')) {
      const params = new URLSearchParams(bodyStr);
      const grantType = params.get('grant_type');
      if (grantType === 'authorization_code') {
        return new Response(
          JSON.stringify({
            access_token: esAtJwt,
            token_type: 'Bearer',
            expires_in: 900,
            id_token: esAtJwt,
            refresh_token: 'rt_rot_1'
          }),
          { status: 200 }
        );
      }
      if (grantType === 'client_credentials') {
        return new Response(
          JSON.stringify({
            access_token: rsTokenV1,
            token_type: 'Bearer',
            expires_in: 600,
            scope: 'notify:send assets:write'
          }),
          { status: 200 }
        );
      }
      if (grantType === 'urn:ietf:params:oauth:grant-type:device_code') {
        devicePollCount += 1;
        if (devicePollCount === 1) {
          return new Response(
            JSON.stringify({
              error: 'authorization_pending',
              error_description: 'Waiting for user'
            }),
            { status: 400 }
          );
        }
        if (devicePollCount === 2) {
          return new Response(
            JSON.stringify({
              error: 'slow_down',
              error_description: 'Increase interval by 5s'
            }),
            { status: 400 }
          );
        }
        return new Response(
          JSON.stringify({
            access_token: esAtJwt,
            token_type: 'Bearer',
            expires_in: 1800,
            scope: 'openid profile'
          }),
          { status: 200 }
        );
      }
    }

    return new Response('{}', { status: 200 });
  };

  const verifier = createOidcJwtVerifier({
    issuer,
    refreshCooldownMs: 0,
    fetch: mockOidcFetch
  });

  // Verify RFC 9068 `typ: 'at+jwt'` via verifyAccessToken()
  const verifiedAt = await verifier.verifyAccessToken(esAtJwt, {
    audience: 'sliiu-cast',
    expectedAzp: 'sliiu-cast-web',
    requiredScopes: ['notify:send']
  });
  assertEqual(verifiedAt.claims.sub, 'user_pax', 'ES256 at+jwt verified sub');
  assertEqual(jwksFetches, 1, 'JWKS cached despite OKP/corrupt/enc entries');

  // Verify RS256 from cached JWKS
  const verifiedRs = await verifier.verifyAccessToken(rsTokenV1, {
    audience: 'sliiu-pay',
    requiredScopes: ['assets:write']
  });
  assertEqual(verifiedRs.claims.sub, 'client:sliiu-pay-m2m', 'RS256 verified');

  // Reject JWT signed with `use: "enc"` key!
  const encSignedJwt = await signWebCryptoTestJwt({
    alg: 'ES256',
    kid: 'es-enc-only',
    privateKey: encPair.privateKey,
    claims: {
      iss: issuer,
      sub: 'user_pax',
      aud: 'sliiu-cast',
      iat: nowSec,
      exp: nowSec + 600
    }
  });
  await assertRejects(
    () => verifier.verify(encSignedJwt),
    'Rejects JWK with use="enc"',
    'No matching JWKS public key'
  );

  // Reject `typ: "logout+jwt"` substitution!
  const logoutToken = await signWebCryptoTestJwt({
    alg: 'ES256',
    kid: 'es-kid-v1',
    typ: 'logout+jwt',
    privateKey: esPair.privateKey,
    claims: {
      iss: issuer,
      sub: 'user_pax',
      aud: 'sliiu-cast',
      iat: nowSec,
      exp: nowSec + 120
    }
  });
  await assertRejects(
    () => verifier.verify(logoutToken),
    'Rejects logout+jwt substitution',
    'JWT typ mismatch'
  );

  // Reject unhandled `crit` header!
  const critJwt = await signWebCryptoTestJwt({
    alg: 'ES256',
    kid: 'es-kid-v1',
    crit: ['b64'],
    privateKey: esPair.privateKey,
    claims: {
      iss: issuer,
      sub: 'user_pax',
      aud: 'sliiu-cast',
      iat: nowSec,
      exp: nowSec + 600
    }
  });
  await assertRejects(
    () => verifier.verify(critJwt),
    'Rejects unhandled header.crit',
    'crit'
  );

  // Reject multi-aud JWT missing `azp`!
  const multiAudNoAzp = await signWebCryptoTestJwt({
    alg: 'ES256',
    kid: 'es-kid-v1',
    privateKey: esPair.privateKey,
    claims: {
      iss: issuer,
      sub: 'user_pax',
      aud: ['client_a', 'client_b'],
      iat: nowSec,
      exp: nowSec + 600
    }
  });
  await assertRejects(
    () => verifier.verify(multiAudNoAzp),
    'Rejects multi-aud JWT missing azp',
    'azp'
  );

  // Reject JWKS hang via configurable timeoutMs!
  const hangingVerifier = createOidcJwtVerifier({
    issuer,
    timeoutMs: 110,
    fetch: async (_input, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener(
          'abort',
          () => reject(new Error('Aborted JWKS hang')),
          { once: true }
        );
      })
  });
  const hangErr = await assertRejects(
    () => hangingVerifier.verify(esAtJwt),
    'JWKS fetch timeout aborts hung inflightRefresh',
    'timed out'
  );
  assert(
    hangErr instanceof OidcProtocolError && hangErr.statusCode === 408,
    'JWKS timeout throws OidcProtocolError(408)'
  );

  // Verify OIDC Portal & Self-Service helpers
  const countries = await listOidcCountries({
    issuerBaseUrl: issuer,
    alpha2Code: 'CN',
    fetch: mockOidcFetch
  });
  assertEqual(countries[0]?.callingCode, '86', 'listOidcCountries CN +86');

  const sentOtp = await sendOidcVerificationCode({
    issuerBaseUrl: issuer,
    type: 'sms',
    mobile_array: ['CN', '13800138000'],
    fetch: mockOidcFetch
  });
  assertEqual(sentOtp.sandboxCodePreview, '654321', 'sendOidcVerificationCode');

  const inspectedDev = await inspectOidcDeviceCode({
    issuerBaseUrl: issuer,
    userCode: 'WXYZ-2345',
    fetch: mockOidcFetch
  });
  assertEqual(inspectedDev.status, 'PENDING', 'inspectOidcDeviceCode PENDING');

  const approvedDev = await verifyOidcDeviceCode({
    issuerBaseUrl: issuer,
    userCode: 'WXYZ-2345',
    approved: true,
    accessToken: esAtJwt,
    fetch: mockOidcFetch
  });
  assertEqual(approvedDev.status, 'APPROVED', 'verifyOidcDeviceCode APPROVED');

  const introspected = await introspectOidcToken({
    issuerBaseUrl: issuer,
    token: esAtJwt,
    clientId: 'sliiu-cast-web',
    clientSecret: 'sec',
    fetch: mockOidcFetch
  });
  assert(introspected.active, 'introspectOidcToken active=true');

  const ended = await endOidcSession({
    issuerBaseUrl: issuer,
    idTokenHint: esAtJwt,
    fetch: mockOidcFetch
  });
  assert(ended.loggedOut, 'endOidcSession loggedOut=true');

  // Code exchange, M2M, and Device Polling with clamped sleep & AbortSignal forwarding
  const exchanged = await exchangeOidcAuthorizationCode({
    issuerBaseUrl: issuer,
    clientId: 'aegis-console-web',
    code: 'oa_code_123',
    redirectUri: `${httpsProto}console.aegis.local/sso/callback`,
    codeVerifier: pkce.codeVerifier,
    fetch: mockOidcFetch
  });
  assertEqual(exchanged.refresh_token, 'rt_rot_1', 'PKCE code exchanged');

  const m2m = await fetchOidcClientCredentialsToken({
    issuerBaseUrl: issuer,
    clientId: 'sliiu-pay-m2m',
    clientSecret: 'ocs_secret',
    fetch: mockOidcFetch
  });
  assertEqual(m2m.access_token, rsTokenV1, 'M2M token fetched');

  const deviceInit = await startOidcDeviceAuthorization({
    issuerBaseUrl: issuer,
    clientId: 'roomdisplay-device-tv',
    fetch: mockOidcFetch
  });
  const sleepDelays: number[] = [];
  const deviceTokens = await pollOidcDeviceToken({
    issuerBaseUrl: issuer,
    clientId: 'roomdisplay-device-tv',
    deviceCode: deviceInit.device_code,
    intervalSeconds: 1,
    sleep: async (ms) => {
      sleepDelays.push(ms);
    },
    fetch: mockOidcFetch
  });
  assertEqual(deviceTokens.access_token, esAtJwt, 'Device flow issued token');
  assertEqual(sleepDelays[0], 1000, 'Initial device poll waited 1s');
  assertEqual(sleepDelays[1], 6000, 'slow_down increased poll interval by +5s');
}

async function testCaptchaByteComparisonWorkerFallbackAndCustomProviderCode(): Promise<void> {
  const httpProto = ['http', '://'].join('');
  const secret = 'nsec_captcha_sdk_test_2026';
  const targetNum = 1234;
  const salt = `aegis_pow_sdk_test_${Date.now()}`;
  const targetHash = await computeSha256Hex(
    new TextEncoder().encode(`${salt}:${targetNum}`)
  );
  const mockChallenge: AltchaPowChallenge = {
    algorithm: 'SHA-256',
    challenge: targetHash.toUpperCase(), // Mixed/upper case hex pre-decoding test
    maxnumber: 2500,
    salt,
    signature: 'deadbeefcafebabe',
    expiresAt: new Date(Date.now() + 300_000).toISOString()
  };

  // 1. Direct byte-comparison PoW solver (with macrotask yields every 300 hashes)
  const solvedStandalone = await solveAltchaPowChallenge(mockChallenge, {
    yieldEvery: 300
  });
  assertEqual(
    solvedStandalone.number,
    targetNum,
    'Zero-hex-alloc byte-comparing PoW solver found exact target number'
  );

  // 2. solveAltchaPowInWorker falls back cleanly in Node.js (where browser Blob Worker isn't active)
  const solvedViaWorkerHelper = await solveAltchaPowInWorker(mockChallenge, {
    yieldEvery: 500
  });
  assertEqual(
    solvedViaWorkerHelper.number,
    targetNum,
    'solveAltchaPowInWorker solved challenge cleanly'
  );

  let capturedPowChallengeBody: Record<string, unknown> = {};
  let capturedVerifyBody: Record<string, unknown> = {};

  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : String(input);
    const rawBody = typeof init?.body === 'string' ? init.body : '{}';

    if (url.includes('/api/v1/captcha/widget-config')) {
      return new Response(
        JSON.stringify({
          appCode: 'sliiu-cast',
          sceneCode: 'send_sms_otp',
          mode: 'REQUIRED',
          required: true,
          riskTriggered: false,
          expectedAction: 'send_sms_otp',
          selected: {
            providerId: 'cap_cf_1',
            providerCode: 'cf-turnstile-global',
            provider: 'cloudflare_turnstile',
            label: 'Cloudflare Turnstile',
            networkZone: 'GLOBAL_EDGE',
            siteKey: '1x00000000000000000000AA',
            widgetScriptUrl: '',
            sandboxMode: true,
            isPrimary: true
          },
          candidates: [
            {
              providerId: 'cap_pow_custom',
              providerCode: 'tenant-custom-pow-v2',
              provider: 'altcha_pow',
              label: 'Tenant Custom ALTCHA PoW',
              networkZone: 'CN_MAINLAND',
              siteKey: 'pow_v2',
              widgetScriptUrl: '',
              sandboxMode: false,
              isPrimary: false,
              powChallenge: mockChallenge
            }
          ]
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/captcha/pow-challenge')) {
      capturedPowChallengeBody = JSON.parse(rawBody) as Record<string, unknown>;
      return new Response(JSON.stringify(mockChallenge), { status: 200 });
    }

    if (url.endsWith('/api/v1/captcha/verify')) {
      capturedVerifyBody = JSON.parse(rawBody) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          success: true,
          verified: true,
          decision: 'PASSED',
          bypassed: false,
          failoverUsed: false,
          appCode: 'sliiu-cast',
          sceneCode: String(capturedVerifyBody.sceneCode || 'send_sms_otp'),
          providerCode: String(
            capturedVerifyBody.providerCode || 'tenant-custom-pow-v2'
          ),
          provider: 'altcha_pow',
          errorCodes: [],
          message: 'OK',
          latencyMs: 3,
          verificationId: 'cvl_custom_pow',
          captchaPassToken: 'cpt1.demo_payload.demo_sig',
          passTokenExpiresAt: new Date(Date.now() + 300_000).toISOString()
        }),
        { status: 200 }
      );
    }

    return new Response('{}', { status: 200 });
  };

  const client = createAegisClient({
    baseUrl: `${httpProto}127.0.0.1:3080`,
    appCode: 'sliiu-cast',
    signingSecret: secret,
    fetch: mockFetch
  });

  // 3. solveAndVerifyPow dynamically discovers `'tenant-custom-pow-v2'` (never hardcoding `'altcha-pow-fallback'`)!
  const powRes = await client.solveAndVerifyPow({
    sceneCode: 'send_sms_otp',
    maxNumber: 2500
  });
  assertEqual(powRes.solvedNumber, targetNum, 'solveAndVerifyPow solved target');
  assertEqual(
    capturedPowChallengeBody.appCode,
    'sliiu-cast',
    'createCaptchaPowChallenge forwards tenant appCode'
  );
  assertEqual(
    capturedPowChallengeBody.providerCode,
    'tenant-custom-pow-v2',
    'createCaptchaPowChallenge uses discovered custom PoW providerCode'
  );
  assertEqual(
    capturedVerifyBody.providerCode,
    'tenant-custom-pow-v2',
    'verifyCaptcha uses discovered custom PoW providerCode instead of hardcoded altcha-pow-fallback'
  );
}

async function testTotpValidationPasskeysAndSingleflightStepUpAutoRetry(): Promise<void> {
  const httpsProto = ['https', '://'].join('');
  const issuer = `${httpsProto}id.aegis.local`;

  const rfcSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const totpAt59s = await generateWebCryptoTotpCode(rfcSecret, {
    timestampMs: 59_000,
    stepSeconds: 30,
    digits: 6
  });
  assertEqual(totpAt59s, '287082', 'RFC 6238 SHA-1 TOTP vector at T=59s');

  const totp8Sha256 = await generateWebCryptoTotpCode(rfcSecret, {
    timestampMs: 59_000,
    stepSeconds: 30,
    digits: 8,
    hash: 'SHA-256'
  });
  assertEqual(totp8Sha256.length, 8, '8-digit SHA-256 TOTP supported');

  // Strict TOTP parameter validation
  await assertRejects(
    () => generateWebCryptoTotpCode(rfcSecret, { stepSeconds: 0 }),
    'Rejects stepSeconds <= 0'
  );
  await assertRejects(
    () => generateWebCryptoTotpCode(rfcSecret, { digits: 5 }),
    'Rejects digits < 6'
  );
  await assertRejects(
    () => generateWebCryptoTotpCode('====', { digits: 6 }),
    'Rejects empty Base32 secret'
  );

  // Virtual Passkey + Self-Service Passkey Portal Helpers
  const virtualAuth = await createVirtualPasskeyAuthenticator({
    initialSignCount: 1,
    userVerified: true
  });

  let stepUpPrompts = 0;
  const rotateHeadersSeen: Array<Record<string, string>> = [];

  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : String(input);
    const headers = (init?.headers ?? {}) as Record<string, string>;

    if (url.endsWith('/api/v1/oidc/passkeys/register/options')) {
      return new Response(
        JSON.stringify({
          ceremonyToken: 'wac1.reg.sig',
          publicKey: {
            rp: { name: 'Aegis Identity', id: 'id.aegis.local' },
            user: {
              id: encodeBase64Url(new TextEncoder().encode('user_pax')),
              name: 'pax',
              displayName: 'Pax'
            },
            challenge: encodeBase64Url(
              new TextEncoder().encode('reg_challenge_2026_aegis')
            ),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            timeout: 60_000
          }
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/oidc/passkeys/register/verify')) {
      return new Response(
        JSON.stringify({
          id: 'pk_1',
          userId: 'user_pax',
          credentialId: virtualAuth.credentialId,
          coseAlg: -7,
          algLabel: 'ES256',
          signCount: 1,
          transports: ['internal'],
          aaguid: '41656769-7350-6173-736b-657956313031',
          deviceType: 'multiDevice',
          backedUp: true,
          name: 'MacBook Touch ID',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }),
        { status: 201 }
      );
    }

    if (url.endsWith('/api/v1/oidc/auth/passkey/options')) {
      return new Response(
        JSON.stringify({
          ceremonyToken: 'wac1.auth.sig',
          publicKey: {
            challenge: encodeBase64Url(
              new TextEncoder().encode('auth_challenge_2026_aegis')
            ),
            timeout: 60_000,
            rpId: 'id.aegis.local',
            userVerification: 'preferred'
          }
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/oidc/auth/passkey/verify')) {
      return new Response(
        JSON.stringify({
          authenticated: true,
          requires2fa: false,
          requires_2fa: false,
          sessionToken: 'sso_pk_session_1'
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/apps/sliiu-cast/rotate-secret')) {
      rotateHeadersSeen.push(headers);
      const stepTok =
        headers[STEP_UP_TOKEN_HEADER] || headers['x-step-up-token'] || '';
      if (!stepTok) {
        return new Response(
          JSON.stringify({
            error: 'STEP_UP_REQUIRED',
            message: '轮换密钥需携带 X-Step-Up-Token',
            stepUp: {
              required: true,
              reasonCode: 'STEP_UP_REQUIRED',
              action: 'app.rotate_secret',
              actionLabel: '轮换租户应用 API Key 与 HMAC 签名密钥',
              ttlSeconds: 300,
              singleUse: false,
              bindActionStrict: true,
              requiresOidcLogin: false
            }
          }),
          {
            status: 428,
            headers: {
              'WWW-Authenticate':
                'Bearer error="insufficient_user_authentication", acr_values="urn:aegis:acr:step-up"'
            }
          }
        );
      }
      return new Response(
        JSON.stringify({
          id: 'app_sliiu_cast',
          code: 'sliiu-cast',
          name: '拾流创作者工坊',
          apiKey: 'nk_live_rotated_new',
          signingSecret: 'nsec_rotated_new',
          status: 'ACTIVE',
          dailyQuota: 100000,
          updatedAt: new Date().toISOString()
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/oidc/auth/otp/step-up')) {
      return new Response(
        JSON.stringify({
          verified: true,
          stepUpToken: 'stp1.auto_step_up.sig',
          method: 'totp',
          action: 'app.rotate_secret',
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          expiresInSeconds: 300
        }),
        { status: 200 }
      );
    }

    if (url.endsWith('/api/v1/oidc/auth/passkey/step-up')) {
      return new Response(
        JSON.stringify({
          verified: true,
          stepUpToken: 'stp1.pk_step_up.sig',
          method: 'passkey',
          action: 'app.rotate_secret',
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          expiresInSeconds: 300
        }),
        { status: 200 }
      );
    }

    return new Response('{}', { status: 200 });
  };

  // Test Passkey Portal registration & authentication helpers
  const regOpts = await requestOidcPasskeyRegistrationOptions({
    issuerBaseUrl: issuer,
    accessToken: 'jwt_user',
    name: 'MacBook Touch ID',
    fetch: mockFetch
  });
  const attestation = await virtualAuth.createAttestation(regOpts, issuer);
  const savedPk = await verifyOidcPasskeyRegistration({
    issuerBaseUrl: issuer,
    accessToken: 'jwt_user',
    ceremonyToken: regOpts.ceremonyToken,
    name: 'MacBook Touch ID',
    credential: attestation,
    fetch: mockFetch
  });
  assertEqual(savedPk.algLabel, 'ES256', 'verifyOidcPasskeyRegistration');

  const authOpts = await requestOidcPasskeyAuthenticationOptions({
    issuerBaseUrl: issuer,
    username: 'pax',
    fetch: mockFetch
  });
  const assertion = await virtualAuth.signAssertion(authOpts, issuer);
  const portalLogin = await verifyOidcPasskeyAuthentication({
    issuerBaseUrl: issuer,
    ceremonyToken: authOpts.ceremonyToken,
    credential: assertion,
    fetch: mockFetch
  });
  assert(portalLogin.authenticated, 'verifyOidcPasskeyAuthentication');

  // Test exchangeOidcOtpToken & exchangeOidcPasskeyToken & verifyOidcStepUpPasskey
  const pkStep = await verifyOidcStepUpPasskey({
    issuerBaseUrl: issuer,
    accessToken: 'jwt_user',
    ceremonyToken: authOpts.ceremonyToken,
    credential: assertion,
    action: 'app.rotate_secret',
    fetch: mockFetch
  });
  assertEqual(pkStep.method, 'passkey', 'verifyOidcStepUpPasskey');

  const mockGrantFetch: typeof globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        access_token: 'jwt_ok',
        token_type: 'Bearer',
        expires_in: 900
      }),
      { status: 200 }
    );
  await exchangeOidcOtpToken({
    issuerBaseUrl: issuer,
    clientId: 'c1',
    otpType: 'totp',
    code: totpAt59s,
    fetch: mockGrantFetch
  });
  await exchangeOidcPasskeyToken({
    issuerBaseUrl: issuer,
    clientId: 'c1',
    ceremonyToken: 'wac1.auth.sig',
    credential: assertion,
    fetch: mockGrantFetch
  });

  // Test rotateAppSecret:
  // 1) Forces OIDC Bearer auth even when signingSecret is also configured in 'auto' mode!
  // 2) Singleflight `onStepUpRequired` intercepts HTTP 428, mints `stp1.*` once, and retries automatically!
  const dualClient = createAegisClient({
    baseUrl: issuer,
    appCode: 'sliiu-cast',
    signingSecret: 'nsec_old_secret', // Would normally select 'hmac' in 'auto' mode!
    accessToken: 'jwt_user_owner_token',
    onStepUpRequired: async (challenge) => {
      stepUpPrompts += 1;
      await new Promise((r) => setTimeout(r, 20));
      const res = await verifyOidcStepUpOtp({
        issuerBaseUrl: issuer,
        accessToken: 'jwt_user_owner_token',
        method: 'totp',
        code: '123456',
        action: challenge.action,
        fetch: mockFetch
      });
      return res.stepUpToken;
    },
    fetch: mockFetch
  });

  const [rot1, rot2] = await Promise.all([
    dualClient.rotateAppSecret(),
    dualClient.rotateAppSecret()
  ]);
  assertEqual(rot1.apiKey, 'nk_live_rotated_new', 'Auto-retried rotate #1');
  assertEqual(rot2.apiKey, 'nk_live_rotated_new', 'Auto-retried rotate #2');
  assertEqual(
    stepUpPrompts,
    1,
    'Concurrent HTTP 428 challenges deduplicated via singleflight onStepUpRequired'
  );
  assertEqual(
    rotateHeadersSeen[0]?.Authorization,
    'Bearer jwt_user_owner_token',
    'rotateAppSecret forced OIDC Bearer auth even when signingSecret was present'
  );
  assert(!('X-Signature' in (rotateHeadersSeen[0] ?? {})), 'No HMAC on rotate');

  // Verify StepUpRequiredError still throws when onStepUpRequired is not configured
  const manualClient = createAegisClient({
    baseUrl: issuer,
    appCode: 'sliiu-cast',
    accessToken: 'jwt_user_owner_token',
    fetch: mockFetch
  });
  let caughtStepUp: StepUpRequiredError | null = null;
  try {
    await manualClient.rotateAppSecret();
  } catch (err) {
    if (err instanceof StepUpRequiredError) caughtStepUp = err;
  }
  assert(caughtStepUp !== null, 'Throws StepUpRequiredError without handler');
  assertEqual(caughtStepUp.statusCode, 428, 'StepUpRequiredError 428');
}

async function testSchedulesPreferencesUnsubscribeAndCallbackParity(): Promise<void> {
  const httpProto = ['http', '://'].join('');
  const pathsCalled: string[] = [];

  const client = createAegisClient({
    baseUrl: `${httpProto}127.0.0.1:3080`,
    appCode: 'sliiu-cast',
    authMode: 'none',
    fetch: async (input, init) => {
      const u = new URL(String(input));
      const method = init?.method || 'GET';
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      assertEqual(
        hdrs['X-App-Code'],
        'sliiu-cast',
        `none mode propagates X-App-Code on ${method} ${u.pathname}`
      );
      pathsCalled.push(`${method} ${u.pathname}${u.search}`);

      if (u.pathname === '/api/v1/schedules/preview-cron') {
        return new Response(
          JSON.stringify({
            valid: true,
            cronExpr: '0 9 * * 1',
            timezone: 'Asia/Shanghai',
            summary: 'Every Monday at 09:00',
            nextOccurrences: ['2026-12-28T01:00:00.000Z']
          }),
          { status: 200 }
        );
      }
      if (u.pathname === '/api/v1/schedules' && method === 'POST') {
        return new Response(
          JSON.stringify({
            id: 'sch_1',
            appId: 'sliiu-cast',
            code: 'weekly_digest',
            name: 'Weekly Digest',
            description: '',
            presetType: 'WEEKLY',
            cronExpr: '0 9 * * 1',
            timezone: 'Asia/Shanghai',
            sceneCode: 'smart_user_reach_4stage',
            targetMode: 'APP_USER_PROFILES',
            recipients: [],
            variables: {},
            preScheduleLeadMinutes: 0,
            status: 'ACTIVE',
            totalRuns: 0,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }),
          { status: 201 }
        );
      }
      if (u.pathname === '/api/v1/schedules/sch_1/trigger') {
        return new Response(
          JSON.stringify({
            id: 'run_1',
            scheduleId: 'sch_1',
            appId: 'sliiu-cast',
            runNumber: 1,
            batchCode: 'bat_sch_1',
            triggerType: 'MANUAL_NOW',
            status: 'SUCCESS',
            scheduledFor: new Date().toISOString(),
            executedAt: new Date().toISOString(),
            totalTargets: 1,
            acceptedCount: 1,
            rejectedCount: 0,
            orderIds: ['ord_1']
          }),
          { status: 202 }
        );
      }
      if (u.pathname.endsWith('/runs')) {
        return new Response('[]', { status: 200 });
      }
      if (u.pathname === '/api/v1/schedules/sch_1' && method === 'DELETE') {
        return new Response(
          JSON.stringify({ deletedId: 'sch_1', canceledOrdersCount: 0 }),
          { status: 200 }
        );
      }
      if (u.pathname.startsWith('/api/v1/users/user_pax/preferences')) {
        return new Response(
          JSON.stringify({
            id: 'pref_1',
            appId: 'sliiu-cast',
            userId: 'user_pax',
            pushPlatform: 'auto',
            optedOutChannels: ['SMS'],
            optedOutScenes: [],
            marketingOptOut: true,
            updatedAt: new Date().toISOString()
          }),
          { status: 200 }
        );
      }
      if (u.pathname === '/api/v1/unsubscribe/verify') {
        return new Response(
          JSON.stringify({ valid: true, channel: 'EMAIL', userId: 'user_pax' }),
          { status: 200 }
        );
      }
      if (u.pathname === '/api/v1/unsubscribe/confirm') {
        return new Response(
          JSON.stringify({
            ok: true,
            action: 'UNSUBSCRIBE',
            scope: 'MARKETING'
          }),
          { status: 200 }
        );
      }
      if (u.pathname === '/api/v1/callbacks/wcb_1') {
        return new Response(
          JSON.stringify({
            id: 'wcb_1',
            appId: 'sliiu-cast',
            eventType: 'notification.delivered',
            targetUrl: `${httpProto}cb.local`,
            status: 'DELIVERED',
            payload: {},
            attemptCount: 1,
            maxAttempts: 3,
            baseBackoffMs: 1000,
            replayGeneration: 0,
            replayCount: 0,
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 200 });
    }
  });

  const preview = await client.previewCronSchedule({ cronExpr: '0 9 * * 1' });
  assert(preview.valid, 'previewCronSchedule valid');

  const created = await client.createSchedule({
    code: 'weekly_digest',
    name: 'Weekly Digest',
    cronExpr: '0 9 * * 1',
    sceneCode: 'smart_user_reach_4stage',
    targetMode: 'APP_USER_PROFILES'
  });
  assertEqual(created.id, 'sch_1', 'createSchedule id');

  await client.pauseSchedule('sch_1', { reason: 'Maintenance' });
  await client.resumeSchedule('sch_1');
  const run = await client.triggerSchedule('sch_1');
  assertEqual(run.id, 'run_1', 'triggerSchedule run_1');
  await client.listScheduleRuns('sch_1', { limit: 10 });
  const del = await client.deleteSchedule('sch_1', {
    cancelPendingBatch: false
  });
  assertEqual(del.deletedId, 'sch_1', 'deleteSchedule');

  const pref = await client.upsertUserPreferences('user_pax', {
    marketingOptOut: true,
    optedOutChannels: ['SMS']
  });
  assert(pref.marketingOptOut, 'upsertUserPreferences');
  await client.getUserPreferences('user_pax');

  const inspected = await client.inspectUnsubscribeToken('ut1.payload.sig');
  assert(inspected.valid, 'inspectUnsubscribeToken calls /unsubscribe/verify');

  const executed = await client.executeTokenUnsubscribe({
    token: 'ut1.payload.sig',
    scope: 'MARKETING'
  });
  assert(executed.ok, 'executeTokenUnsubscribe calls /unsubscribe/confirm');

  const cb = await client.getCallback('wcb_1');
  assertEqual(cb.id, 'wcb_1', 'getCallback');
  await client.listCallbacks({ status: 'FAILED' });
  await client.replayFailedCallbacks({ limit: 20 });

  assert(
    pathsCalled.some((p) =>
      p.startsWith('GET /api/v1/callbacks?appId=sliiu-cast')
    ),
    'listCallbacks scopes appId by default'
  );
}

async function main(): Promise<void> {
  await testDualEsmAndCjsSubpathExports();
  await testTenantHmacV2AndCallbackVerification();
  await testClientSendBatchAutoChunkAndTransportErgonomics();
  await testWebSocketDynamicAuthPongTimeoutOfflineAckAndBlob();
  await testSigV4AssetRacingLatencyCacheAndMultipartPostUpload();
  await testOidcVerifierSecurityHardeningAndPortalHelpers();
  await testCaptchaByteComparisonWorkerFallbackAndCustomProviderCode();
  await testTotpValidationPasskeysAndSingleflightStepUpAutoRetry();
  await testSchedulesPreferencesUnsubscribeAndCallbackParity();
  console.log('✔ @sliiu/aegis-sdk standalone unit tests passed (9/9 suites)');
}

main().catch((err) => {
  console.error(err);
  throw err;
});
