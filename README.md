# `@sliiu/aegis-sdk` · Aegis 轻量零依赖 TypeScript SDK

面向 **Node.js 20+、现代浏览器、Cloudflare Workers、Deno 与 Bun** 的零第三方运行时依赖同构 TypeScript 客户端，原生提供 **ESM (`dist/esm`) + CommonJS (`dist/cjs`) 双模块格式产物** 与 **7 个 Tree-Shakeable 子路径导出 (`exports` + `"sideEffects": false`)**，完整封装：

- **严格 Tenant Inbound HMAC-SHA256 v2 请求加签**（`X-App-Code`、`X-Timestamp`、`X-Nonce`、`X-Signature`，规范签名串 `${METHOD}\n${pathAndQuery}\n${appIdentifier}\n${timestamp}\n${nonce}\n${rawBody}`，零依赖 Web Crypto + 有界 LRU `CryptoKey` 缓存，无 v1 回退）与**出站 Webhook 状态回调验签**（`verifyWebhookCallbackSignature` 校验 `X-Notify-Timestamp` / `X-Notify-Signature`）；
- **W3C WebAuthn / FIDO2 Passkey**（浏览器 `navigator.credentials` 原生适配器、纯 Web Crypto `ECDSA P-256` + RFC 8949 CBOR 虚拟硬件通行密钥签名器、自助注册/认证门户 API 与 OAuth Passkey 令牌直换）；
- **全模态 OTP 与单飞 HTTP 428 Step-Up 二次核验**（纯 Web Crypto RFC 6238 6~8 位 `SHA-1`/`SHA-256`/`SHA-512` TOTP 动态口令、国际国码短信/邮箱/TOTP/恢复码 OAuth 令牌直换、按 `action` 单飞去重的 `onStepUpRequired` HTTP 428 自动拦截并携带 `X-Step-Up-Token` 无感重试、下游业务 `verifyStepUpToken`）；
- **多厂商 CAPTCHA 人机验证与 Web Worker 零阻塞 PoW 求解**（Turnstile / 极验 v4 / reCAPTCHA v3 / hCaptcha / 阿里云 2.0 / 腾讯云天御 / 纯字节比对 ALTCHA `SHA-256` PoW 算力求解 `solveAltchaPowChallenge` + 浏览器内联 `Blob` Worker `solveAltchaPowInWorker` + 动态 `providerCode` 发现与 `cpt1.*` 通行证核销）；
- **标准 OpenID Connect 1.0 / OAuth 2.1**（PKCE `S256`、M2M `client_credentials`、RFC 8628 设备码授权与核验、RFC 7662 `introspect`、RP-Initiated `end_session`，以及严格校验 RFC 9068 `typ: 'at+jwt'`、过滤 `use: 'sig'` JWK、支持单键容错与请求超时的纯 Web Crypto `ES256`/`RS256` `OidcJwtVerifier.verifyAccessToken`）；
- **五渠道单条/批量容灾触达、Cron 周期调度任务管理、用户通知偏好与免登录 `ut1.*` 令牌退订、站内信 WebSocket 实时订阅（支持动态 OIDC Access Token 自动刷新与浏览器 `HttpOnly` SSO Cookie 鉴权、心跳 Pong 超时断链重连、离线已读回执队列与 `Blob` 帧解码），以及 12 云对象存储双模式上传（`PUT` / Multipart `POST`）与兼容 SigV4 私有签名的 `Range: bytes=0-0` 最快副本竞速**。

## 双模块支持 (ESM + CommonJS) 与按需子路径导出

`@sliiu/aegis-sdk` 同时发布标准 ESM 与 CommonJS 产物（附带独立 `.d.ts` 类型声明），各子路径均可独立按需导入以最小化前端打包体积：

| 子路径入口 | 核心职责与代表导出 |
| --- | --- |
| `@sliiu/aegis-sdk` | 全量主入口（汇总导出下方全部模块与 Base64/UTF-8 工具） |
| `@sliiu/aegis-sdk/client` | `AegisClient`、`createAegisClient`、`AegisApiError`、`StepUpRequiredError`、`STEP_UP_TOKEN_HEADER`（及兼容别名 `NotifyClient`、`createNotifyClient`） |
| `@sliiu/aegis-sdk/oidc` | `OidcJwtVerifier`、`createOidcJwtVerifier`、`generatePkcePair`、`fetchOidcClientCredentialsToken`、`verifyOidcStepUpOtp`、Passkey WebAuthn 与 RFC 6238 TOTP 工具集 |
| `@sliiu/aegis-sdk/captcha` | `solveAltchaPowChallenge`、`solveAltchaPowInWorker` 及多厂商 CAPTCHA 载荷与决策类型 |
| `@sliiu/aegis-sdk/ws` | `InAppSubscriptionClient`、`toWebSocketUrl`（动态令牌/Cookie 鉴权、Pong 超时探活与离线 ACK 缓冲） |
| `@sliiu/aegis-sdk/hmac` | `buildHmacAuthHeaders`、`signTenantHmacRequest`、`buildTenantHmacCanonicalPayload`、`generateHmacNonce`、`TENANT_HMAC_NONCE_REGEX`、`verifyWebhookCallbackSignature` |
| `@sliiu/aegis-sdk/types` | 纯 TypeScript 领域与请求/响应类型定义（编译后零运行时开销） |

```ts
// ESM 按需子路径导入
import { createAegisClient, StepUpRequiredError } from '@sliiu/aegis-sdk/client';
import { createOidcJwtVerifier, generatePkcePair } from '@sliiu/aegis-sdk/oidc';
import { solveAltchaPowChallenge, solveAltchaPowInWorker } from '@sliiu/aegis-sdk/captcha';
import { InAppSubscriptionClient, toWebSocketUrl } from '@sliiu/aegis-sdk/ws';
import { buildHmacAuthHeaders, verifyWebhookCallbackSignature } from '@sliiu/aegis-sdk/hmac';
import type { NotificationOrder, RecurringSchedule, UserPreference } from '@sliiu/aegis-sdk/types';

// CommonJS 同样完整支持所有子路径
// const { createAegisClient } = require('@sliiu/aegis-sdk/client');
// const { buildHmacAuthHeaders, verifyWebhookCallbackSignature } = require('@sliiu/aegis-sdk/hmac');
```

## Tenant Inbound HMAC v2 请求加签 vs 出站 Webhook 状态回调验签

Aegis 严格区分**租户入站 API 请求签名（HMAC v2）**与**网关出站状态回调签名**：

1. **租户入站 API 请求鉴权（Strict Tenant Inbound HMAC-SHA256 v2，无 v1 回退）**：
   - 当 `AegisClient` 配置了 `signingSecret` + `appCode`（或手动调用 `buildHmacAuthHeaders`）时，每次请求自动生成满足 `/^[A-Za-z0-9_-]{16,128}$/` 的 CSPRNG 随机 `X-Nonce`（重试时亦会自动重新生成全新 Nonce），并注入以下 4 个请求头：
     - `X-App-Code`: 租户应用 `appCode`（或 `appId`）
     - `X-Timestamp`: 毫秒级 Unix 时间戳字符串
     - `X-Nonce`: 16~128 位单次防重放随机串（服务端 Redis/内存原子锁拦截重放）
     - `X-Signature`: 对以下 **6 行规范负载**计算的十六进制小写 `HMAC-SHA256` 摘要：
       ```text
       ${METHOD}\n${pathAndQuery}\n${appIdentifier}\n${timestamp}\n${nonce}\n${rawBody}
       ```
2. **出站 Webhook 状态回调验签（`verifyWebhookCallbackSignature` / `aegis.verifyCallback`）**：
   - 当 Aegis 网关向租户应用的 `webhookCallbackUrl` 推送投递状态事件时，使用 `X-Notify-Timestamp` 与 `X-Notify-Signature`（签名串为 `${timestamp}.${rawBody}`）加签。业务接收端可直接调用 `verifyWebhookCallbackSignature` 进行 Web Crypto `crypto.subtle.verify` 恒定时间验签与时间窗防重放校验：

```ts
import {
  buildHmacAuthHeaders,
  verifyWebhookCallbackSignature
} from '@sliiu/aegis-sdk/hmac';

// A. 手动构造入站 Tenant HMAC v2 请求头（使用 AegisClient 时由内部自动完成）
const inboundHeaders = await buildHmacAuthHeaders({
  appIdentifier: 'sliiu-cast',
  signingSecret: process.env.AEGIS_SIGNING_SECRET!,
  method: 'POST',
  pathAndQuery: '/api/v1/notifications/send?dryRun=false',
  rawBody: JSON.stringify(payload)
});
// -> { 'X-App-Code', 'X-Timestamp', 'X-Nonce', 'X-Signature' }

// B. 在业务 Webhook 接收路由中校验 Aegis 出站状态回调签名
const verified = await verifyWebhookCallbackSignature({
  signingSecret: process.env.AEGIS_SIGNING_SECRET!,
  rawBody: reqRawBodyString,
  headers: req.headers,
  maxSkewMs: 5 * 60 * 1000
});
if (!verified.valid) {
  throw new Error(`Invalid Aegis callback: ${verified.reason}`);
}
console.log(verified.callbackId, verified.eventType, verified.attempt);
```

## 核心能力速览

```ts
import { createAegisClient } from '@sliiu/aegis-sdk/client';
import { solveAltchaPowInWorker } from '@sliiu/aegis-sdk/captcha';
import {
  createOidcJwtVerifier,
  fetchOidcClientCredentialsToken,
  verifyOidcStepUpOtp
} from '@sliiu/aegis-sdk/oidc';

// 1. 初始化 Aegis 客户端（支持 Tenant HMAC v2、单飞 OIDC Access Token、API Key 或浏览器 credentials: 'include' Cookie）
const aegis = createAegisClient({
  baseUrl: process.env.AEGIS_BASE_URL!,
  appCode: 'sliiu-cast',
  maxRetries: 2, // 幂等请求在 429/502/503/504 时自动指数退避重试并重新签发全新 X-Nonce
  accessToken: async () => {
    const m2m = await fetchOidcClientCredentialsToken({
      issuerBaseUrl: process.env.AEGIS_ISSUER_URL!,
      clientId: 'sliiu-pay-m2m',
      clientSecret: process.env.OIDC_M2M_SECRET!,
      scope: ['notify:send', 'assets:write', 'captcha:verify']
    });
    return m2m.access_token;
  },
  // 单飞拦截 HTTP 428 Precondition Required 挑战，获取 stp1.* 后自动附加 X-Step-Up-Token 无感重试原请求
  onStepUpRequired: async (challenge) => {
    const res = await verifyOidcStepUpOtp({
      issuerBaseUrl: process.env.AEGIS_ISSUER_URL!,
      accessToken: currentUserJwt,
      method: 'totp',
      code: await promptUserTotpCode(challenge.actionLabel),
      action: challenge.action
    });
    return res.stepUpToken;
  }
});

// 2. 纯 Web Crypto OidcJwtVerifier 离线验签（严格校验 RFC 9068 typ: 'at+jwt'、use: 'sig' JWK 与受众/权限域）
const jwtVerifier = createOidcJwtVerifier({
  issuer: process.env.AEGIS_ISSUER_URL!,
  audience: 'sliiu-cast',
  timeoutMs: 5000
});
const verifiedJwt = await jwtVerifier.verifyAccessToken(incomingBearerToken, {
  requiredScopes: ['notify:send']
});

// 3. 浏览器 Web Worker 零主线程阻塞求解自托管 ALTCHA SHA-256 PoW 挑战（无 Worker 环境自动平滑回退）
const widget = await aegis.getCaptchaWidgetConfig({ sceneCode: 'login' });
if (widget.selected?.powChallenge) {
  const solved = await solveAltchaPowInWorker(widget.selected.powChallenge);
  await aegis.verifyCaptcha({
    sceneCode: 'login',
    providerCode: widget.selected.providerCode,
    token: solved.token
  });
}

// 4. Cron 周期调度任务、用户通知偏好管理与免登录 ut1.* 退订令牌核验/执行
const cronPreview = await aegis.previewCronSchedule({
  cronExpr: '0 9 * * 1-5',
  timezone: 'Asia/Shanghai',
  count: 3
});
const schedule = await aegis.createSchedule({
  code: 'weekday_creator_digest',
  name: '工作日早报推送',
  presetType: 'CUSTOM',
  cronExpr: cronPreview.cronExpr,
  timezone: 'Asia/Shanghai',
  sceneCode: 'smart_user_reach_4stage',
  targetMode: 'EXPLICIT_LIST',
  recipients: [{ userId: verifiedJwt.claims.sub }],
  variables: { title: '今日待办汇总' }
});
await aegis.pauseSchedule(schedule.id);
await aegis.resumeSchedule(schedule.id);

await aegis.upsertUserPreferences(verifiedJwt.claims.sub, {
  email: 'pax@aegis.local',
  timezone: 'Asia/Shanghai',
  optedOutChannels: ['SMS']
});
const unsubInfo = await aegis.inspectUnsubscribeToken(incomingUt1Token);
if (unsubInfo.valid) {
  await aegis.executeTokenUnsubscribe({
    token: incomingUt1Token,
    scope: 'SCENE',
    action: 'UNSUBSCRIBE'
  });
}

// 5. 多云物料直传（自动适配 PUT / Multipart POST 与 120s 独立上传超时）+ SigV4 安全的最快副本竞速
const asset = await aegis.uploadAssetDirect({
  code: 'monthly_report_pdf',
  fileName: 'report.pdf',
  mimeType: 'application/pdf',
  data: pdfUint8Array
});
const fastest = await aegis.resolveFastestAssetUrl(asset.code, {
  zone: 'CN_MAINLAND',
  channel: 'EMAIL'
});

// 6. 站内信 WebSocket 实时订阅（每次连接/重连动态刷新 OIDC JWT，未传令牌时自动复用浏览器同源/跨域 SSO Cookie）
const sub = aegis.subscribeInApp({
  userId: verifiedJwt.claims.sub,
  accessToken: async () => getFreshUserOidcAccessToken(), // 浏览器 Cookie 模式可省略此项
  autoPullUnreadOnConnect: true,
  queueOfflineAcks: true,
  onNotification: (msg) => {
    sub.sendReadAck(msg.id); // 离线断网期间调用亦会自动入队，重连握手后即刻冲刷回执阻断付费短信降级
  }
});
```
