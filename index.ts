import express, { Request, Response, NextFunction } from 'express';
import http from 'http';
import crypto from 'crypto';
import zlib from 'zlib';
import fs from 'fs';
import path from 'path';
import { Readable } from 'stream';
// @ts-ignore
import { server as wispServer } from '@mercuryworkshop/wisp-js';
import { getDeltaMathHtml } from './src/deltamath';

const app = express();
app.set('trust proxy', 1);
const PORT: number = Number(process.env.PORT) || 3000;

const jsonParser = express.json();
const urlencodedParser = express.urlencoded({ extended: true });
const rawParser = express.raw({ type: '*/*', limit: '15mb' });

app.use((req: Request, res: Response, next: NextFunction) => {
  if (req.path.startsWith('/api/')) {
    jsonParser(req, res, (err) => (err ? next(err) : urlencodedParser(req, res, next)));
  } else if (req.method !== 'GET' && req.method !== 'HEAD') {
    rawParser(req, res, next);
  } else {
    next();
  }
});

app.use(express.static('public'));
app.use('/src/assets/images', express.static('src/assets/images'));
app.use('/static', (req: Request, res: Response) => {
  res.redirect(`https://www.deltamath.com/static${req.url}`);
});

// Session store with comprehensive Cookie Jar & Quick Login state
interface TwoStepChallengeState {
  userId: number;
  mediaType: string;
  ticket: string;
  accountName?: string;
}

interface GenericChallengeState {
  id: string;
  type: string;
  metadataBase64: string;
  replayId?: string;
  replayType?: string;
  replayMetadataBase64?: string;
  ctype: 'AuthToken' | 'Username';
  code?: string;
  privateKey?: string;
  username?: string;
  password?: string;
  accountName?: string;
}

interface AuthTraceEntry {
  ts: string;
  step: string;
  status?: number;
  challengeType?: string | null;
  hasCookie?: boolean;
  note?: string;
}

interface QuickLoginExchangeEntry {
  status?: string;
  completedUser?: any;
  errors?: any[];
  challenge?: { id: string; type: string; requiresInteractive: boolean };
  twoStep?: TwoStepChallengeState;
  httpStatus?: number;
  exchanging?: Promise<any>;
}

interface HbaKeyPair {
  publicKey: any;
  privateKey: any;
  clientPublicKeyB64: string;
}

interface CachedQuickCode {
  code: string;
  privateKey: string;
  expirationTime: string;
  qrUrl: string;
  createdAt: number;
}

interface UserSession {
  id: string;
  roblosecurity?: string;
  cookies: Map<string, string>;
  csrfToken?: string;
  quickLogins: Map<string, QuickLoginExchangeEntry>;
  lastQuickCode?: CachedQuickCode;
  pendingTwoStep?: TwoStepChallengeState;
  pendingChallenge?: GenericChallengeState;
  lastAuthTrace?: AuthTraceEntry[];
  hbaKeyPair?: HbaKeyPair;
  preWarmed?: boolean;
  userId?: number;
  username?: string;
  displayName?: string;
  thumbnailUrl?: string;
  robux?: number;
  lastActive: number;
}

const sessions = new Map<string, UserSession>();
const handoffTokens = new Map<string, { sessionId: string; expiresAt: number }>();
let quickLoginRateLimitUntil = 0;
const quickLoginInFlight = new Map<string, Promise<any>>();

// Periodically prune stale sessions (> 24 hours idle) and expired handoff tokens
setInterval(() => {
  const now = Date.now();
  const cutoff = now - 24 * 60 * 60 * 1000;
  for (const [id, sess] of sessions.entries()) {
    if (sess.lastActive < cutoff) {
      sessions.delete(id);
    }
  }
  for (const [token, entry] of handoffTokens.entries()) {
    if (entry.expiresAt < now) {
      handoffTokens.delete(token);
    }
  }
}, 60 * 60 * 1000).unref();

function isValidSessionId(val: unknown): val is string {
  return typeof val === 'string' && /^[a-f0-9]{24,64}$/.test(val);
}

function mintHandoffToken(sessionId: string): string {
  const handoff = crypto.randomBytes(24).toString('hex');
  handoffTokens.set(handoff, {
    sessionId,
    expiresAt: Date.now() + 60 * 1000
  });
  return handoff;
}

function getSessionWithMeta(req: Request, res?: Response): { session: UserSession; usedHandoff: boolean } {
  const cookieHeader = req.headers.cookie || '';
  const match = cookieHeader.match(/(?:^|;\s*)portal_session=([^;]+)/);
  const cookieSid = match ? decodeURIComponent(match[1]) : undefined;
  const headerSid = req.headers['x-session-id'];
  const handoffParam = typeof req.query?.__h === 'string' ? req.query.__h : undefined;

  let id: string | undefined;
  let usedHandoff = false;

  if (isValidSessionId(handoffParam)) {
    const entry = handoffTokens.get(handoffParam);
    // Single-use atomic delete regardless of expiry
    handoffTokens.delete(handoffParam);
    if (entry && entry.expiresAt > Date.now() && sessions.has(entry.sessionId)) {
      id = entry.sessionId;
      usedHandoff = true;
    }
  }

  // Prefer explicit X-Session-Id when active in memory or when cookie is missing/stale
  if (!id && isValidSessionId(headerSid)) {
    if (sessions.has(headerSid) || !isValidSessionId(cookieSid) || !sessions.has(cookieSid)) {
      id = headerSid;
    }
  }
  if (!id && isValidSessionId(cookieSid)) {
    id = cookieSid;
  }
  if (!id && isValidSessionId(headerSid)) {
    id = headerSid;
  }

  let session = id ? sessions.get(id) : undefined;
  let createdNew = false;

  if (!session) {
    id = isValidSessionId(id) ? id : crypto.randomBytes(24).toString('hex');
    session = {
      id,
      cookies: new Map<string, string>(),
      quickLogins: new Map<string, QuickLoginExchangeEntry>(),
      lastActive: Date.now()
    };
    sessions.set(id, session);
    createdNew = true;
  }

  session.lastActive = Date.now();

  if (res && (createdNew || cookieSid !== id || usedHandoff)) {
    const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
    const cookieAttrs = isHttps
      ? `portal_session=${encodeURIComponent(session.id)}; Path=/; Max-Age=2592000; HttpOnly; SameSite=None; Secure; Partitioned`
      : `portal_session=${encodeURIComponent(session.id)}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax`;
    res.setHeader('Set-Cookie', cookieAttrs);
  }

  return { session, usedHandoff };
}

function getSession(req: Request, res?: Response): UserSession {
  return getSessionWithMeta(req, res).session;
}

function getSetCookiesArray(headers: Headers): string[] {
  if (typeof (headers as any).getSetCookie === 'function') {
    return (headers as any).getSetCookie() as string[];
  }
  const raw = headers.get('set-cookie');
  return raw ? [raw] : [];
}

function parseAndStoreCookies(session: UserSession, setCookies: string[]) {
  for (const str of setCookies) {
    if (!str) continue;
    const firstPart = str.split(';')[0].trim();
    const eqIdx = firstPart.indexOf('=');
    if (eqIdx > 0) {
      const key = firstPart.slice(0, eqIdx).trim();
      const val = firstPart.slice(eqIdx + 1).trim();
      if (!val) {
        session.cookies.delete(key);
        if (key === '.ROBLOSECURITY') session.roblosecurity = undefined;
      } else {
        session.cookies.set(key, val);
        if (key === '.ROBLOSECURITY') {
          session.roblosecurity = val;
        }
      }
    }
  }
}

function buildCookieHeader(session: UserSession): string {
  const list: string[] = [];
  session.cookies.forEach((val, key) => {
    list.push(`${key}=${val}`);
  });
  if (session.roblosecurity && !session.cookies.has('.ROBLOSECURITY')) {
    list.push(`.ROBLOSECURITY=${session.roblosecurity}`);
  }
  return list.join('; ');
}

// Realistic Chrome on ChromeOS headers
const REALISTIC_CHROMEOS_HEADERS: Record<string, string> = {
  'User-Agent': 'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36',
  'Sec-Ch-Ua': '"Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99"',
  'Sec-Ch-Ua-Mobile': '?0',
  'Sec-Ch-Ua-Platform': '"Chrome OS"',
  'Accept-Language': 'en-US,en;q=0.9',
  'Origin': 'https://www.roblox.com',
  'Referer': 'https://www.roblox.com/'
};

async function ensureHbaKeyPair(session: UserSession): Promise<HbaKeyPair> {
  if (session.hbaKeyPair) return session.hbaKeyPair;
  const kp = await crypto.webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  const spki = await crypto.webcrypto.subtle.exportKey('spki', kp.publicKey);
  const clientPublicKeyB64 = Buffer.from(spki).toString('base64');
  session.hbaKeyPair = {
    publicKey: kp.publicKey,
    privateKey: kp.privateKey,
    clientPublicKeyB64
  };
  return session.hbaKeyPair;
}

async function signEcdsaP256(privateKey: any, message: string): Promise<string> {
  const bytes = new Uint8Array(message.length);
  for (let i = 0; i < message.length; i++) {
    bytes[i] = message.charCodeAt(i);
  }
  const sigBuf = await crypto.webcrypto.subtle.sign(
    { name: 'ECDSA', hash: { name: 'SHA-256' } },
    privateKey,
    bytes
  );
  return Buffer.from(sigBuf).toString('base64');
}

async function computeBoundAuthToken(
  session: UserSession,
  url: string,
  method: string,
  bodyStr?: string
): Promise<string | null> {
  try {
    const host = new URL(url).hostname.toLowerCase();
    if (
      host !== 'auth.roblox.com' &&
      host !== 'twostepverification.roblox.com' &&
      host !== 'users.roblox.com' &&
      host !== 'economy.roblox.com' &&
      host !== 'accountsettings.roblox.com'
    ) {
      return null;
    }
    const kp = await ensureHbaKeyPair(session);
    let bodyHash = '';
    if (bodyStr && bodyStr.length > 0) {
      const hashBuf = await crypto.webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(bodyStr));
      bodyHash = Buffer.from(hashBuf).toString('base64');
    }
    const ts = Math.floor(Date.now() / 1000).toString();
    const upperMethod = method.toUpperCase();
    const pathname = new URL(url).pathname;
    const str1 = [bodyHash, ts, url, upperMethod].join('|');
    const str2 = ['', ts, pathname, upperMethod].join('|');
    const [sig1, sig2] = await Promise.all([
      signEcdsaP256(kp.privateKey, str1),
      signEcdsaP256(kp.privateKey, str2)
    ]);
    return ['v1', bodyHash, ts, sig1, sig2].join('|');
  } catch {
    return null;
  }
}

async function preWarmRobloxSession(session: UserSession): Promise<void> {
  if (session.preWarmed && session.cookies.has('GuestData')) return;
  try {
    const res = await fetch('https://www.roblox.com/login', {
      headers: {
        ...REALISTIC_CHROMEOS_HEADERS,
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      }
    });
    parseAndStoreCookies(session, getSetCookiesArray(res.headers));
    const html = await res.text();
    const csrfMatch = html.match(/<meta[^>]*name=["']csrf-token["'][^>]*data-token=["']([^"']+)["']/i);
    if (csrfMatch?.[1] && !session.csrfToken) {
      session.csrfToken = csrfMatch[1];
    }
    session.preWarmed = true;
  } catch {
    // Non-fatal pre-warm fallback
  }
}

async function generateSecureAuthIntent(session: UserSession): Promise<{
  clientPublicKey: string;
  clientEpochTimestamp: number;
  serverNonce: string;
  saiSignature: string;
} | null> {
  try {
    const kp = await ensureHbaKeyPair(session);
    const cookieStr = buildCookieHeader(session);
    const nonceRes = await fetch('https://apis.roblox.com/hba-service/v1/getServerNonce', {
      headers: {
        ...REALISTIC_CHROMEOS_HEADERS,
        ...(cookieStr ? { Cookie: cookieStr } : {})
      }
    });
    parseAndStoreCookies(session, getSetCookiesArray(nonceRes.headers));
    if (!nonceRes.ok) return null;
    const serverNonce = (await nonceRes.json()) as string;
    if (!serverNonce || typeof serverNonce !== 'string') return null;

    const clientEpochTimestamp = Math.floor(Date.now() / 1000);
    const payloadStr = [kp.clientPublicKeyB64, clientEpochTimestamp, serverNonce].join('|');
    const saiSignature = await signEcdsaP256(kp.privateKey, payloadStr);
    return {
      clientPublicKey: kp.clientPublicKeyB64,
      clientEpochTimestamp,
      serverNonce,
      saiSignature
    };
  } catch {
    return null;
  }
}

async function robloxFetchWithCsrf(
  url: string,
  session: UserSession,
  options: { method?: string; body?: string; extraHeaders?: Record<string, string>; maxCsrfRetries?: number } = {}
): Promise<globalThis.Response> {
  const method = options.method || 'POST';
  const maxRetries = options.maxCsrfRetries ?? 2;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
      ...REALISTIC_CHROMEOS_HEADERS,
      ...(options.extraHeaders || {})
    };
    const cookieStr = buildCookieHeader(session);
    if (cookieStr) {
      headers['Cookie'] = cookieStr;
    }
    if (session.csrfToken && !headers['x-csrf-token']) {
      headers['x-csrf-token'] = session.csrfToken;
    }
    if (!headers['x-bound-auth-token']) {
      const bat = await computeBoundAuthToken(session, url, method, options.body);
      if (bat) {
        headers['x-bound-auth-token'] = bat;
      }
    }

    const upstreamRes = await fetch(url, {
      method,
      headers,
      body: options.body
    });

    parseAndStoreCookies(session, getSetCookiesArray(upstreamRes.headers));

    const newCsrf = upstreamRes.headers.get('x-csrf-token');
    if (newCsrf) {
      session.csrfToken = newCsrf;
    }

    // Retry on 403 CSRF challenge if Roblox supplied a fresh x-csrf-token and no generic challenge header
    if (
      upstreamRes.status === 403 &&
      newCsrf &&
      !upstreamRes.headers.get('rblx-challenge-id') &&
      attempt < maxRetries
    ) {
      // Force fresh csrf header on next loop
      if (options.extraHeaders) {
        delete options.extraHeaders['x-csrf-token'];
      }
      continue;
    }

    return upstreamRes;
  }

  throw new Error('Exhausted CSRF retries');
}

// Helper: Refresh Roblox user profile
async function refreshUserProfile(session: UserSession) {
  if (!session.roblosecurity) return;
  try {
    const userRes = await fetch('https://users.roblox.com/v1/users/authenticated', {
      headers: {
        'Cookie': `.ROBLOSECURITY=${session.roblosecurity}`,
        ...REALISTIC_CHROMEOS_HEADERS
      }
    });

    if (userRes.ok) {
      const userData = (await userRes.json()) as { id: number; name: string; displayName: string };
      session.userId = userData.id;
      session.username = userData.name;
      session.displayName = userData.displayName;

      const thumbRes = await fetch(
        `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${userData.id}&size=150x150&format=Png&isCircular=true`
      );
      if (thumbRes.ok) {
        const thumbData = (await thumbRes.json()) as { data: Array<{ imageUrl: string }> };
        if (thumbData.data && thumbData.data[0]) {
          session.thumbnailUrl = thumbData.data[0].imageUrl;
        }
      }

      const currencyRes = await fetch(`https://economy.roblox.com/v1/users/${userData.id}/currency`, {
        headers: { 'Cookie': `.ROBLOSECURITY=${session.roblosecurity}` }
      });
      if (currencyRes.ok) {
        const cur = (await currencyRes.json()) as { robux: number };
        session.robux = cur.robux;
      }
    }
  } catch {
    // ignore transient profile errors
  }
}

function serializeUser(session: UserSession, fallbackName?: string) {
  return {
    id: session.userId,
    username: session.username || fallbackName,
    displayName: session.displayName || session.username || fallbackName,
    thumbnailUrl: session.thumbnailUrl,
    robux: session.robux
  };
}

// SSRF protection for proxy routes
function isSafePublicUrl(urlStr: string): URL | null {
  let parsed: URL;
  try {
    parsed = new URL(urlStr.startsWith('http://') || urlStr.startsWith('https://') ? urlStr : `https://${urlStr}`);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.startsWith('127.') ||
    host.startsWith('10.') ||
    host.startsWith('192.168.') ||
    host.startsWith('169.254.') ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host) ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80:')
  ) {
    return null;
  }
  return parsed;
}

// 0. Mint single-use short-lived handoff token for iframe/window proxy navigation
app.post('/api/roblox/session/handoff', (req: Request, res: Response) => {
  const session = getSession(req, res);
  const handoff = mintHandoffToken(session.id);
  res.json({ handoff, sessionId: session.id });
});

function extractTwoStepChallenge(
  loginJson: any,
  retChallengeId: string | null,
  retChallengeType: string | null,
  retChallengeMetadata: string | null,
  fallbackAccountName?: string
): TwoStepChallengeState | null {
  if (loginJson?.twoStepVerificationData?.ticket && loginJson?.user?.id) {
    return {
      userId: Number(loginJson.user.id),
      mediaType: String(loginJson.twoStepVerificationData.mediaType || 'Authenticator'),
      ticket: String(loginJson.twoStepVerificationData.ticket),
      accountName: loginJson.user.name || fallbackAccountName
    };
  }

  if (retChallengeType === 'twostepverification' && retChallengeMetadata) {
    try {
      const decoded = JSON.parse(Buffer.from(retChallengeMetadata, 'base64').toString('utf8'));
      const uid = Number(decoded?.userId || loginJson?.user?.id);
      const cid = String(decoded?.challengeId || retChallengeId || '');
      if (uid && cid) {
        return {
          userId: uid,
          mediaType: String(decoded?.mediaType || 'Authenticator'),
          ticket: cid,
          accountName: loginJson?.user?.name || fallbackAccountName
        };
      }
    } catch {
      // fallback to generic challenge handling
    }
  }

  return null;
}

function recordAuthTrace(session: UserSession, entry: Omit<AuthTraceEntry, 'ts'>) {
  if (!session.lastAuthTrace) session.lastAuthTrace = [];
  session.lastAuthTrace.push({
    ts: new Date().toISOString(),
    ...entry
  });
  if (session.lastAuthTrace.length > 20) {
    session.lastAuthTrace.shift();
  }
}

async function solveTimeLockPuzzle(nStr: string, aStr: string, tNum: number): Promise<string | null> {
  if (!nStr || !aStr || !Number.isFinite(tNum) || tNum <= 0 || tNum > 5_000_000) {
    return null;
  }
  const n = BigInt(nStr);
  if (n <= 1n) return null;
  let cur = BigInt(aStr) % n;
  const chunk = 50_000;
  for (let done = 0; done < tNum; ) {
    const end = Math.min(tNum, done + chunk);
    for (; done < end; done++) {
      cur = (cur * cur) % n;
    }
    if (done < tNum) {
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
  }
  return cur.toString();
}

async function trySolveProofOfWorkOnServer(
  session: UserSession,
  challengeId: string,
  challengeType: string,
  metadataBase64: string
): Promise<{
  solvedAll: boolean;
  nextChallengeId: string;
  nextChallengeType: string;
  nextMetadataBase64: string;
  finalMetadataJson: string;
} | null> {
  try {
    const rawMeta = JSON.parse(Buffer.from(metadataBase64, 'base64').toString('utf8'));
    const powSessionId = String(rawMeta?.sessionId || rawMeta?.sessionID || '').trim();
    if (!powSessionId) return null;

    const cookieStr = buildCookieHeader(session);
    const puzzleRes = await fetch(
      `https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle?sessionID=${encodeURIComponent(powSessionId)}`,
      {
        headers: {
          ...REALISTIC_CHROMEOS_HEADERS,
          Accept: 'application/json',
          ...(cookieStr ? { Cookie: cookieStr } : {})
        }
      }
    );
    parseAndStoreCookies(session, getSetCookiesArray(puzzleRes.headers));
    if (!puzzleRes.ok) return null;

    const puzzleJson = (await puzzleRes.json().catch(() => null)) as any;
    const artifacts = puzzleJson?.artifacts || rawMeta?.artifacts;
    const tNum = Number(artifacts?.T);
    const solution = await solveTimeLockPuzzle(String(artifacts?.N || ''), String(artifacts?.A || ''), tNum);
    if (!solution) return null;

    const submitRes = await robloxFetchWithCsrf(
      'https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle',
      session,
      {
        method: 'POST',
        body: JSON.stringify({ sessionID: powSessionId, solution }),
        maxCsrfRetries: 2
      }
    );
    const submitJson = (await submitRes.json().catch(() => null)) as any;
    if (!submitRes.ok || !submitJson?.answerCorrect || !submitJson?.redemptionToken) {
      recordAuthTrace(session, {
        step: 'pow-server-submit',
        status: submitRes.status,
        note: submitJson?.errors?.[0]?.message || 'PoW answer rejected'
      });
      return null;
    }

    const powMetaJson = JSON.stringify({
      sessionId: powSessionId,
      redemptionToken: submitJson.redemptionToken
    });

    const contRes = await robloxFetchWithCsrf('https://apis.roblox.com/challenge/v1/continue', session, {
      method: 'POST',
      body: JSON.stringify({
        challengeId,
        challengeType,
        challengeMetadata: powMetaJson
      }),
      maxCsrfRetries: 2
    });
    const contJson = (await contRes.json().catch(() => null)) as any;
    const nextType = String(contJson?.challengeType || '').trim();
    const nextId = String(contJson?.challengeId || challengeId).trim();
    const finalMetaJson =
      typeof contJson?.challengeMetadata === 'string' && contJson.challengeMetadata.length > 0
        ? contJson.challengeMetadata
        : powMetaJson;

    recordAuthTrace(session, {
      step: 'pow-server-continue',
      status: contRes.status,
      challengeType: nextType || 'done'
    });

    if (!contRes.ok) return null;

    return {
      solvedAll: nextType === '',
      nextChallengeId: nextId,
      nextChallengeType: nextType,
      nextMetadataBase64: Buffer.from(finalMetaJson, 'utf8').toString('base64'),
      finalMetadataJson: finalMetaJson
    };
  } catch {
    return null;
  }
}

async function processLoginExchangeResponse(
  session: UserSession,
  loginRes: globalThis.Response,
  loginJson: any,
  context: {
    ctype: 'AuthToken' | 'Username';
    code?: string;
    privateKey?: string;
    username?: string;
    password?: string;
    accountName?: string;
    entry?: QuickLoginExchangeEntry;
    stepLabel: string;
    skipServerPow?: boolean;
  }
): Promise<Record<string, any>> {
  const retChallengeId = loginRes.headers.get('rblx-challenge-id');
  const retChallengeType = loginRes.headers.get('rblx-challenge-type');
  const retChallengeMetadata = loginRes.headers.get('rblx-challenge-metadata');

  recordAuthTrace(session, {
    step: context.stepLabel,
    status: loginRes.status,
    challengeType: retChallengeType,
    hasCookie: !!session.roblosecurity,
    note: loginJson?.errors?.[0]?.message || (loginJson?.twoStepVerificationData ? '2SV' : undefined)
  });

  if (session.roblosecurity) {
    session.pendingTwoStep = undefined;
    session.pendingChallenge = undefined;
    await refreshUserProfile(session);
    const user = serializeUser(session, loginJson?.user?.name || context.accountName || context.username);
    if (context.ctype === 'AuthToken') {
      recordPortalActivity(session, {
        kind: 'roblox',
        action: 'Roblox Quick Sign-In',
        target: session.username || user.username || context.accountName || 'Roblox User',
        detail: 'Quick Log In'
      });
    }
    if (context.entry) {
      context.entry.completedUser = user;
      context.entry.challenge = undefined;
      context.entry.twoStep = undefined;
      context.entry.status = 'Validated';
    }
    return {
      status: 'Validated',
      success: true,
      user
    };
  }

  const twoStep = extractTwoStepChallenge(
    loginJson,
    retChallengeId,
    retChallengeType,
    retChallengeMetadata,
    context.accountName || context.username
  );

  if (twoStep) {
    session.pendingTwoStep = twoStep;
    session.pendingChallenge = undefined;
    if (context.entry) {
      context.entry.twoStep = twoStep;
      context.entry.challenge = undefined;
      context.entry.status = 'Validated';
    }
    return {
      status: 'Validated',
      success: false,
      httpStatus: loginRes.status,
      twoStep,
      accountName: twoStep.accountName,
      errors: [
        {
          message: `Enter your ${twoStep.mediaType} 2-Step Verification code to finish signing in.`
        }
      ]
    };
  }

  if (loginJson?.identityVerificationLoginTicket) {
    return {
      status: 'Validated',
      success: false,
      httpStatus: loginRes.status,
      errors: [
        {
          message: 'Roblox requires ID/account verification before signing into this account.'
        }
      ]
    };
  }

  if (retChallengeId && retChallengeType && retChallengeMetadata) {
    let replayId: string | undefined;
    let replayType: string | undefined;
    let replayMetadataBase64: string | undefined;

    if (retChallengeType === 'proofofwork' && !context.skipServerPow) {
      const powSolved = await trySolveProofOfWorkOnServer(
        session,
        retChallengeId,
        retChallengeType,
        retChallengeMetadata
      );
      if (powSolved) {
        if (powSolved.solvedAll) {
          const sai = await generateSecureAuthIntent(session);
          const retryPayload: Record<string, unknown> =
            context.ctype === 'AuthToken'
              ? { ctype: 'AuthToken', cvalue: context.code, password: context.privateKey }
              : { ctype: 'Username', cvalue: context.username, password: context.password };
          if (sai) retryPayload.secureAuthenticationIntent = sai;

          const retryRes = await robloxFetchWithCsrf('https://auth.roblox.com/v2/login', session, {
            method: 'POST',
            body: JSON.stringify(retryPayload),
            extraHeaders: {
              'rblx-challenge-id': retChallengeId,
              'rblx-challenge-type': retChallengeType,
              'rblx-challenge-metadata': powSolved.nextMetadataBase64
            },
            maxCsrfRetries: 2
          });
          const retryJson = await retryRes.json().catch(() => null);
          return processLoginExchangeResponse(session, retryRes, retryJson, {
            ...context,
            skipServerPow: true,
            stepLabel: `${context.stepLabel}-after-pow`
          });
        } else if (powSolved.nextChallengeType && powSolved.nextMetadataBase64) {
          replayId = powSolved.nextChallengeId;
          replayType = powSolved.nextChallengeType;
          replayMetadataBase64 = powSolved.nextMetadataBase64;
        }
      }
    }

    session.pendingChallenge = {
      id: retChallengeId,
      type: retChallengeType,
      metadataBase64: retChallengeMetadata,
      replayId,
      replayType,
      replayMetadataBase64,
      ctype: context.ctype,
      code: context.code,
      privateKey: context.privateKey,
      username: context.username,
      password: context.password,
      accountName: context.accountName
    };
    const displayType = replayType || retChallengeType;
    const challengeInfo = {
      id: retChallengeId,
      type: displayType,
      requiresInteractive: true
    };
    if (context.entry) {
      context.entry.challenge = challengeInfo;
      context.entry.status = 'Validated';
    }
    return {
      status: 'Validated',
      success: false,
      httpStatus: loginRes.status,
      challenge: challengeInfo,
      errors: loginJson?.errors || [
        {
          message: `Complete Roblox verification (${displayType}) to finish signing in.`
        }
      ]
    };
  }

  return {
    status: 'Validated',
    success: false,
    httpStatus: loginRes.status,
    errors: loginJson?.errors || [
      {
        message: `Roblox returned HTTP ${loginRes.status} without a session cookie.`
      }
    ]
  };
}

// 1. Quick Login: Create code & QR key
app.post('/api/roblox/quick-login/create', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  const force = Boolean(req.body?.force || req.query?.force === '1');

  if (!force && session.lastQuickCode && Date.now() - session.lastQuickCode.createdAt < 60_000) {
    res.json({
      success: true,
      sessionId: session.id,
      code: session.lastQuickCode.code,
      privateKey: session.lastQuickCode.privateKey,
      expirationTime: session.lastQuickCode.expirationTime,
      qrUrl: session.lastQuickCode.qrUrl,
      cached: true
    });
    return;
  }

  const remainingCooldownMs = quickLoginRateLimitUntil - Date.now();
  if (remainingCooldownMs > 0) {
    const retryAfterSeconds = Math.max(1, Math.ceil(remainingCooldownMs / 1000));
    res.json({
      success: false,
      rateLimited: true,
      retryAfterSeconds,
      error: `Roblox temporarily rate-limited Quick Log In from this server. Try Password Sign-In, Cookie Login, or wait ${retryAfterSeconds}s and refresh.`,
      sessionId: session.id
    });
    return;
  }

  const existingPromise = quickLoginInFlight.get(session.id);
  if (existingPromise) {
    try {
      const payload = await existingPromise;
      res.json(payload);
    } catch (err: any) {
      res.status(500).json({ error: 'Internal server error', details: err?.message || String(err) });
    }
    return;
  }

  const runCreate = async () => {
    await Promise.all([preWarmRobloxSession(session), ensureHbaKeyPair(session)]);
    let response = await robloxFetchWithCsrf('https://apis.roblox.com/auth-token-service/v1/login/create', session, {
      method: 'POST',
      body: '{}'
    });

    if (response.status === 429) {
      const retryHdr = Number(response.headers.get('retry-after')) || 5;
      if (retryHdr > 0 && retryHdr <= 2) {
        await new Promise((r) => setTimeout(r, retryHdr * 1000 + 150));
        response = await robloxFetchWithCsrf('https://apis.roblox.com/auth-token-service/v1/login/create', session, {
          method: 'POST',
          body: '{}'
        });
      }
    }

    if (response.status === 429) {
      const retryAfterSeconds = Math.min(Math.max(Number(response.headers.get('retry-after')) || 5, 5), 30);
      quickLoginRateLimitUntil = Date.now() + retryAfterSeconds * 1000;
      return {
        success: false,
        rateLimited: true,
        retryAfterSeconds,
        error: `Roblox temporarily rate-limited Quick Log In from this server. Use Password Sign-In or Cookie Login, or click Refresh Code in ${retryAfterSeconds}s.`,
        sessionId: session.id
      };
    }

    if (!response.ok) {
      const text = await response.text();
      return {
        success: false,
        error: 'Could not generate a Quick Log In code right now. Use Password Sign-In or Cookie Login.',
        details: text,
        sessionId: session.id
      };
    }

    const data = (await response.json()) as {
      code: string;
      privateKey: string;
      expirationTime: string;
      imagePath?: string;
    };

    const rawQrUrl = `https://apis.roblox.com/auth-token-service${
      data.imagePath || `/v1/login/qr-code-image?key=${encodeURIComponent(data.privateKey)}&code=${encodeURIComponent(data.code)}`
    }`;

    const qrUrl = `/proxy?url=${encodeURIComponent(rawQrUrl)}`;
    session.lastQuickCode = {
      code: data.code,
      privateKey: data.privateKey,
      expirationTime: data.expirationTime,
      qrUrl,
      createdAt: Date.now()
    };

    console.log(`[QuickLogin] code created session=${session.id.slice(0, 8)}... cookies=${session.cookies.size}`);

    return {
      success: true,
      sessionId: session.id,
      code: data.code,
      privateKey: data.privateKey,
      expirationTime: data.expirationTime,
      qrUrl
    };
  };

  const promise = runCreate().finally(() => {
    quickLoginInFlight.delete(session.id);
  });
  quickLoginInFlight.set(session.id, promise);

  try {
    const payload = await promise;
    res.json(payload);
  } catch (err: any) {
    res.status(500).json({ error: 'Internal server error', details: err?.message || String(err) });
  }
});

// 2. Quick Login: Status check and automatic session exchange
app.post('/api/roblox/quick-login/status', async (req: Request, res: Response) => {
  const { code, privateKey, challengeId, challengeType, verificationCode } = req.body || {};
  if (!code || !privateKey) {
    res.status(400).json({ error: 'Missing code or privateKey' });
    return;
  }

  const session = getSession(req, res);

  try {
    const existing = session.quickLogins.get(code);
    if (existing?.completedUser && session.roblosecurity) {
      res.json({
        sessionId: session.id,
        status: 'Validated',
        success: true,
        user: existing.completedUser
      });
      return;
    }

    if (existing?.twoStep && !challengeId) {
      res.json({
        sessionId: session.id,
        status: 'Validated',
        success: false,
        twoStep: existing.twoStep,
        accountName: existing.twoStep.accountName,
        errors: [
          {
            message: `Enter your ${existing.twoStep.mediaType} 2-Step Verification code to finish Quick Log In.`
          }
        ]
      });
      return;
    }

    if (existing?.challenge && !challengeId) {
      res.json({
        sessionId: session.id,
        status: 'Validated',
        success: false,
        challenge: existing.challenge,
        errors: [
          {
            message: `Complete Roblox verification (${existing.challenge.type}) to finish Quick Log In.`
          }
        ]
      });
      return;
    }

    if (existing?.exchanging && !challengeId) {
      const result = await existing.exchanging;
      res.json({ sessionId: session.id, ...result });
      return;
    }

    // If resolving a generic challenge on an already-validated code, exchange directly
    let statusData: { status: string; accountName?: string; accountPictureUrl?: string };
    if (challengeId) {
      statusData = { status: 'Validated', accountName: existing?.completedUser?.username || existing?.twoStep?.accountName };
    } else {
      const statusResponse = await robloxFetchWithCsrf(
        'https://apis.roblox.com/auth-token-service/v1/login/status',
        session,
        {
          method: 'POST',
          body: JSON.stringify({ code, privateKey })
        }
      );

      if (!statusResponse.ok) {
        const errBody = await statusResponse.json().catch(async () => ({ message: await statusResponse.text().catch(() => '') }));
        const errCode = errBody?.errors?.[0]?.code;
        const errMsg = errBody?.errors?.[0]?.message || errBody?.message || `HTTP ${statusResponse.status}`;
        recordAuthTrace(session, { step: 'quick-status', status: statusResponse.status, note: errMsg });
        console.warn(`[QuickLogin] status failed http=${statusResponse.status} msg=${errMsg}`);
        if (statusResponse.status === 400 || statusResponse.status === 404 || /expired|invalid|codeinvalid/i.test(String(errMsg) + String(errCode))) {
          res.json({
            sessionId: session.id,
            status: 'Cancelled',
            error: 'Quick Log In code expired or invalid. Generate a new code.',
            errors: errBody?.errors || [{ message: errMsg }]
          });
          return;
        }
        res.status(statusResponse.status).json({
          sessionId: session.id,
          error: 'Status check failed',
          errors: errBody?.errors || [{ message: errMsg }]
        });
        return;
      }

      statusData = (await statusResponse.json()) as {
        status: string;
        accountName?: string;
        accountPictureUrl?: string;
      };
    }

    if (statusData.status === 'Cancelled' || statusData.status === 'Expired' || statusData.status === 'Invalid' || statusData.status === 'CodeInvalid') {
      res.json({
        sessionId: session.id,
        status: 'Cancelled',
        error: `Quick Log In code ${statusData.status.toLowerCase()}. Click New Code.`
      });
      return;
    }

    if (statusData.status === 'Validated') {
      const entry: QuickLoginExchangeEntry = existing || {};
      session.quickLogins.set(code, entry);

      const exchangePromise = (async () => {
        await preWarmRobloxSession(session);
        const sai = await generateSecureAuthIntent(session);

        const extraHeaders: Record<string, string> = {};
        if (challengeId) {
          extraHeaders['rblx-challenge-id'] = challengeId;
          extraHeaders['rblx-challenge-type'] = challengeType || 'twostepverification';
        }

        const loginPayload: Record<string, unknown> = {
          ctype: 'AuthToken',
          cvalue: code,
          password: privateKey
        };
        if (sai) {
          loginPayload.secureAuthenticationIntent = sai;
        }
        if (verificationCode) {
          loginPayload.verificationCode = verificationCode;
        }

        const loginRes = await robloxFetchWithCsrf('https://auth.roblox.com/v2/login', session, {
          method: 'POST',
          body: JSON.stringify(loginPayload),
          extraHeaders,
          maxCsrfRetries: 2
        });

        const loginJson = await loginRes.json().catch(() => null);
        console.log(
          `[QuickLogin] status=Validated v2/login=${loginRes.status} hasCookie=${!!session.roblosecurity} hasSai=${!!sai} challengeType=${loginRes.headers.get('rblx-challenge-type') || 'none'} has2SV=${!!(loginJson && loginJson.twoStepVerificationData)}`
        );

        return processLoginExchangeResponse(session, loginRes, loginJson, {
          ctype: 'AuthToken',
          code,
          privateKey,
          accountName: statusData.accountName,
          entry,
          stepLabel: 'quick-v2-login'
        });
      })();

      entry.exchanging = exchangePromise;
      try {
        const result = await exchangePromise;
        res.json({ sessionId: session.id, ...result });
      } finally {
        entry.exchanging = undefined;
      }
      return;
    }

    res.json({ sessionId: session.id, ...statusData });
  } catch (err: any) {
    res.status(500).json({
      sessionId: session.id,
      error: 'Status check exception',
      details: err?.message || String(err)
    });
  }
});

// 2b. Complete 2-Step Verification (Email / Authenticator) after Quick Login or Password Login
app.post('/api/roblox/two-step/verify', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  const body = req.body || {};

  const verificationCode = typeof body.code === 'string' ? body.code.trim() : '';
  const uid = Number(body.userId || session.pendingTwoStep?.userId);
  const ticket = String(body.ticket || session.pendingTwoStep?.ticket || '').trim();
  const mediaType = String(body.mediaType || session.pendingTwoStep?.mediaType || 'Authenticator').trim();
  const accountName = session.pendingTwoStep?.accountName;

  if (!uid || !Number.isFinite(uid) || !ticket || !verificationCode) {
    res.status(400).json({
      sessionId: session.id,
      success: false,
      errors: [{ message: 'Verification code, userId, and challenge ticket are required.' }]
    });
    return;
  }

  const mediaPath = /email/i.test(mediaType) ? 'email' : 'authenticator';

  try {
    const verifyRes = await robloxFetchWithCsrf(
      `https://twostepverification.roblox.com/v1/users/${uid}/challenges/${mediaPath}/verify`,
      session,
      {
        method: 'POST',
        body: JSON.stringify({
          challengeId: ticket,
          actionType: 'Login',
          code: verificationCode
        }),
        maxCsrfRetries: 2
      }
    );

    const verifyJson = await verifyRes.json().catch(() => null);
    console.log(`[TwoStep] verify/${mediaPath} http=${verifyRes.status} hasToken=${!!verifyJson?.verificationToken}`);

    if (!verifyRes.ok || !verifyJson?.verificationToken) {
      res.status(verifyRes.status || 400).json({
        sessionId: session.id,
        success: false,
        errors: verifyJson?.errors || [{ message: 'Invalid or expired 2-Step Verification code.' }]
      });
      return;
    }

    const sai = await generateSecureAuthIntent(session);
    const completeBody: Record<string, unknown> = {
      challengeId: ticket,
      verificationToken: verifyJson.verificationToken,
      rememberDevice: true
    };
    if (sai) {
      completeBody.secureAuthenticationIntent = sai;
    }

    const completeRes = await robloxFetchWithCsrf(
      `https://auth.roblox.com/v3/users/${uid}/two-step-verification/login`,
      session,
      {
        method: 'POST',
        body: JSON.stringify(completeBody),
        maxCsrfRetries: 2
      }
    );

    const completeJson = await completeRes.json().catch(() => null);
    console.log(`[TwoStep] login http=${completeRes.status} hasCookie=${!!session.roblosecurity}`);

    if (session.roblosecurity) {
      session.pendingTwoStep = undefined;
      for (const entry of session.quickLogins.values()) {
        if (entry.twoStep?.ticket === ticket) {
          entry.twoStep = undefined;
        }
      }
      await refreshUserProfile(session);
      const user = serializeUser(session, accountName);
      for (const entry of session.quickLogins.values()) {
        if (!entry.completedUser) {
          entry.completedUser = user;
        }
      }
      res.json({
        sessionId: session.id,
        success: true,
        user
      });
      return;
    }

    res.status(completeRes.status || 400).json({
      sessionId: session.id,
      success: false,
      errors: completeJson?.errors || [{ message: 'Failed to exchange verification token for a Roblox session.' }]
    });
  } catch (err: any) {
    res.status(500).json({
      sessionId: session.id,
      success: false,
      errors: [{ message: err?.message || 'Two-step verification error' }]
    });
  }
});

// 2c. Complete Generic Challenge & Replay Interceptor Endpoint (for CoreRobloxUtilities.httpClient + Direct Replay)
async function executePendingChallengeLogin(
  session: UserSession,
  pending: GenericChallengeState,
  redeemedChallengeId: string,
  redeemedChallengeMetadata: string,
  stepLabel: string
) {
  await preWarmRobloxSession(session);
  const sai = await generateSecureAuthIntent(session);
  const loginPayload: Record<string, unknown> =
    pending.ctype === 'AuthToken'
      ? {
          ctype: 'AuthToken',
          cvalue: pending.code,
          password: pending.privateKey
        }
      : {
          ctype: 'Username',
          cvalue: pending.username,
          password: pending.password
        };

  if (sai) {
    loginPayload.secureAuthenticationIntent = sai;
  }

  // Always send the ORIGINAL initial rblx-challenge-type alongside the FINAL redeemed metadata
  const loginRes = await robloxFetchWithCsrf('https://auth.roblox.com/v2/login', session, {
    method: 'POST',
    body: JSON.stringify(loginPayload),
    extraHeaders: {
      'rblx-challenge-id': redeemedChallengeId || pending.id,
      'rblx-challenge-type': pending.type,
      'rblx-challenge-metadata': redeemedChallengeMetadata
    },
    maxCsrfRetries: 2
  });

  const loginJson = await loginRes.json().catch(() => null);
  console.log(
    `[Challenge] ${stepLabel} origType=${pending.type} replayType=${pending.replayType || 'none'} v2/login=${loginRes.status} hasCookie=${!!session.roblosecurity}`
  );

  const entry = pending.code ? session.quickLogins.get(pending.code) : undefined;
  return processLoginExchangeResponse(session, loginRes, loginJson, {
    ctype: pending.ctype,
    code: pending.code,
    privateKey: pending.privateKey,
    username: pending.username,
    password: pending.password,
    accountName: pending.accountName,
    entry,
    stepLabel
  });
}

app.post('/api/roblox/challenge-replay', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  const pending = session.pendingChallenge;

  res.setHeader(
    'Access-Control-Expose-Headers',
    'rblx-challenge-id, rblx-challenge-type, rblx-challenge-metadata, rblx-challenge-state'
  );

  if (!pending) {
    res.status(400).json({
      sessionId: session.id,
      success: false,
      errors: [{ message: 'No active Roblox challenge for this session. Start sign-in again.' }]
    });
    return;
  }

  const reqChallengeId = req.headers['rblx-challenge-id'] ? String(req.headers['rblx-challenge-id']).trim() : '';
  const reqChallengeMetadata = req.headers['rblx-challenge-metadata']
    ? String(req.headers['rblx-challenge-metadata']).trim()
    : '';

  // First call from CoreRobloxUtilities.httpClient: return 403 with challenge headers so Roblox UI renders & chains natively
  if (!reqChallengeId) {
    res.setHeader('rblx-challenge-id', pending.replayId || pending.id);
    res.setHeader('rblx-challenge-type', pending.replayType || pending.type);
    res.setHeader('rblx-challenge-metadata', pending.replayMetadataBase64 || pending.metadataBase64);
    res.status(200).json({
      errors: [{ code: 0, message: 'Challenge is required to authorize the request' }]
    });
    return;
  }

  // Second call from CoreRobloxUtilities.httpClient after user completes interactive challenge(s)
  try {
    const result = await executePendingChallengeLogin(
      session,
      pending,
      pending.id || reqChallengeId,
      reqChallengeMetadata || pending.replayMetadataBase64 || pending.metadataBase64,
      'challenge-replay'
    );
    res.status(200).json({ sessionId: session.id, ...result });
  } catch (err: any) {
    res.status(500).json({
      sessionId: session.id,
      success: false,
      errors: [{ message: err?.message || 'Challenge replay error' }]
    });
  }
});

app.post('/api/roblox/quick-login/complete-challenge', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  const pending = session.pendingChallenge;
  const { challengeId, challengeMetadata } = req.body || {};

  if (!pending) {
    res.status(400).json({
      sessionId: session.id,
      success: false,
      errors: [{ message: 'No active Roblox challenge for this session. Request a new code.' }]
    });
    return;
  }

  const finalChallengeId = String(pending.id || challengeId).trim();
  const finalChallengeMetadata = String(
    challengeMetadata || pending.replayMetadataBase64 || pending.metadataBase64
  ).trim();

  try {
    const result = await executePendingChallengeLogin(
      session,
      pending,
      finalChallengeId,
      finalChallengeMetadata,
      'complete-challenge'
    );
    res.json({ sessionId: session.id, ...result });
  } catch (err: any) {
    res.status(500).json({
      sessionId: session.id,
      success: false,
      errors: [{ message: err?.message || 'Challenge completion error' }]
    });
  }
});

// 2d. Sanitized Auth Diagnostics (never exposes cookies, passwords, or keys)
app.get('/api/roblox/diagnostics', (req: Request, res: Response) => {
  const session = getSession(req, res);
  res.json({
    sessionId: session.id,
    isLoggedIn: !!session.roblosecurity,
    preWarmed: !!session.preWarmed,
    hasHbaKey: !!session.hbaKeyPair,
    cookieNames: Array.from(session.cookies.keys()),
    hasPendingTwoStep: !!session.pendingTwoStep,
    pendingChallengeType: session.pendingChallenge?.type || null,
    trace: session.lastAuthTrace || []
  });
});

// 3. Direct Login (Username & Password)
app.post('/api/roblox/login', async (req: Request, res: Response) => {
  const { username, password, challengeId, challengeType, verificationCode } = req.body || {};
  if (!username || !password) {
    res.status(400).json({ error: 'Username and password are required' });
    return;
  }

  const session = getSession(req, res);

  try {
    await preWarmRobloxSession(session);
    const sai = await generateSecureAuthIntent(session);

    const extraHeaders: Record<string, string> = {};
    if (challengeId) {
      extraHeaders['rblx-challenge-id'] = challengeId;
      extraHeaders['rblx-challenge-type'] = challengeType || 'twostepverification';
    }

    const payload: Record<string, unknown> = {
      ctype: 'Username',
      cvalue: username,
      password
    };
    if (sai) {
      payload.secureAuthenticationIntent = sai;
    }
    if (verificationCode) {
      payload.verificationCode = verificationCode;
    }

    const loginRes = await robloxFetchWithCsrf('https://auth.roblox.com/v2/login', session, {
      method: 'POST',
      body: JSON.stringify(payload),
      extraHeaders,
      maxCsrfRetries: 2
    });

    const responseBody = await loginRes.json().catch(() => null);
    const result = await processLoginExchangeResponse(session, loginRes, responseBody, {
      ctype: 'Username',
      username,
      password,
      stepLabel: 'direct-v2-login'
    });

    if (result.success) {
      recordPortalActivity(session, {
        kind: 'roblox',
        action: 'Roblox Sign-In',
        target: session.username || username,
        detail: 'Direct Login'
      });
    }
    if (result.success || result.twoStep || result.challenge) {
      res.json({ sessionId: session.id, ...result });
      return;
    }

    res.status(loginRes.status).json({
      sessionId: session.id,
      success: false,
      status: loginRes.status,
      errors: result.errors || [{ message: 'Login failed. Please verify credentials or use Quick Log In.' }]
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Login error', details: err?.message || String(err) });
  }
});

// 4. Session Cookie Direct Login (.ROBLOSECURITY)
app.post('/api/roblox/cookie-login', async (req: Request, res: Response) => {
  let { cookie } = req.body || {};
  if (!cookie || typeof cookie !== 'string') {
    res.status(400).json({ error: 'Cookie is required' });
    return;
  }
  cookie = cookie.trim().replace(/^['"]|['"]$/g, '');
  if (cookie.startsWith('.ROBLOSECURITY=')) {
    cookie = cookie.replace('.ROBLOSECURITY=', '');
  }

  const session = getSession(req, res);
  session.roblosecurity = cookie;
  session.cookies.set('.ROBLOSECURITY', cookie);

  try {
    await refreshUserProfile(session);
    if (!session.userId) {
      session.roblosecurity = undefined;
      session.cookies.delete('.ROBLOSECURITY');
      res.status(401).json({ error: 'Invalid or expired Roblox cookie. Please verify and try again.' });
      return;
    }

    recordPortalActivity(session, {
      kind: 'roblox',
      action: 'Roblox Cookie Sign-In',
      target: session.username || String(session.userId),
      detail: 'Cookie Auth'
    });

    res.json({
      sessionId: session.id,
      success: true,
      user: serializeUser(session)
    });
  } catch (err: any) {
    res.status(500).json({ error: 'Cookie verification error', details: err?.message || String(err) });
  }
});

// 5. Session Status
app.get('/api/roblox/session', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  if (session.roblosecurity && !session.username) {
    await refreshUserProfile(session);
  }
  res.json({
    sessionId: session.id,
    isLoggedIn: !!session.roblosecurity,
    user: session.roblosecurity ? serializeUser(session) : null
  });
});

// 6. Logout
app.post('/api/roblox/logout', (req: Request, res: Response) => {
  const session = getSession(req, res);
  session.roblosecurity = undefined;
  session.cookies.clear();
  session.quickLogins.clear();
  session.csrfToken = undefined;
  delete session.userId;
  delete session.username;
  delete session.displayName;
  delete session.thumbnailUrl;
  delete session.robux;
  res.json({ success: true, sessionId: session.id });
});

// 7. GN Math Full Catalog & Game Asset Endpoints
interface GnZone {
  id: number;
  name: string;
  cover?: string;
  url: string;
  author?: string;
  special?: string[];
  featured?: boolean;
}

let cachedZones: { data: GnZone[]; fetchedAt: number } | null = null;
const ZONES_TTL_MS = 30 * 60 * 1000;

app.get('/api/gn-math/zones', async (_req: Request, res: Response) => {
  try {
    if (cachedZones && Date.now() - cachedZones.fetchedAt < ZONES_TTL_MS) {
      res.json({ zones: cachedZones.data });
      return;
    }

    const upstream = await fetch('https://raw.githubusercontent.com/gn-math/assets/main/zones.json');
    if (!upstream.ok) {
      throw new Error(`HTTP ${upstream.status}`);
    }
    const rawZones = (await upstream.json()) as GnZone[];
    const cleaned = rawZones
      .filter((z) => z && z.id !== -1 && z.url && !z.url.includes('discord.gg'))
      .map((z) => {
        const resolvedUrl = z.url.startsWith('{HTML_URL}/')
          ? `/gn-math/html/${encodeURIComponent(z.url.slice('{HTML_URL}/'.length))}`
          : z.url;
        const resolvedCover =
          z.cover && z.cover.startsWith('{COVER_URL}/')
            ? `/gn-math/covers/${encodeURIComponent(z.cover.slice('{COVER_URL}/'.length))}`
            : z.cover;
        return {
          id: z.id,
          name: z.name,
          url: resolvedUrl,
          cover: resolvedCover,
          author: z.author,
          special: z.special || [],
          featured: !!z.featured
        };
      });

    cachedZones = { data: cleaned, fetchedAt: Date.now() };
    res.json({ zones: cleaned });
  } catch (err: any) {
    if (cachedZones) {
      res.json({ zones: cachedZones.data });
      return;
    }
    res.status(502).json({ error: 'Could not load GN Math catalog', details: err?.message || String(err) });
  }
});

app.get('/gn-math/html/:file', async (req: Request, res: Response) => {
  const file = String(req.params.file || '');
  if (!/^[a-zA-Z0-9._-]+$/.test(file)) {
    res.status(400).send('Invalid file name');
    return;
  }
  try {
    const upstream = await fetch(`https://raw.githubusercontent.com/gn-math/html/main/${encodeURIComponent(file)}`);
    if (!upstream.ok) {
      res.setHeader('X-Portal-Blocked', '1');
      res.status(200).type('text/html; charset=utf-8').send(renderBlockedRedirectPage(req.originalUrl, `GN Math asset blocked or unavailable (HTTP ${upstream.status})`));
      return;
    }
    let text = await upstream.text();
    recordPortalActivity(getSession(req, res), {
      kind: 'play',
      action: 'Loaded Game',
      target: file.replace(/\.html$/i, ''),
      detail: 'GN Math Asset'
    });
    if (file.endsWith('.html') || text.includes('<html') || text.includes('<!DOCTYPE') || text.includes('<!doctype')) {
      if (file === '868-F3.html' || file === '785-upd3.html' || /boomlings\.com|_gdProxyUrl|__gdProxyBases/i.test(text)) {
        text = injectGdHtmlBridges(text);
      }
      res.type('text/html; charset=utf-8').send(text);
    } else {
      res.type('text/plain; charset=utf-8').send(text);
    }
  } catch (err: any) {
    res.setHeader('X-Portal-Blocked', '1');
    res.status(200).type('text/html; charset=utf-8').send(renderBlockedRedirectPage(req.originalUrl, `GN Math fetch blocked: ${err?.message || String(err)}`));
  }
});

app.get('/gn-math/covers/:file', async (req: Request, res: Response) => {
  const file = String(req.params.file || '');
  if (!/^[a-zA-Z0-9._-]+$/.test(file)) {
    res.status(400).send('Invalid cover name');
    return;
  }
  try {
    const upstream = await fetch(`https://raw.githubusercontent.com/gn-math/covers/main/${encodeURIComponent(file)}`);
    if (!upstream.ok) {
      res.status(upstream.status).end();
      return;
    }
    const contentType = upstream.headers.get('content-type') || 'image/png';
    const buf = Buffer.from(await upstream.arrayBuffer());
    res.setHeader('Content-Type', contentType);
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.send(buf);
  } catch {
    res.status(502).end();
  }
});

// 7B. Grand Theft Auto Collection (Allowlisted ROM/ISO/JSDOS Streamer, Covers & Player)
interface GtaTitleConfig {
  slug: string;
  name: string;
  shortTitle: string;
  subtitle: string;
  year: string;
  platform: string;
  city: string;
  engine: 'emulatorjs' | 'jsdos';
  core?: 'gb' | 'gba' | 'nds' | 'psx';
  needsPsxBios?: boolean;
  romUrl: string;
  palette: [string, string, string];
  desc: string;
}

export const GTA_PSX_BIOS_URL = 'https://archive.org/download/scph5501_20260218_2338/scph5501.zip';

export const GTA_TITLES: Record<string, GtaTitleConfig> = {
  'gta-1-dos': {
    slug: 'gta-1-dos',
    name: 'Grand Theft Auto (DOS 3Dfx)',
    shortTitle: 'GTA',
    subtitle: '1997 PC EDITION',
    year: '1997',
    platform: 'PC 3Dfx',
    city: 'Liberty · Vice · San Andreas',
    engine: 'jsdos',
    romUrl: 'https://br.cdn.dos.zone/published/br.ayccfy.GTA_3Dfx.jsdos',
    palette: ['#f59e0b', '#451a03', '#fde68a'],
    desc: 'Original 1997 top-down PC edition with 3Dfx acceleration'
  },
  'gta-london-dos': {
    slug: 'gta-london-dos',
    name: 'Grand Theft Auto: London 1969 (DOS)',
    shortTitle: 'GTA',
    subtitle: 'LONDON 1969 · PC',
    year: '1999',
    platform: 'PC 3Dfx',
    city: 'London, 1969',
    engine: 'jsdos',
    romUrl: 'https://br.cdn.dos.zone/published/br.zrneyu.GTA_London3Dfx.jsdos',
    palette: ['#10b981', '#064e3b', '#a7f3d0'],
    desc: 'Swinging sixties London expansion mission pack (PC 3Dfx)'
  },
  'gta-1-ps1': {
    slug: 'gta-1-ps1',
    name: 'Grand Theft Auto (PS1)',
    shortTitle: 'GTA',
    subtitle: 'PLAYSTATION',
    year: '1997',
    platform: 'PS1',
    city: 'Liberty · Vice · San Andreas',
    engine: 'emulatorjs',
    core: 'psx',
    needsPsxBios: true,
    romUrl: 'https://archive.org/download/grand-theft-auto_20250425/Grand%20Theft%20Auto.ISO',
    palette: ['#ea580c', '#431407', '#fed7aa'],
    desc: 'Classic PlayStation edition of the original Grand Theft Auto'
  },
  'gta-london-ps1': {
    slug: 'gta-london-ps1',
    name: 'Grand Theft Auto: London 1969 (PS1)',
    shortTitle: 'GTA',
    subtitle: 'LONDON 1969 · PS1',
    year: '1999',
    platform: 'PS1',
    city: 'London, 1969',
    engine: 'emulatorjs',
    core: 'psx',
    needsPsxBios: true,
    romUrl: 'https://archive.org/download/grand-theft-auto-london-1969_202504/Grand%20Theft%20Auto%20London%201969.iso',
    palette: ['#059669', '#022c22', '#6ee7b7'],
    desc: 'London 1969 PlayStation mission pack'
  },
  'gta-2-ps1': {
    slug: 'gta-2-ps1',
    name: 'Grand Theft Auto 2 (PS1)',
    shortTitle: 'GTA 2',
    subtitle: 'ANYWHERE CITY · PS1',
    year: '1999',
    platform: 'PS1',
    city: 'Anywhere City',
    engine: 'emulatorjs',
    core: 'psx',
    needsPsxBios: true,
    romUrl: 'https://archive.org/download/psx_gta2/playstationdisc.chd',
    palette: ['#e11d48', '#4c0519', '#fda4af'],
    desc: 'Retro-futuristic crime syndicates & respect system on PlayStation'
  },
  'gta-1-gbc': {
    slug: 'gta-1-gbc',
    name: 'Grand Theft Auto (GBC)',
    shortTitle: 'GTA',
    subtitle: 'GAME BOY COLOR',
    year: '1999',
    platform: 'GBC',
    city: 'Liberty · Vice · San Andreas',
    engine: 'emulatorjs',
    core: 'gb',
    romUrl: 'https://archive.org/download/grand-theft-auto-game-boy-gbc-enhanced/Grand%20Theft%20Auto%20GameBoy%20%28GBC%20enhanced%29.zip',
    palette: ['#d97706', '#291504', '#fcd34d'],
    desc: 'Fast-loading handheld Game Boy Color edition'
  },
  'gta-2-gbc': {
    slug: 'gta-2-gbc',
    name: 'Grand Theft Auto 2 (GBC)',
    shortTitle: 'GTA 2',
    subtitle: 'GAME BOY COLOR',
    year: '2000',
    platform: 'GBC',
    city: 'Anywhere City',
    engine: 'emulatorjs',
    core: 'gb',
    romUrl: 'https://archive.org/download/NINTENDO.GAME.BOY.COLOR/Grand%20Theft%20Auto%202.7z',
    palette: ['#db2777', '#3b0724', '#f9a8d4'],
    desc: 'Fast-loading Game Boy Color port of GTA 2'
  },
  'gta-advance': {
    slug: 'gta-advance',
    name: 'Grand Theft Auto Advance (GBA)',
    shortTitle: 'GTA',
    subtitle: 'ADVANCE · GBA',
    year: '2004',
    platform: 'GBA',
    city: 'Liberty City',
    engine: 'emulatorjs',
    core: 'gba',
    romUrl: 'https://archive.org/download/GrandTheftAutoAdvance/Grand%20Theft%20Auto%20Advance%20%28U%29.gba',
    palette: ['#0284c7', '#082f49', '#7dd3fc'],
    desc: 'Liberty City prequel featuring Mike on Game Boy Advance'
  },
  'gta-chinatown-wars': {
    slug: 'gta-chinatown-wars',
    name: 'Grand Theft Auto: Chinatown Wars (DS)',
    shortTitle: 'GTA',
    subtitle: 'CHINATOWN WARS · DS',
    year: '2009',
    platform: 'Nintendo DS',
    city: 'Liberty City',
    engine: 'emulatorjs',
    core: 'nds',
    romUrl: 'https://archive.org/download/grand-theft-auto-chinatown-wars_202602/Grand%20Theft%20Auto%20-%20Chinatown%20Wars%20%28Europe%29%20%28En%2CFr%2CDe%2CEs%2CIt%29.nds',
    palette: ['#dc2626', '#450a0a', '#fde047'],
    desc: 'Award-winning Nintendo DS Liberty City triad story'
  }
};

function escapeXml(str: string): string {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function streamAllowlistedAsset(req: Request, res: Response, upstreamUrl: string, allowRange: boolean = true) {
  const controller = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) controller.abort();
  });

  try {
    const reqHeaders: Record<string, string> = {
      'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36',
      'accept-encoding': 'identity'
    };
    if (allowRange && typeof req.headers.range === 'string' && req.headers.range) {
      reqHeaders['range'] = req.headers.range;
    }

    const upstream = await fetch(upstreamUrl, {
      method: req.method === 'HEAD' ? 'HEAD' : 'GET',
      headers: reqHeaders,
      redirect: 'follow',
      signal: controller.signal
    });

    if (!upstream.ok && upstream.status !== 206) {
      res.status(upstream.status).send(`Upstream ROM error: HTTP ${upstream.status}`);
      return;
    }

    const upstreamEncoded = !!upstream.headers.get('content-encoding');
    res.status(upstream.status);
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.setHeader('Access-Control-Expose-Headers', 'Content-Length, Content-Range, Accept-Ranges');
    res.setHeader('Cache-Control', 'public, max-age=86400');

    const copyHeaders = upstreamEncoded
      ? ['etag', 'last-modified']
      : ['content-length', 'content-range', 'accept-ranges', 'etag', 'last-modified'];
    for (const h of copyHeaders) {
      const v = upstream.headers.get(h);
      if (v) res.setHeader(h, v);
    }
    res.setHeader('Accept-Ranges', allowRange && !upstreamEncoded ? (upstream.headers.get('accept-ranges') || 'bytes') : 'none');
    res.setHeader('Content-Type', 'application/octet-stream');

    if (req.method === 'HEAD' || !upstream.body) {
      res.end();
      return;
    }

    const nodeStream = Readable.fromWeb(upstream.body as any);
    nodeStream.on('error', () => {
      if (!res.headersSent) res.status(502).end();
      else res.end();
    });
    nodeStream.pipe(res);
  } catch (err: any) {
    if (err?.name === 'AbortError') return;
    if (!res.headersSent) {
      res.status(502).send(`Asset stream failed: ${err?.message || String(err)}`);
    } else {
      res.end();
    }
  }
}

app.options(['/gta/rom/:slug', '/gta/bios/psx'], (_req: Request, res: Response) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Range');
  res.status(204).end();
});

app.all('/gta/rom/:slug', async (req: Request, res: Response) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.status(405).end();
    return;
  }
  const slug = String(req.params.slug || '');
  const entry = GTA_TITLES[slug];
  if (!entry) {
    res.status(404).send('Unknown GTA title');
    return;
  }
  await streamAllowlistedAsset(req, res, entry.romUrl, entry.engine !== 'jsdos');
});

app.all('/gta/bios/psx', async (req: Request, res: Response) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.status(405).end();
    return;
  }
  await streamAllowlistedAsset(req, res, GTA_PSX_BIOS_URL);
});

export function renderGtaCoverSvg(entry: GtaTitleConfig): string {
  const [accent, deep, hi] = entry.palette;
  const uid = entry.slug.replace(/[^a-z0-9]/gi, '');
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 480 270" width="480" height="270">
  <defs>
    <linearGradient id="bg_${uid}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#090d16"/>
      <stop offset="55%" stop-color="${deep}"/>
      <stop offset="100%" stop-color="#06080e"/>
    </linearGradient>
    <radialGradient id="glow_${uid}" cx="78%" cy="22%" r="55%">
      <stop offset="0%" stop-color="${accent}" stop-opacity="0.48"/>
      <stop offset="100%" stop-color="${accent}" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="480" height="270" fill="url(#bg_${uid})"/>
  <rect width="480" height="270" fill="url(#glow_${uid})"/>
  <path d="M0 270 L0 212 L28 212 L28 175 L64 175 L64 198 L96 198 L96 148 L138 148 L138 186 L168 186 L168 134 L214 134 L214 176 L246 176 L246 155 L292 155 L292 195 L328 195 L328 124 L376 124 L376 168 L416 168 L416 144 L452 144 L452 192 L480 192 L480 270 Z" fill="#05070d" opacity="0.88"/>
  <rect x="28" y="28" width="94" height="24" rx="4" fill="${accent}" opacity="0.22" stroke="${accent}" stroke-opacity="0.55" stroke-width="1"/>
  <text x="75" y="44" text-anchor="middle" font-family="system-ui, -apple-system, sans-serif" font-size="11" font-weight="800" letter-spacing="1.4" fill="${hi}">${escapeXml(entry.platform.toUpperCase())}</text>
  <text x="452" y="45" text-anchor="end" font-family="ui-monospace, monospace" font-size="12" font-weight="700" letter-spacing="1.5" fill="${hi}" opacity="0.85">${escapeXml(entry.year)}</text>
  <text x="28" y="132" font-family="Impact, 'Arial Black', system-ui, sans-serif" font-size="68" font-weight="900" letter-spacing="2" fill="#ffffff" stroke="#05070d" stroke-width="6" paint-order="stroke">${escapeXml(entry.shortTitle)}</text>
  <text x="30" y="166" font-family="system-ui, -apple-system, sans-serif" font-size="18" font-weight="900" letter-spacing="2.2" fill="${hi}">${escapeXml(entry.subtitle)}</text>
  <line x1="28" y1="226" x2="452" y2="226" stroke="${accent}" stroke-opacity="0.35" stroke-width="1"/>
  <text x="28" y="248" font-family="system-ui, -apple-system, sans-serif" font-size="12" font-weight="600" letter-spacing="0.8" fill="#cbd5e1">${escapeXml(entry.city)}</text>
</svg>`;
}

export function renderGtaPlayerHtml(entry: GtaTitleConfig, options?: { staticMode?: boolean }): string {
  const staticMode = Boolean(options && options.staticMode);
  const safeTitle = escapeXml(entry.name);
  const romSrc = staticMode ? entry.romUrl : `/gta/rom/${entry.slug}`;
  const biosSrc = staticMode ? GTA_PSX_BIOS_URL : '/gta/bios/psx';
  if (entry.engine === 'jsdos') {
    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${safeTitle}</title>
  <link rel="stylesheet" href="https://v8.js-dos.com/latest/js-dos.css" />
  <style>
    html, body, #dos {
      width: 100%;
      height: 100%;
      margin: 0;
      padding: 0;
      overflow: hidden;
      background: #05070c;
      color: #f8fafc;
      font-family: system-ui, -apple-system, sans-serif;
    }
    .dos-hud {
      position: fixed;
      top: 10px;
      right: 12px;
      z-index: 30;
      padding: 5px 10px;
      border-radius: 6px;
      background: rgba(9, 13, 22, 0.78);
      border: 1px solid rgba(255, 255, 255, 0.14);
      font-size: 11px;
      font-weight: 600;
      color: #cbd5e1;
      pointer-events: none;
    }
  </style>
</head>
<body>
  <div id="dos"></div>
  <div class="dos-hud">${escapeXml(entry.name)} · Click canvas for keyboard focus</div>
  <script src="https://v8.js-dos.com/latest/js-dos.js"></script>
  <script>
    (function() {
      var el = document.getElementById('dos');
      var props = Dos(el, {
        url: ${JSON.stringify(romSrc)},
        pathPrefix: 'https://v8.js-dos.com/latest/emulators/'
      });
      if (props) {
        if (typeof props.setTheme === 'function') props.setTheme('dark');
        if (typeof props.setNoCloud === 'function') props.setNoCloud(true);
        if (typeof props.setKiosk === 'function') props.setKiosk(true);
        if (typeof props.setAutoStart === 'function') props.setAutoStart(true);
      }
      window.addEventListener('click', function() {
        var canvas = el.querySelector('canvas');
        if (canvas && canvas.focus) canvas.focus();
      });
    })();
  </script>
</body>
</html>`;
  }

  const biosLine = entry.needsPsxBios ? `window.EJS_biosUrl = ${JSON.stringify(biosSrc)};` : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${safeTitle}</title>
  <style>
    html, body {
      width: 100%;
      height: 100%;
      margin: 0;
      padding: 0;
      overflow: hidden;
      background: #05070c;
    }
    #game {
      width: 100%;
      height: 100%;
    }
  </style>
</head>
<body>
  <div id="game"></div>
  <script>
    window.EJS_player = '#game';
    window.EJS_core = ${JSON.stringify(entry.core || 'gba')};
    window.EJS_gameName = ${JSON.stringify(entry.name)};
    window.EJS_gameUrl = ${JSON.stringify(romSrc)};
    window.EJS_pathtodata = 'https://cdn.emulatorjs.org/stable/data/';
    window.EJS_startOnLoaded = true;
    window.EJS_color = ${JSON.stringify(entry.palette[0])};
    ${biosLine}
  </script>
  <script src="https://cdn.emulatorjs.org/stable/data/loader.js"></script>
</body>
</html>`;
}

app.get('/gta/cover/:slug', (req: Request, res: Response) => {
  const slug = String(req.params.slug || '');
  const entry = GTA_TITLES[slug];
  if (!entry) {
    res.status(404).end();
    return;
  }
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.send(renderGtaCoverSvg(entry));
});

app.get('/gta/play/:slug', (req: Request, res: Response) => {
  const slug = String(req.params.slug || '');
  const entry = GTA_TITLES[slug];
  if (!entry) {
    res.status(404).send('Unknown GTA title');
    return;
  }

  recordPortalActivity(getSession(req, res), {
    kind: 'play',
    action: 'Played GTA',
    target: entry.name,
    detail: 'GTA Collection'
  });

  res.type('text/html; charset=utf-8').send(renderGtaPlayerHtml(entry, { staticMode: false }));
});

// 8. Geometry Dash Boomlings Server & Asset Proxy (/__proxy?url=... and /__gd_api/*)
const BOOMLINGS_WORKERS = [
  'https://boomlings.ale7208.workers.dev/?url=',
  'https://boomlings.ale728.workers.dev/?url=',
  'https://boomlings.ale720.workers.dev/?url=',
  'https://gdwasmproxy.sutinognic.workers.dev/proxy.php?url=',
  'https://boomlings.1783206-8bb.workers.dev/?url=',
  'https://boomlings.ivan-makarov12341.workers.dev/?url=',
  'https://boomlings.c22622395.workers.dev/?url='
];

function buildGdHacksHeadHooks(): string {
  return `
      (function() {
        if (window.__GD_HACKS_HEAD__) return;
        window.__GD_HACKS_HEAD__ = true;

        var STORAGE_KEY = 'gd_portal_hacks_v1';
        var DEFAULTS = {
          speed: 1,
          audioSync: true,
          frozen: false,
          fpsLimit: 0,
          noAutoPause: false,
          spamActive: false,
          spamHoldKey: false,
          spamCps: 18,
          holdJump: false,
          pulseBot: false,
          pulseDuty: 50,
          pulsePeriodMs: 180,
          hudEnabled: true,
          hudCorner: 'top-left',
          dimmer: 0,
          contrast: 100,
          saturate: 100,
          hue: 0,
          invert: false,
          crispPixels: false,
          noClip: false,
          noClipAccuracy: true,
          showHitboxes: false,
          hitboxesOnDeath: false,
          showHitboxTrail: false,
          solidWave: false,
          instantRespawn: false,
          practiceMusicSync: false,
          startPosSwitcher: true,
          smartStartPos: true,
          macroBot: false,
          disableShake: false,
          showFPS: false,
          showCPS: false,
          showPercentage: true,
          percentageDecimals: 2
        };

        var state = {};
        for (var k in DEFAULTS) state[k] = DEFAULTS[k];
        try {
          var savedRaw = localStorage.getItem(STORAGE_KEY);
          if (savedRaw) {
            var parsed = JSON.parse(savedRaw);
            if (parsed && typeof parsed === 'object') {
              for (var sk in DEFAULTS) {
                if (typeof parsed[sk] === typeof DEFAULTS[sk]) state[sk] = parsed[sk];
              }
            }
          }
        } catch (_) {}
        state.frozen = false;
        state.spamActive = false;
        state.holdJump = false;
        state.pulseBot = false;
        window.__gdHacksState = state;
        window.__gdHacksDefaults = DEFAULTS;
        window.__gdHacksSave = function() {
          try {
            var copy = {};
            for (var key in DEFAULTS) copy[key] = state[key];
            copy.frozen = false;
            copy.spamActive = false;
            copy.holdJump = false;
            copy.pulseBot = false;
            localStorage.setItem(STORAGE_KEY, JSON.stringify(copy));
          } catch (_) {}
        };

        var origPerfNow = performance.now.bind(performance);
        var origDateNow = Date.now.bind(Date);
        var origRaf = window.requestAnimationFrame.bind(window);
        var origCancelRaf = window.cancelAnimationFrame.bind(window);
        window.__gdRealPerfNow = origPerfNow;
        window.__gdRealDateNow = origDateNow;
        window.__gdRealRaf = origRaf;

        function isWebDashersEngine() {
          if (typeof window.noClip !== 'undefined' || typeof window.speedHack !== 'undefined' || typeof window._gameScene !== 'undefined') return true;
          try {
            if (document.querySelector('script[src*="game-scene"],script[src*="player.js"]')) return true;
          } catch (_) {}
          return false;
        }
        window.__gdIsWebDashers = isWebDashersEngine;

        var lastRealPerf = origPerfNow();
        var virtPerf = lastRealPerf;
        var lastRealDate = origDateNow();
        var virtDate = lastRealDate;
        var pendingStepMs = 0;

        function advanceClocks() {
          var realP = origPerfNow();
          var dp = realP - lastRealPerf;
          if (dp < 0) dp = 0;
          lastRealPerf = realP;

          var realD = origDateNow();
          var dd = realD - lastRealDate;
          if (dd < 0) dd = 0;
          lastRealDate = realD;

          if (pendingStepMs > 0) {
            virtPerf += pendingStepMs;
            virtDate += pendingStepMs;
            pendingStepMs = 0;
          } else if (!state.frozen) {
            var mult = isWebDashersEngine() ? 1 : (Number(state.speed) || 1);
            if (mult < 0.1) mult = 0.1;
            if (mult > 5) mult = 5;
            virtPerf += dp * mult;
            virtDate += dd * mult;
          }
        }

        try {
          Object.defineProperty(performance, 'now', {
            configurable: true,
            writable: true,
            value: function() {
              advanceClocks();
              return virtPerf;
            }
          });
        } catch (_) {
          performance.now = function() {
            advanceClocks();
            return virtPerf;
          };
        }

        Date.now = function() {
          advanceClocks();
          return Math.floor(virtDate);
        };

        window.__gdStepFrame = function() {
          if (!state.frozen) state.frozen = true;
          var stepFps = state.fpsLimit >= 60 && state.fpsLimit <= 360 ? state.fpsLimit : 60;
          pendingStepMs = 1000 / stepFps;
          advanceClocks();
          if (typeof window.__gdHacksSyncAudio === 'function') window.__gdHacksSyncAudio();
          if (typeof window.__gdHacksRefreshUi === 'function') window.__gdHacksRefreshUi();
        };

        // Audio speed sync (tracks all AudioBufferSourceNode instances + GD __gdAudio channels)
        var activeAudioSources = new Set();
        var baseRateMap = typeof WeakMap !== 'undefined' ? new WeakMap() : null;

        function currentAudioRate() {
          if (state.frozen) return 0.0001;
          if (!state.audioSync) return 1;
          var s = Number(state.speed) || 1;
          return Math.max(0.1, Math.min(4, s));
        }

        window.__gdHacksSyncAudio = function() {
          var mult = currentAudioRate();
          activeAudioSources.forEach(function(src) {
            try {
              var base = (baseRateMap && baseRateMap.has(src)) ? baseRateMap.get(src) : 1;
              if (src.playbackRate) src.playbackRate.value = Math.max(0.0001, base * mult);
            } catch (_) {}
          });
          try {
            var au = window.Module && window.Module.__gdAudio;
            if (au && au.channels) {
              var ids = Object.keys(au.channels);
              for (var i = 0; i < ids.length; i++) {
                var ch = au.channels[ids[i]];
                if (ch && ch.src && ch.src.playbackRate) {
                  var basePitch = Number(ch.pitch) || 1;
                  ch.src.playbackRate.value = Math.max(0.0001, basePitch * mult);
                }
              }
            }
          } catch (_) {}
        };

        var abProto = window.AudioBufferSourceNode && window.AudioBufferSourceNode.prototype;
        if (abProto && typeof abProto.start === 'function' && !abProto.start.__gdHacksAudio) {
          var origAudioStart = abProto.start;
          var wrappedAudioStart = function() {
            try {
              var baseVal = (this.playbackRate && typeof this.playbackRate.value === 'number') ? this.playbackRate.value : 1;
              if (baseRateMap) baseRateMap.set(this, baseVal);
              activeAudioSources.add(this);
              var self = this;
              var cleanup = function() { activeAudioSources.delete(self); };
              if (typeof this.addEventListener === 'function') {
                this.addEventListener('ended', cleanup, { once: true });
              }
              var mult = currentAudioRate();
              if (this.playbackRate && mult !== 1) {
                this.playbackRate.value = Math.max(0.0001, baseVal * mult);
              }
            } catch (_) {}
            return origAudioStart.apply(this, arguments);
          };
          wrappedAudioStart.__gdHacksAudio = true;
          abProto.start = wrappedAudioStart;
        }

        // FPS Bypass & live FPS tracker
        var liveFps = 0;
        var fpsFrames = 0;
        var fpsWindowStart = origPerfNow();
        var nextBypassTime = origPerfNow();
        var bypassRafIdSeq = 900000;
        var bypassRafTimers = Object.create(null);

        function tickFpsSample(nowReal) {
          fpsFrames++;
          var elapsed = nowReal - fpsWindowStart;
          if (elapsed >= 400) {
            liveFps = Math.round((fpsFrames * 1000) / elapsed);
            fpsFrames = 0;
            fpsWindowStart = nowReal;
          }
        }

        window.__gdGetLiveFps = function() {
          return liveFps;
        };

        window.requestAnimationFrame = function(cb) {
          var limit = Number(state.fpsLimit) || 0;
          if (limit > 0 && isWebDashersEngine()) {
            var id = ++bypassRafIdSeq;
            var targetMs = limit >= 999 ? 2 : Math.max(1, 1000 / limit);
            var now = origPerfNow();
            if (nextBypassTime < now - targetMs * 2) nextBypassTime = now;
            var delay = Math.max(0, nextBypassTime + targetMs - now);
            nextBypassTime = now + delay;
            bypassRafTimers[id] = setTimeout(function() {
              delete bypassRafTimers[id];
              var rn = origPerfNow();
              tickFpsSample(rn);
              advanceClocks();
              try { cb(virtPerf); } catch (e) { setTimeout(function() { throw e; }, 0); }
            }, delay);
            return id;
          }
          return origRaf(function() {
            var rn = origPerfNow();
            tickFpsSample(rn);
            advanceClocks();
            cb(virtPerf);
          });
        };

        window.cancelAnimationFrame = function(id) {
          if (bypassRafTimers[id]) {
            clearTimeout(bypassRafTimers[id]);
            delete bypassRafTimers[id];
            return;
          }
          return origCancelRaf(id);
        };

        // WASM gdForceFast & paced fast-yield hook
        var wasmNextDue = origPerfNow();
        var wasmPortWrapped = false;
        function syncWasmFpsBypass() {
          var M = window.Module;
          if (!M) return;
          var limit = Number(state.fpsLimit) || 0;
          if (typeof M.gdRafWatch !== 'undefined') {
            M.gdForceFast = limit > 0;
          }
          if (!wasmPortWrapped && M.gdFastPort && typeof M.gdFastPort.postMessage === 'function') {
            wasmPortWrapped = true;
            var origPost = M.gdFastPort.postMessage.bind(M.gdFastPort);
            M.gdFastPort.postMessage = function(msg) {
              var curLimit = Number(state.fpsLimit) || 0;
              tickFpsSample(origPerfNow());
              if (curLimit >= 999 || curLimit <= 0) {
                return origPost(msg);
              }
              var step = 1000 / curLimit;
              var now = origPerfNow();
              if (wasmNextDue < now - step * 3) wasmNextDue = now;
              var wait = wasmNextDue + step - now;
              wasmNextDue += step;
              if (wait <= 1.5) {
                return origPost(msg);
              }
              setTimeout(function() { origPost(msg); }, wait);
            };
          }
        }
        window.__gdSyncWasmFps = syncWasmFpsBypass;
        setInterval(syncWasmFpsBypass, 400);

        // Auto-pause blocker when unfocused (if enabled)
        window.addEventListener('blur', function(e) {
          if (state.noAutoPause && !window.__gdHacksMenuOpen) {
            e.stopImmediatePropagation();
          }
        }, true);

        // Live CPS tracker
        var clickTimestamps = [];
        window.__gdRecordClick = function() {
          var t = origPerfNow();
          clickTimestamps.push(t);
          if (clickTimestamps.length > 200) clickTimestamps.splice(0, clickTimestamps.length - 120);
        };
        window.__gdGetLiveCps = function() {
          var cutoff = origPerfNow() - 1000;
          while (clickTimestamps.length && clickTimestamps[0] < cutoff) clickTimestamps.shift();
          return clickTimestamps.length;
        };

        window.addEventListener('pointerdown', function(e) {
          var root = document.getElementById('__gd_hacks_root');
          var fab = document.getElementById('__gd_hacks_fab');
          if ((root && root.contains(e.target)) || (fab && fab.contains(e.target))) {
            e.stopImmediatePropagation();
            return;
          }
          if (window.__gdHacksMenuOpen) {
            e.preventDefault();
            e.stopImmediatePropagation();
            return;
          }
          window.__gdRecordClick();
        }, true);

        window.addEventListener('mousedown', function(e) {
          var root = document.getElementById('__gd_hacks_root');
          var fab = document.getElementById('__gd_hacks_fab');
          if ((root && root.contains(e.target)) || (fab && fab.contains(e.target))) {
            e.stopImmediatePropagation();
          } else if (window.__gdHacksMenuOpen) {
            e.preventDefault();
            e.stopImmediatePropagation();
          }
        }, true);

        window.addEventListener('touchstart', function(e) {
          var root = document.getElementById('__gd_hacks_root');
          var fab = document.getElementById('__gd_hacks_fab');
          if ((root && root.contains(e.target)) || (fab && fab.contains(e.target))) {
            e.stopImmediatePropagation();
          } else if (window.__gdHacksMenuOpen) {
            e.preventDefault();
            e.stopImmediatePropagation();
          }
        }, true);

        window.__gdSpamKeyHeld = false;
        window.addEventListener('keydown', function(e) {
          if (e.code === 'ShiftRight' || e.code === 'F9') {
            e.preventDefault();
            e.stopImmediatePropagation();
            if (!e.repeat && typeof window.__gdHacksToggleMenu === 'function') {
              window.__gdHacksToggleMenu();
            }
            return;
          }
          if (window.__gdHacksMenuOpen) {
            if (e.code === 'Escape') {
              e.preventDefault();
              e.stopImmediatePropagation();
              if (!e.repeat && typeof window.__gdHacksToggleMenu === 'function') {
                window.__gdHacksToggleMenu(false);
              }
              return;
            }
            e.stopImmediatePropagation();
            return;
          }
          if (state.frozen && e.code === 'Period') {
            e.preventDefault();
            e.stopImmediatePropagation();
            if (!e.repeat) window.__gdStepFrame();
            return;
          }
          if (state.spamHoldKey && e.code === 'KeyV') {
            e.preventDefault();
            e.stopImmediatePropagation();
            window.__gdSpamKeyHeld = true;
            return;
          }
          if (!e.repeat && (e.code === 'Space' || e.code === 'ArrowUp' || e.code === 'KeyW')) {
            window.__gdRecordClick();
          }
        }, true);

        window.addEventListener('keyup', function(e) {
          if (e.code === 'ShiftRight' || e.code === 'F9') {
            e.preventDefault();
            e.stopImmediatePropagation();
            return;
          }
          if (window.__gdHacksMenuOpen) {
            e.stopImmediatePropagation();
            return;
          }
          if (state.spamHoldKey && e.code === 'KeyV') {
            e.preventDefault();
            e.stopImmediatePropagation();
            window.__gdSpamKeyHeld = false;
            return;
          }
        }, true);

        window.addEventListener('message', function(ev) {
          if (!ev || !ev.data) return;
          if (ev.data.type === '__GD_TOGGLE_HACKS__' && typeof window.__gdHacksToggleMenu === 'function') {
            window.__gdHacksToggleMenu();
          }
        });
      })();
  `;
}

function buildGdHacksUiScript(): string {
  return `
      (function() {
        if (window.__GD_HACKS_UI_INIT__) return;
        window.__GD_HACKS_UI_INIT__ = true;

        var state = window.__gdHacksState || {};
        var defaults = window.__gdHacksDefaults || {};
        var menuOpen = false;
        var activeTab = 'speed';
        var uiMounted = false;
        var rootEl = null;
        var panelEl = null;
        var fabEl = null;
        var hudEl = null;
        var dimOverlayEl = null;
        var activeInputHeld = false;
        var botTimer = null;
        var lastBotTick = window.__gdRealPerfNow ? window.__gdRealPerfNow() : Date.now();
        var botPhase = false;
        var botAccumMs = 0;

        function isWD() {
          return typeof window.__gdIsWebDashers === 'function' ? window.__gdIsWebDashers() : false;
        }

        function syncWebDashersGlobals() {
          if (!isWD()) return;
          try {
            window.speedHack = state.frozen ? 0 : (Number(state.speed) || 1);
            window.noClip = !!state.noClip;
            window.noClipAccuracy = !!state.noClipAccuracy;
            window.showHitboxes = !!state.showHitboxes;
            window.hitboxesOnDeath = !!state.hitboxesOnDeath;
            window.showHitboxTrail = !!state.showHitboxTrail;
            window.solidWave = !!state.solidWave;
            window.respawnDelay = state.instantRespawn ? 0 : 1;
            window.practiceMusicSync = !!state.practiceMusicSync;
            window.startPosSwitcher = !!state.startPosSwitcher;
            window.smartStartPos = !!state.smartStartPos;
            window.macroBot = !!state.macroBot;
            window.disableShake = !!state.disableShake;
            window.showFPS = !!state.showFPS;
            window.showCPS = !!state.showCPS;
            window.showPercentage = !!state.showPercentage;
            window.percentageDecimals = Number(state.percentageDecimals) || 2;
          } catch (_) {}
        }

        function getCanvasEl() {
          return document.getElementById('canvas') || document.querySelector('canvas');
        }

        function applyVisualFilters() {
          var canvas = getCanvasEl();
          if (canvas) {
            var filters = [];
            var c = Number(state.contrast) || 100;
            var s = Number(state.saturate) || 100;
            var h = Number(state.hue) || 0;
            if (c !== 100) filters.push('contrast(' + c + '%)');
            if (s !== 100) filters.push('saturate(' + s + '%)');
            if (h !== 0) filters.push('hue-rotate(' + h + 'deg)');
            if (state.invert) filters.push('invert(1)');
            canvas.style.filter = filters.length ? filters.join(' ') : '';
            canvas.style.imageRendering = state.crispPixels ? 'pixelated' : '';
          }
          if (dimOverlayEl) {
            var dim = Math.max(0, Math.min(75, Number(state.dimmer) || 0));
            dimOverlayEl.style.background = dim > 0 ? ('rgba(4, 7, 15, ' + (dim / 100).toFixed(2) + ')') : 'transparent';
          }
        }

        function sendGameInput(down) {
          if (down && !activeInputHeld && typeof window.__gdRecordClick === 'function') {
            window.__gdRecordClick();
          }
          activeInputHeld = down;

          // 1. GD 2.2 WASM native input queue + key state
          var M = window.Module;
          if (M && Array.isArray(M.gdInputQueue)) {
            if (M.gdKeyState) M.gdKeyState[0x20] = down ? 1 : 0;
            var x = (M.gdCursorPos && M.gdCursorPos[0]) || 960;
            var y = (M.gdCursorPos && M.gdCursorPos[1]) || 540;
            var lp = (x & 65535) | (y << 16);
            var nowP = window.__gdRealPerfNow ? window.__gdRealPerfNow() : performance.now();
            M.gdInputQueue.push([down ? 0x201 : 0x202, down ? 1 : 0, lp, nowP]);
            var klp = 1 | (57 << 16) | (down ? 0 : -1073741824);
            M.gdInputQueue.push([down ? 0x100 : 0x101, 32, klp, nowP]);
            return;
          }

          // 2. Web Dashers / Phaser input hooks
          try {
            if (window._kbDown && typeof window._kbDown.add === 'function') {
              if (down) window._kbDown.add('Space');
              else window._kbDown.delete('Space');
            }
            var target = getCanvasEl() || document;
            var evtName = down ? 'keydown' : 'keyup';
            target.dispatchEvent(new KeyboardEvent(evtName, {
              key: ' ',
              code: 'Space',
              keyCode: 32,
              which: 32,
              bubbles: true,
              cancelable: true
            }));
          } catch (_) {}
        }

        function ensureBotLoop() {
          var needBot = !!(state.holdJump || state.spamActive || (state.spamHoldKey && window.__gdSpamKeyHeld) || state.pulseBot);
          if (!needBot) {
            if (botTimer) {
              clearInterval(botTimer);
              botTimer = null;
            }
            if (activeInputHeld) sendGameInput(false);
            botPhase = false;
            botAccumMs = 0;
            return;
          }
          if (botTimer) return;
          lastBotTick = window.__gdRealPerfNow ? window.__gdRealPerfNow() : Date.now();
          botTimer = setInterval(function() {
            if (menuOpen || state.frozen) {
              if (activeInputHeld) sendGameInput(false);
              return;
            }
            var now = window.__gdRealPerfNow ? window.__gdRealPerfNow() : Date.now();
            var dt = now - lastBotTick;
            lastBotTick = now;

            if (state.holdJump) {
              if (!activeInputHeld) sendGameInput(true);
              return;
            }
            if (state.spamActive || (state.spamHoldKey && window.__gdSpamKeyHeld)) {
              var cps = Math.max(5, Math.min(60, Number(state.spamCps) || 18));
              var halfMs = 500 / cps;
              botAccumMs += dt;
              if (botAccumMs >= halfMs) {
                botAccumMs = botAccumMs % halfMs;
                botPhase = !botPhase;
                sendGameInput(botPhase);
              }
              return;
            }
            if (state.pulseBot) {
              var period = Math.max(60, Math.min(500, Number(state.pulsePeriodMs) || 180));
              var duty = Math.max(15, Math.min(85, Number(state.pulseDuty) || 50)) / 100;
              botAccumMs = (botAccumMs + dt) % period;
              var shouldHold = botAccumMs < period * duty;
              if (shouldHold !== activeInputHeld) sendGameInput(shouldHold);
            }
          }, 8);
        }

        function applyAllSettings() {
          if (typeof window.__gdHacksSyncAudio === 'function') window.__gdHacksSyncAudio();
          if (typeof window.__gdSyncWasmFps === 'function') window.__gdSyncWasmFps();
          syncWebDashersGlobals();
          applyVisualFilters();
          ensureBotLoop();
          if (typeof window.__gdHacksSave === 'function') window.__gdHacksSave();
          refreshHud();
        }

        function countActiveMods() {
          var n = 0;
          if ((Number(state.speed) || 1) !== 1) n++;
          if (state.frozen) n++;
          if ((Number(state.fpsLimit) || 0) !== 0) n++;
          if (state.noAutoPause) n++;
          if (state.spamActive || state.spamHoldKey) n++;
          if (state.holdJump) n++;
          if (state.pulseBot) n++;
          if (Number(state.dimmer) > 0 || Number(state.contrast) !== 100 || Number(state.saturate) !== 100 || Number(state.hue) !== 0 || state.invert || state.crispPixels) n++;
          if (isWD()) {
            if (state.noClip) n++;
            if (state.showHitboxes || state.hitboxesOnDeath || state.showHitboxTrail || state.solidWave) n++;
            if (state.instantRespawn || state.practiceMusicSync || state.macroBot || state.disableShake) n++;
          }
          return n;
        }

        function refreshHud() {
          if (!hudEl) return;
          if (!state.hudEnabled) {
            hudEl.style.display = 'none';
            return;
          }
          hudEl.style.display = 'flex';
          hudEl.className = 'gd-hud gd-hud-' + (state.hudCorner || 'top-left');
          var fps = typeof window.__gdGetLiveFps === 'function' ? window.__gdGetLiveFps() : 0;
          var cps = typeof window.__gdGetLiveCps === 'function' ? window.__gdGetLiveCps() : 0;
          var spd = state.frozen ? 'FROZEN' : (Number(state.speed) || 1).toFixed(2) + 'x';
          var mods = countActiveMods();
          var fpsEl = hudEl.querySelector('[data-k="fps"]');
          var cpsEl = hudEl.querySelector('[data-k="cps"]');
          var spdEl = hudEl.querySelector('[data-k="spd"]');
          var modEl = hudEl.querySelector('[data-k="mods"]');
          if (fpsEl) fpsEl.textContent = (fps > 0 ? fps : '--') + ' FPS';
          if (cpsEl) cpsEl.textContent = cps + ' CPS';
          if (spdEl) {
            spdEl.textContent = spd;
            spdEl.style.color = state.frozen ? '#f87171' : ((Number(state.speed) || 1) !== 1 ? '#fbbf24' : '#e2e8f0');
          }
          if (modEl) modEl.textContent = mods + (mods === 1 ? ' MOD' : ' MODS');
        }

        function makeEl(tag, cls, text) {
          var el = document.createElement(tag);
          el.setAttribute('data-noscramble', '1');
          if (cls) el.className = cls;
          if (text !== undefined && text !== null) el.textContent = String(text);
          return el;
        }

        function createToggleRow(label, desc, key, onChange) {
          var row = makeEl('label', 'gdh-row');
          var info = makeEl('div', 'gdh-row-info');
          info.appendChild(makeEl('div', 'gdh-row-title', label));
          if (desc) info.appendChild(makeEl('div', 'gdh-row-desc', desc));
          var wrap = makeEl('span', 'gdh-switch-wrap');
          var input = makeEl('input', 'gdh-switch-input');
          input.type = 'checkbox';
          input.checked = !!state[key];
          input.setAttribute('data-hack-key', key);
          var track = makeEl('span', 'gdh-switch-track');
          var thumb = makeEl('span', 'gdh-switch-thumb');
          track.appendChild(thumb);
          wrap.appendChild(input);
          wrap.appendChild(track);
          input.addEventListener('change', function() {
            state[key] = !!input.checked;
            applyAllSettings();
            if (onChange) onChange(state[key]);
          });
          row.appendChild(info);
          row.appendChild(wrap);
          return row;
        }

        function createSliderRow(label, key, min, max, step, formatFn) {
          var box = makeEl('div', 'gdh-slider-box');
          var top = makeEl('div', 'gdh-slider-top');
          top.appendChild(makeEl('span', 'gdh-row-title', label));
          var valEl = makeEl('span', 'gdh-num-val', formatFn(state[key]));
          valEl.setAttribute('data-val-key', key);
          top.appendChild(valEl);
          var range = makeEl('input', 'gdh-range');
          range.type = 'range';
          range.min = String(min);
          range.max = String(max);
          range.step = String(step);
          range.value = String(state[key]);
          range.setAttribute('data-hack-key', key);
          range.addEventListener('input', function() {
            state[key] = parseFloat(range.value);
            valEl.textContent = formatFn(state[key]);
            applyAllSettings();
          });
          box.appendChild(top);
          box.appendChild(range);
          return box;
        }

        function renderTabBody() {
          if (!panelEl) return;
          var body = panelEl.querySelector('.gdh-body');
          if (!body) return;
          body.textContent = '';

          var wd = isWD();

          if (activeTab === 'speed') {
            body.appendChild(createSliderRow('Game Speedhack', 'speed', 0.25, 3, 0.05, function(v) { return Number(v).toFixed(2) + 'x'; }));
            var presets = makeEl('div', 'gdh-btn-grid');
            [0.25, 0.5, 0.75, 1, 1.25, 1.5, 2].forEach(function(spd) {
              var b = makeEl('button', 'gdh-chip-btn' + (Math.abs(state.speed - spd) < 0.01 ? ' is-active' : ''), spd + 'x');
              b.type = 'button';
              b.addEventListener('click', function() {
                state.speed = spd;
                applyAllSettings();
                renderTabBody();
              });
              presets.appendChild(b);
            });
            body.appendChild(presets);
            body.appendChild(createToggleRow('Sync Audio With Speedhack', 'Scales music and SFX pitch/rate in real time', 'audioSync'));
            body.appendChild(createToggleRow('Freeze Time (Pause Engine)', 'Halt game ticks for precise frame stepping', 'frozen', function() {
              renderTabBody();
            }));

            var stepRow = makeEl('div', 'gdh-action-row');
            var stepBtn = makeEl('button', 'gdh-btn gdh-btn-accent', 'Step +1 Frame (.)');
            stepBtn.type = 'button';
            stepBtn.addEventListener('click', function() {
              if (typeof window.__gdStepFrame === 'function') window.__gdStepFrame();
              renderTabBody();
            });
            var unfreezeBtn = makeEl('button', 'gdh-btn gdh-btn-subtle', state.frozen ? 'Resume Normal Time' : 'Reset 1.00x');
            unfreezeBtn.type = 'button';
            unfreezeBtn.addEventListener('click', function() {
              if (state.frozen) state.frozen = false;
              else state.speed = 1;
              applyAllSettings();
              renderTabBody();
            });
            stepRow.appendChild(stepBtn);
            stepRow.appendChild(unfreezeBtn);
            body.appendChild(stepRow);

            var fpsBox = makeEl('div', 'gdh-section');
            fpsBox.appendChild(makeEl('div', 'gdh-section-label', 'FPS Bypass / Frame Pacing'));
            var fpsGrid = makeEl('div', 'gdh-btn-grid');
            [
              { v: 0, label: 'Native' },
              { v: 60, label: '60' },
              { v: 120, label: '120' },
              { v: 144, label: '144' },
              { v: 240, label: '240' },
              { v: 360, label: '360' },
              { v: 999, label: 'Max' }
            ].forEach(function(opt) {
              var b = makeEl('button', 'gdh-chip-btn' + (Number(state.fpsLimit) === opt.v ? ' is-active' : ''), opt.label);
              b.type = 'button';
              b.addEventListener('click', function() {
                state.fpsLimit = opt.v;
                applyAllSettings();
                renderTabBody();
              });
              fpsGrid.appendChild(b);
            });
            fpsBox.appendChild(fpsGrid);
            body.appendChild(fpsBox);

            body.appendChild(createToggleRow('No Auto-Pause on Blur', 'Keep the game running when switching focus', 'noAutoPause'));
          } else if (activeTab === 'bot') {
            body.appendChild(createToggleRow('Auto-Spammer (Wave / UFO)', 'Injects rapid jump pulses at the target CPS', 'spamActive'));
            body.appendChild(createToggleRow('Hold V Key to Spam', 'Hold V while playing to burst-spam clicks', 'spamHoldKey'));
            body.appendChild(createSliderRow('Spammer Click Rate', 'spamCps', 5, 60, 1, function(v) { return Math.round(v) + ' CPS'; }));
            body.appendChild(createToggleRow('Hold-to-Jump Lock', 'Continuously holds Space / Jump without releasing', 'holdJump'));
            body.appendChild(createToggleRow('Straight-Fly Pulser', 'Alternates hold/release rhythm for steady ship flight', 'pulseBot'));
            body.appendChild(createSliderRow('Pulse Hold Duty', 'pulseDuty', 15, 85, 5, function(v) { return Math.round(v) + '%'; }));
            body.appendChild(createSliderRow('Pulse Cycle Period', 'pulsePeriodMs', 60, 400, 10, function(v) { return Math.round(v) + ' ms'; }));
          } else if (activeTab === 'engine') {
            if (wd) {
              var wdBtnRow = makeEl('div', 'gdh-action-row');
              var completeBtn = makeEl('button', 'gdh-btn gdh-btn-accent', 'Instant Complete Level');
              completeBtn.type = 'button';
              completeBtn.addEventListener('click', function() {
                try {
                  if (window._gameScene && typeof window._gameScene._levelComplete === 'function') {
                    window._gameScene._levelComplete();
                    setMenuOpen(false);
                  } else {
                    completeBtn.textContent = 'Enter a level first';
                    setTimeout(function() { completeBtn.textContent = 'Instant Complete Level'; }, 1500);
                  }
                } catch (_) {}
              });
              wdBtnRow.appendChild(completeBtn);
              body.appendChild(wdBtnRow);

              body.appendChild(createToggleRow('Noclip (Invincible)', 'Ignore spike, block, and hazard deaths', 'noClip'));
              body.appendChild(createToggleRow('Noclip Accuracy HUD', 'Show live noclip survival percentage & deaths', 'noClipAccuracy'));
              body.appendChild(createToggleRow('Show Hitboxes', 'Render player and obstacle collision boxes', 'showHitboxes'));
              body.appendChild(createToggleRow('Hitboxes on Death', 'Reveal exact hitboxes after crashing', 'hitboxesOnDeath'));
              body.appendChild(createToggleRow('Show Hitbox Trail', 'Display player hitbox history path', 'showHitboxTrail'));
              body.appendChild(createToggleRow('Solid Wave Trail', 'Remove alpha fade on wave trail', 'solidWave'));
              body.appendChild(createToggleRow('Instant Respawn', 'Set respawn delay to 0 seconds', 'instantRespawn'));
              body.appendChild(createToggleRow('Practice Music Sync', 'Play level song during practice mode', 'practiceMusicSync'));
              body.appendChild(createToggleRow('StartPos Switcher', 'Cycle between StartPos triggers cleanly', 'startPosSwitcher'));
              body.appendChild(createToggleRow('Smart StartPos', 'Auto-detect speed/gamemode at StartPos', 'smartStartPos'));
              body.appendChild(createToggleRow('Macro Bot Tools', 'Enable Web Dashers macro recording UI', 'macroBot'));
              body.appendChild(createToggleRow('Disable Screen Shake', 'Mute camera shake triggers', 'disableShake'));
            } else {
              var note = makeEl('div', 'gdh-note');
              note.appendChild(makeEl('div', 'gdh-note-title', 'Geometry Dash 2.209 WASM Engine Active'));
              note.appendChild(makeEl('div', 'gdh-note-desc', 'Speedhack, Audio Pitch Sync, FPS Bypass, Freeze + Frame Stepper, Auto-Spammer, and Visual Filters run natively on WASM. For Noclip, Hitboxes, and Instant Complete, Web Dashers exposes native physics flags.'));
              body.appendChild(note);

              var wasmActions = makeEl('div', 'gdh-action-row');
              var saveBtn = makeEl('button', 'gdh-btn gdh-btn-accent', 'Force Save Progress');
              saveBtn.type = 'button';
              saveBtn.addEventListener('click', function() {
                if (window.Module && typeof window.Module._gd_request_save === 'function') {
                  try { window.Module._gd_request_save(); saveBtn.textContent = 'Saved!'; } catch (_) {}
                } else if (document.getElementById('saveBtn')) {
                  document.getElementById('saveBtn').click();
                  saveBtn.textContent = 'Save Triggered';
                } else {
                  saveBtn.textContent = 'Engine Not Ready';
                }
                setTimeout(function() { saveBtn.textContent = 'Force Save Progress'; }, 1600);
              });

              var switchWdBtn = makeEl('button', 'gdh-btn gdh-btn-subtle', 'Open Web Dashers (Noclip/Hitboxes)');
              switchWdBtn.type = 'button';
              switchWdBtn.addEventListener('click', function() {
                window.location.href = window.location.origin + '/proxy?url=' + encodeURIComponent('https://web-dashers.github.io/');
              });
              wasmActions.appendChild(saveBtn);
              wasmActions.appendChild(switchWdBtn);
              body.appendChild(wasmActions);

              var portBtnRow = makeEl('div', 'gdh-action-row');
              var portMenuBtn = document.getElementById('gdMenu') ? makeEl('button', 'gdh-btn gdh-btn-subtle', 'Open GD Port Save/Export Menu (Tab)') : null;
              if (portMenuBtn) {
                portMenuBtn.type = 'button';
                portMenuBtn.addEventListener('click', function() {
                  setMenuOpen(false);
                  setTimeout(function() {
                    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', code: 'Tab', keyCode: 9, which: 9, bubbles: true, cancelable: true }));
                  }, 40);
                });
                portBtnRow.appendChild(portMenuBtn);
                body.appendChild(portBtnRow);
              }
            }
          } else if (activeTab === 'visuals') {
            body.appendChild(createToggleRow('Live Telemetry HUD', 'Display live FPS, CPS, Speed, and active mod count', 'hudEnabled', function() { refreshHud(); }));
            var posBox = makeEl('div', 'gdh-section');
            posBox.appendChild(makeEl('div', 'gdh-section-label', 'HUD Position'));
            var posGrid = makeEl('div', 'gdh-btn-grid');
            [
              { k: 'top-left', l: 'Top Left' },
              { k: 'top-right', l: 'Top Right' },
              { k: 'bottom-left', l: 'Bottom Left' }
            ].forEach(function(p) {
              var b = makeEl('button', 'gdh-chip-btn' + (state.hudCorner === p.k ? ' is-active' : ''), p.l);
              b.type = 'button';
              b.addEventListener('click', function() {
                state.hudCorner = p.k;
                applyAllSettings();
                renderTabBody();
              });
              posGrid.appendChild(b);
            });
            posBox.appendChild(posGrid);
            body.appendChild(posBox);

            body.appendChild(createSliderRow('Night Dimmer / Flash Reducer', 'dimmer', 0, 75, 5, function(v) { return Math.round(v) + '%'; }));
            body.appendChild(createSliderRow('Contrast', 'contrast', 60, 160, 5, function(v) { return Math.round(v) + '%'; }));
            body.appendChild(createSliderRow('Saturation', 'saturate', 0, 200, 10, function(v) { return Math.round(v) + '%'; }));
            body.appendChild(createSliderRow('Hue Shift', 'hue', 0, 360, 15, function(v) { return Math.round(v) + ' deg'; }));
            body.appendChild(createToggleRow('Invert Display Colors', 'Flip screen palette for night visibility', 'invert'));
            body.appendChild(createToggleRow('Crisp Pixel Scaling', 'Use nearest-neighbor canvas scaling', 'crispPixels'));

            if (wd) {
              body.appendChild(createToggleRow('In-Game FPS Counter', 'Native Web Dashers FPS overlay', 'showFPS'));
              body.appendChild(createToggleRow('In-Game CPS Counter', 'Native Web Dashers click counter', 'showCPS'));
              body.appendChild(createToggleRow('Level Percentage', 'Show run percentage in level', 'showPercentage'));
            }

            var resetWrap = makeEl('div', 'gdh-action-row');
            var resetBtn = makeEl('button', 'gdh-btn gdh-btn-danger', 'Reset All Hacks to Default');
            resetBtn.type = 'button';
            resetBtn.addEventListener('click', function() {
              for (var dk in defaults) state[dk] = defaults[dk];
              applyAllSettings();
              renderTabBody();
            });
            resetWrap.appendChild(resetBtn);
            body.appendChild(resetWrap);
          }
        }

        function setMenuOpen(next) {
          if (!uiMounted) mountUi();
          menuOpen = typeof next === 'boolean' ? next : !menuOpen;
          window.__gdHacksMenuOpen = menuOpen;
          if (rootEl) rootEl.style.display = menuOpen ? 'flex' : 'none';
          if (menuOpen) {
            if (activeInputHeld) sendGameInput(false);
            renderTabBody();
          } else {
            var c = getCanvasEl();
            if (c && typeof c.focus === 'function') {
              try { c.focus({ preventScroll: true }); } catch (_) {}
            }
          }
        }
        window.__gdHacksToggleMenu = setMenuOpen;
        window.__gdHacksRefreshUi = function() {
          refreshHud();
          if (menuOpen) renderTabBody();
        };

        function mountUi() {
          if (uiMounted || !document.body) return;
          uiMounted = true;

          var style = document.createElement('style');
          style.id = '__gd_hacks_style';
          style.setAttribute('data-noscramble', '1');
          style.textContent = [
            '#__gd_hacks_dim{position:fixed;inset:0;pointer-events:none;z-index:99990;transition:background 120ms ease}',
            '#__gd_hacks_hud{position:fixed;z-index:99992;pointer-events:none;display:flex;align-items:center;gap:10px;padding:6px 10px;background:rgba(11,16,27,0.88);border:1px solid rgba(148,163,184,0.22);border-radius:8px;color:#e2e8f0;font:600 11px/1.2 ui-monospace,SFMono-Regular,Menlo,monospace;font-variant-numeric:tabular-nums;letter-spacing:0.02em;box-shadow:0 6px 20px rgba(0,0,0,0.45)}',
            '.gd-hud-top-left{top:10px;left:10px}.gd-hud-top-right{top:10px;right:10px}.gd-hud-bottom-left{bottom:10px;left:10px}',
            '.gd-hud-sep{color:#475569}',
            '#__gd_hacks_fab{position:fixed;right:12px;bottom:12px;z-index:99993;display:flex;align-items:center;gap:6px;padding:7px 11px;background:rgba(11,16,27,0.92);color:#fbbf24;border:1px solid rgba(245,158,11,0.45);border-radius:8px;font:700 11px/1 system-ui,-apple-system,sans-serif;cursor:pointer;box-shadow:0 6px 18px rgba(0,0,0,0.5);transition:background 140ms ease,transform 140ms ease}',
            '#__gd_hacks_fab:hover{background:#182238;transform:translateY(-1px)}',
            '#__gd_hacks_root{position:fixed;inset:0;z-index:99999;display:none;align-items:center;justify-content:center;padding:16px;background:rgba(4,7,15,0.68);backdrop-filter:blur(6px)}',
            '.gdh-panel{width:100%;max-width:520px;max-height:min(84vh,580px);display:flex;flex-direction:column;background:#0b101b;border:1px solid rgba(148,163,184,0.24);border-radius:12px;color:#f1f5f9;font-family:system-ui,-apple-system,sans-serif;box-shadow:0 24px 60px rgba(0,0,0,0.72);overflow:hidden}',
            '.gdh-head{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;background:#11192b;border-bottom:1px solid rgba(148,163,184,0.16)}',
            '.gdh-title-wrap{display:flex;flex-direction:column;gap:2px}',
            '.gdh-title{font-size:14px;font-weight:800;letter-spacing:0.01em;color:#f8fafc}',
            '.gdh-sub{font-size:11px;color:#94a3b8;font-family:ui-monospace,monospace}',
            '.gdh-close{padding:6px 10px;border-radius:6px;background:#1e293b;border:1px solid rgba(148,163,184,0.25);color:#cbd5e1;font-size:11px;font-weight:700;cursor:pointer}',
            '.gdh-close:hover{background:#334155;color:#fff}',
            '.gdh-tabs{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;padding:10px 14px;background:#0e1524;border-bottom:1px solid rgba(148,163,184,0.14)}',
            '.gdh-tab{padding:8px 6px;border-radius:7px;background:transparent;border:1px solid transparent;color:#94a3b8;font-size:11px;font-weight:700;cursor:pointer;transition:background 140ms ease,color 140ms ease}',
            '.gdh-tab:hover{color:#f8fafc;background:rgba(30,41,59,0.6)}',
            '.gdh-tab.is-active{background:#f59e0b;color:#090d16;border-color:#fbbf24}',
            '.gdh-body{flex:1;overflow-y:auto;padding:14px 16px;display:flex;flex-direction:column;gap:10px}',
            '.gdh-row{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 12px;background:#131c30;border:1px solid rgba(148,163,184,0.12);border-radius:8px;cursor:pointer}',
            '.gdh-row:hover{border-color:rgba(245,158,11,0.35)}',
            '.gdh-row-info{display:flex;flex-direction:column;gap:2px;min-width:0}',
            '.gdh-row-title{font-size:12px;font-weight:700;color:#f1f5f9}',
            '.gdh-row-desc{font-size:11px;color:#94a3b8;line-height:1.35}',
            '.gdh-switch-wrap{position:relative;display:inline-flex;width:38px;height:22px;shrink:0;flex-shrink:0}',
            '.gdh-switch-input{position:absolute;opacity:0;width:0;height:0}',
            '.gdh-switch-track{width:38px;height:22px;border-radius:6px;background:#1e293b;border:1px solid rgba(148,163,184,0.3);display:flex;align-items:center;padding:2px;transition:background 140ms ease,border-color 140ms ease}',
            '.gdh-switch-thumb{width:16px;height:16px;border-radius:4px;background:#94a3b8;transition:transform 140ms ease,background 140ms ease}',
            '.gdh-switch-input:checked + .gdh-switch-track{background:rgba(16,185,129,0.22);border-color:#10b981}',
            '.gdh-switch-input:checked + .gdh-switch-track .gdh-switch-thumb{transform:translateX(16px);background:#10b981}',
            '.gdh-slider-box{padding:10px 12px;background:#131c30;border:1px solid rgba(148,163,184,0.12);border-radius:8px;display:flex;flex-direction:column;gap:8px}',
            '.gdh-slider-top{display:flex;align-items:center;justify-content:space-between;gap:8px}',
            '.gdh-num-val{font:700 12px/1 ui-monospace,monospace;font-variant-numeric:tabular-nums;color:#38bdf8}',
            '.gdh-range{width:100%;accent-color:#f59e0b;cursor:pointer;height:6px}',
            '.gdh-section{padding:10px 12px;background:#131c30;border:1px solid rgba(148,163,184,0.12);border-radius:8px;display:flex;flex-direction:column;gap:8px}',
            '.gdh-section-label{font-size:11px;font-weight:700;color:#cbd5e1;text-transform:uppercase;letter-spacing:0.05em}',
            '.gdh-btn-grid{display:flex;flex-wrap:wrap;gap:6px}',
            '.gdh-chip-btn{padding:6px 10px;border-radius:6px;background:#1e293b;border:1px solid rgba(148,163,184,0.2);color:#cbd5e1;font:700 11px/1 ui-monospace,monospace;font-variant-numeric:tabular-nums;cursor:pointer}',
            '.gdh-chip-btn:hover{background:#293548;color:#fff}',
            '.gdh-chip-btn.is-active{background:#f59e0b;border-color:#fbbf24;color:#090d16}',
            '.gdh-action-row{display:flex;gap:8px;flex-wrap:wrap}',
            '.gdh-btn{flex:1;min-width:140px;padding:10px 12px;border-radius:8px;font-size:12px;font-weight:700;cursor:pointer;border:1px solid transparent;transition:background 140ms ease}',
            '.gdh-btn-accent{background:#f59e0b;color:#090d16}',
            '.gdh-btn-accent:hover{background:#fbbf24}',
            '.gdh-btn-subtle{background:#1e293b;color:#e2e8f0;border-color:rgba(148,163,184,0.24)}',
            '.gdh-btn-subtle:hover{background:#293548}',
            '.gdh-btn-danger{background:rgba(225,29,72,0.18);color:#fda4af;border-color:rgba(244,63,94,0.4)}',
            '.gdh-btn-danger:hover{background:rgba(225,29,72,0.32);color:#fff}',
            '.gdh-note{padding:11px 12px;background:#10192b;border:1px solid rgba(56,189,248,0.25);border-radius:8px;display:flex;flex-direction:column;gap:4px}',
            '.gdh-note-title{font-size:12px;font-weight:800;color:#38bdf8}',
            '.gdh-note-desc{font-size:11px;color:#cbd5e1;line-height:1.45}'
          ].join('');
          (document.head || document.documentElement).appendChild(style);

          dimOverlayEl = makeEl('div');
          dimOverlayEl.id = '__gd_hacks_dim';
          document.body.appendChild(dimOverlayEl);

          hudEl = makeEl('div', 'gd-hud gd-hud-top-left');
          hudEl.id = '__gd_hacks_hud';
          var hFps = makeEl('span', '', '-- FPS'); hFps.setAttribute('data-k', 'fps');
          var hCps = makeEl('span', '', '0 CPS'); hCps.setAttribute('data-k', 'cps');
          var hSpd = makeEl('span', '', '1.00x'); hSpd.setAttribute('data-k', 'spd');
          var hMod = makeEl('span', '', '0 MODS'); hMod.setAttribute('data-k', 'mods');
          hudEl.appendChild(hFps);
          hudEl.appendChild(makeEl('span', 'gd-hud-sep', '|'));
          hudEl.appendChild(hCps);
          hudEl.appendChild(makeEl('span', 'gd-hud-sep', '|'));
          hudEl.appendChild(hSpd);
          hudEl.appendChild(makeEl('span', 'gd-hud-sep', '|'));
          hudEl.appendChild(hMod);
          document.body.appendChild(hudEl);

          fabEl = makeEl('button', '', 'GD Hacks (RShift / F9)');
          fabEl.id = '__gd_hacks_fab';
          fabEl.type = 'button';
          fabEl.addEventListener('click', function(e) {
            e.preventDefault();
            e.stopPropagation();
            setMenuOpen();
          });
          document.body.appendChild(fabEl);

          rootEl = makeEl('div');
          rootEl.id = '__gd_hacks_root';
          rootEl.addEventListener('click', function(e) {
            if (e.target === rootEl) setMenuOpen(false);
          });

          panelEl = makeEl('div', 'gdh-panel');
          var head = makeEl('div', 'gdh-head');
          var titleWrap = makeEl('div', 'gdh-title-wrap');
          titleWrap.appendChild(makeEl('div', 'gdh-title', 'GD Webport Mod Menu'));
          titleWrap.appendChild(makeEl('div', 'gdh-sub', isWD() ? 'Web Dashers Engine · RShift / F9' : 'GD 2.209 WASM Engine · RShift / F9'));
          var closeBtn = makeEl('button', 'gdh-close', 'Close (Esc)');
          closeBtn.type = 'button';
          closeBtn.addEventListener('click', function() { setMenuOpen(false); });
          head.appendChild(titleWrap);
          head.appendChild(closeBtn);

          var tabsBar = makeEl('div', 'gdh-tabs');
          [
            { id: 'speed', label: 'Speed & FPS' },
            { id: 'bot', label: 'Input Bot' },
            { id: 'engine', label: isWD() ? 'Cheats' : 'Engine' },
            { id: 'visuals', label: 'Visuals & HUD' }
          ].forEach(function(t) {
            var tb = makeEl('button', 'gdh-tab' + (activeTab === t.id ? ' is-active' : ''), t.label);
            tb.type = 'button';
            tb.addEventListener('click', function() {
              activeTab = t.id;
              var all = tabsBar.querySelectorAll('.gdh-tab');
              for (var i = 0; i < all.length; i++) all[i].classList.remove('is-active');
              tb.classList.add('is-active');
              renderTabBody();
            });
            tabsBar.appendChild(tb);
          });

          var bodyEl = makeEl('div', 'gdh-body');
          panelEl.appendChild(head);
          panelEl.appendChild(tabsBar);
          panelEl.appendChild(bodyEl);
          rootEl.appendChild(panelEl);
          document.body.appendChild(rootEl);

          applyAllSettings();
          setInterval(function() {
            syncWebDashersGlobals();
            refreshHud();
          }, 250);
        }

        if (document.readyState === 'loading') {
          document.addEventListener('DOMContentLoaded', mountUi);
        } else {
          mountUi();
        }
        window.addEventListener('load', function() {
          mountUi();
          applyAllSettings();
        });
      })();
  `;
}

function buildGdHeadBridge(): string {
  return `
    <script>
      (function() {
        if (window.__GD_PORTAL_BRIDGE__) return;
        window.__GD_PORTAL_BRIDGE__ = true;
        try {
          localStorage.removeItem('gdProxyBase');
          for (var i = localStorage.length - 1; i >= 0; i--) {
            var k = localStorage.key(i);
            if (k && k.indexOf('gdProxyCooldown:') === 0) localStorage.removeItem(k);
          }
        } catch (_) {}

        var DEAD_QUERY_PROXIES = [
          'boomlings.ale7208.workers.dev',
          'boomlings.ale728.workers.dev',
          'boomlings.ale720.workers.dev',
          'gdwasmproxy.sutinognic.workers.dev',
          'boomlings.1783206-8bb.workers.dev',
          'boomlings.ivan-makarov12341.workers.dev',
          'boomlings.c22622395.workers.dev',
          'proxy.corsfix.com',
          'corsproxy.io',
          'api.allorigins.win'
        ];
        var DEAD_PATH_PROXIES = [
          'gd-proxy.webdashers.workers.dev',
          'cold-grass-d871.gn-math-business.workers.dev',
          'webd.ktrio839.workers.dev',
          'webdashers.webdashersdevelopement.workers.dev',
          'gd-proxy.theblehlollipop.workers.dev',
          'gd-proxy-v2.theblehlollipop.workers.dev',
          'webdashers.tungfallback.workers.dev',
          'webmydash.pinkdevyt.workers.dev',
          'fallbackgdproxy.webdashers.workers.dev',
          'fallback2.webdashers.workers.dev',
          'gd-proxy.gmdc.workers.dev'
        ];
        var RELAY_PARAM_MAP = {
          'boomlings.com': 'b',
          'www.boomlings.com': 'b',
          'robtopgames.org': 'r',
          'www.robtopgames.org': 'r',
          'audio.ngfiles.com': 'n',
          'geometrydashfiles.b-cdn.net': 'c',
          'geometrydashcontent.b-cdn.net': 'c'
        };

        function isGdOnlineHost(h) {
          h = String(h || '').toLowerCase();
          return h === 'boomlings.com' || h.endsWith('.boomlings.com') ||
            h === 'robtopgames.org' || h.endsWith('.robtopgames.org') ||
            h === 'audio.ngfiles.com' || h.endsWith('.ngfiles.com') ||
            h === 'newgrounds.com' || h.endsWith('.newgrounds.com') ||
            h === 'geometrydashfiles.b-cdn.net' ||
            h === 'geometrydashcontent.b-cdn.net' ||
            h === 'gdbrowser.com';
        }

        window.__gdPortalResolveUrl = function(raw) {
          if (typeof raw !== 'string' || !raw) return null;
          var cur = raw.trim();
          if (!cur || cur.indexOf('data:') === 0 || cur.indexOf('blob:') === 0) return null;
          if (/^(?:gd-proxy\\.webdashers|cold-grass-d871\\.gn-math-business|webd\\.ktrio839|webdashers\\.webdashersdevelopement|gd-proxy\\.theblehlollipop|gd-proxy-v2\\.theblehlollipop|webdashers\\.tungfallback|webmydash\\.pinkdevyt|fallbackgdproxy\\.webdashers|fallback2\\.webdashers|gd-proxy\\.gmdc)\\.workers\\.dev\\//i.test(cur)) {
            cur = 'https://' + cur;
          }
          for (var hop = 0; hop < 5; hop++) {
            var u;
            try { u = new URL(cur, window.location.href); } catch (_) { return null; }
            if (u.origin === window.location.origin && (u.pathname === '/__proxy' || u.pathname.indexOf('/__gd_api/') === 0)) {
              return null;
            }
            var host = u.hostname.toLowerCase();
            if (host === 'fetchsongid.lasokar.workers.dev') {
              return window.location.origin + '/__gd_api/song-by-id' + u.search;
            }
            if (DEAD_QUERY_PROXIES.indexOf(host) >= 0) {
              var q = u.searchParams.get('url') || (u.search ? u.search.slice(1) : '');
              if (!q) return null;
              if (!/^https?:/i.test(q)) {
                try { q = decodeURIComponent(q); } catch (_) {}
              }
              cur = q;
              continue;
            }
            if (DEAD_PATH_PROXIES.indexOf(host) >= 0) {
              if (u.pathname === '/audio-proxy' && u.searchParams.has('url')) {
                cur = u.searchParams.get('url');
              } else if (u.searchParams.has('url')) {
                cur = u.searchParams.get('url');
              } else {
                var cleanPath = u.pathname.replace(/^\\/+/, '').replace(/^database\\//, '');
                cur = 'https://www.boomlings.com/database/' + cleanPath + u.search;
              }
              continue;
            }
            if (host === 'api.sngdu.com' || host === 'api.ixl.college') {
              var unwrapped = null;
              for (var domain in RELAY_PARAM_MAP) {
                var key = RELAY_PARAM_MAP[domain];
                if (u.searchParams.has(key)) {
                  unwrapped = 'https://' + domain + '/' + String(u.searchParams.get(key) || '').replace(/^\\/+/, '');
                  break;
                }
              }
              if (!unwrapped) return null;
              cur = unwrapped;
              continue;
            }
            if (isGdOnlineHost(host)) {
              return window.location.origin + '/__proxy?url=' + encodeURIComponent(u.href);
            }
            return null;
          }
          return null;
        };

        var _origFetch = window.fetch.bind(window);
        window.fetch = function(input, init) {
          var isReq = typeof Request !== 'undefined' && input instanceof Request;
          var rawUrl = typeof input === 'string'
            ? input
            : (typeof URL !== 'undefined' && input instanceof URL
              ? input.href
              : (isReq ? input.url : (input && typeof input.url === 'string' ? input.url : '')));
          var rewritten = window.__gdPortalResolveUrl(rawUrl);
          if (!rewritten) return _origFetch(input, init);
          if (!isReq) return _origFetch(rewritten, init);

          var method = ((init && init.method) || input.method || 'GET').toUpperCase();
          var headers = new Headers(input.headers);
          if (init && init.headers) {
            new Headers(init.headers).forEach(function(v, k) {
              headers.set(k, v);
            });
          }
          var opts = {
            method: method,
            headers: headers,
            redirect: (init && init.redirect) || input.redirect || 'follow',
            credentials: (init && init.credentials) || input.credentials || 'same-origin'
          };
          var sig = (init && init.signal) || input.signal;
          if (sig) opts.signal = sig;

          if (init && init.body !== undefined) {
            opts.body = init.body;
            return _origFetch(rewritten, opts);
          }
          if (method !== 'GET' && method !== 'HEAD' && input.body !== null) {
            try {
              return input.clone().arrayBuffer().then(function(buf) {
                if (buf && buf.byteLength > 0) opts.body = buf;
                return _origFetch(rewritten, opts);
              }, function() {
                return _origFetch(rewritten, opts);
              });
            } catch (_) {
              return _origFetch(rewritten, opts);
            }
          }
          return _origFetch(rewritten, opts);
        };

        var _origXhrOpen = XMLHttpRequest.prototype.open;
        XMLHttpRequest.prototype.open = function(method, url) {
          var urlStr = typeof url === 'string' ? url : (url && typeof url.href === 'string' ? url.href : '');
          if (urlStr) {
            var rewritten = window.__gdPortalResolveUrl(urlStr);
            if (rewritten) {
              var args = Array.prototype.slice.call(arguments);
              args[1] = rewritten;
              return _origXhrOpen.apply(this, args);
            }
          }
          return _origXhrOpen.apply(this, arguments);
        };
      })();
      ${buildGdHacksHeadHooks()}
    </script>
  `;
}

function buildGdTailHeadBridge(): string {
  return `
    <script>
      (function() {
        try {
          var localGdProxy = window.location.origin + '/__proxy?via=ale7208.workers.dev&url=';
          if (Array.isArray(window.__gdProxyBases)) {
            window.__gdProxyBases = [localGdProxy];
            window.__gdProxyBase = localGdProxy;
          }
          if (Array.isArray(window.__gdAccountProxyBases)) {
            window.__gdAccountProxyBases = [localGdProxy];
          }
          var localApiBase = window.location.origin + '/__gd_api';
          if (typeof window._gdProxyUrl !== 'undefined' || Array.isArray(window._gdProxyHosts)) {
            window._gdProxyUrl = localApiBase;
            window._gdProxyHosts = [localApiBase];
          }
        } catch (_) {}
      })();
      ${buildGdHacksUiScript()}
    </script>
  `;
}

function injectGdHtmlBridges(html: string): string {
  const headBridge = buildGdHeadBridge();
  const tailBridge = buildGdTailHeadBridge();
  if (/<head\b[^>]*>/i.test(html)) {
    html = html.replace(/<head\b[^>]*>/i, (m) => `${m}${headBridge}`);
  } else {
    html = `${headBridge}${html}`;
  }
  if (/<\/head>/i.test(html)) {
    html = html.replace(/<\/head>/i, `${tailBridge}</head>`);
  } else if (/<\/body>/i.test(html)) {
    html = html.replace(/<\/body>/i, `${tailBridge}</body>`);
  } else {
    html += tailBridge;
  }
  return html;
}

const GD_HISTORY_API = 'https://history.geometrydash.eu/api/v1';

interface GdPlayableSource {
  id: number;
  url: string;
  format: 'gmd' | 'js' | 'txt';
  featuredBrowse?: boolean;
}

const GD_PLAYABLE_SOURCES: Record<number, GdPlayableSource> = {
  10565740: { id: 10565740, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/Bloodbath.gmd', format: 'gmd', featuredBrowse: true },
  4284013: { id: 4284013, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/4284013.txt', format: 'txt', featuredBrowse: true },
  77292103: { id: 77292103, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/White_Space.gmd', format: 'gmd', featuredBrowse: true },
  61079355: { id: 61079355, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/Acu.gmd', format: 'gmd', featuredBrowse: true },
  64618054: { id: 64618054, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/Sedulous.gmd', format: 'gmd', featuredBrowse: true },
  86084399: { id: 86084399, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/LIMBO.gmd', format: 'gmd', featuredBrowse: true },
  56199846: { id: 56199846, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/56199846.txt', format: 'txt', featuredBrowse: true },
  35448603: { id: 35448603, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/blade-of-justice.js', format: 'js', featuredBrowse: true },
  52374843: { id: 52374843, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/zodiac.js', format: 'js', featuredBrowse: true },
  27690100: { id: 27690100, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/Slaughterhouse.gmd', format: 'gmd', featuredBrowse: true },
  86407629: { id: 86407629, url: 'https://raw.githubusercontent.com/iliasHDZ/GDRWeb/main/test/levels/tidal-wave.js', format: 'js', featuredBrowse: true },
  116489424: { id: 116489424, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/116489424.txt', format: 'txt', featuredBrowse: true },
  5703070: { id: 5703070, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/5703070.txt', format: 'txt' },
  137677336: { id: 137677336, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/137677336.txt', format: 'txt' },
  67: { id: 67, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/67.txt', format: 'txt' },
  99: { id: 99, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/99.txt', format: 'txt' },
  100: { id: 100, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/100.txt', format: 'txt' },
  137409445: { id: 137409445, url: 'https://raw.githubusercontent.com/web-dashers/web-dashers.github.io/main/assets/levels/137409445.txt', format: 'txt' }
};

const GD_PRIORITY_PLAYABLE_IDS = [
  10565740, 4284013, 77292103, 61079355, 64618054,
  56199846, 86084399, 86407629, 35448603, 52374843,
  27690100, 116489424
];

const GD_KNOWN_SONG_URLS: Record<number, { name: string; artistId: number; artistName: string; url: string }> = {
  467339: { name: 'At the Speed of Light', artistId: 52, artistName: 'Dimrain47', url: 'https://audio.ngfiles.com/467000/467339_At_the_Speed_of_Light_FINA.mp3' },
  723714: { name: 'Epilogue', artistId: 40654, artistName: 'hyperdemented', url: 'https://audio.ngfiles.com/723000/723714_Epilogue.mp3' },
  714356: { name: 'Lycanthropy (Original Mix)', artistId: 47624, artistName: 'KaixoMusic', url: 'https://audio.ngfiles.com/714000/714356_Lycanthropy-Original-Mix.mp3' },
  945695: { name: 'Tennobyte - Fly Away', artistId: 51164, artistName: 'Tennobyte', url: 'https://audio.ngfiles.com/945000/945695_Tennobyte---Fly-Away.mp3' },
  533927: { name: 'NK - Nine Circles', artistId: 1895, artistName: 'Rukkus', url: 'https://audio.ngfiles.com/533000/533927_NK---Nine-Circles.mp3' },
  734590: { name: 'Tessa Violet - Just Right (dan harrison b. remix)', artistId: 19796, artistName: 'DjHoneyb', url: 'https://audio.ngfiles.com/734000/734590_Tessa-Violet---Just-Right-.mp3' },
  951493: { name: 'Something Different (feat. Talurre)', artistId: 50715, artistName: 'DerpCatOfficial', url: 'https://audio.ngfiles.com/951000/951493_Something-Different-feat-T.mp3' },
  739991: { name: 'Creo - Sphere', artistId: 50531, artistName: 'CreoMusic', url: 'https://audio.ngfiles.com/739000/739991_Creo---Sphere.mp3' },
  1036782: { name: 'AuSk - Warm Seas', artistId: 51606, artistName: 'AuSk', url: 'https://audio.ngfiles.com/1036000/1036782_AuSk---Warm-Seas.mp3' }
};

interface GdSongRecord {
  id: number;
  name: string;
  artistId: number;
  artistName: string;
  sizeMb?: string;
  url?: string;
}

interface GdUserRecord {
  userId: number;
  username: string;
  accountId: number;
}

const gdLevelMetaCache = new Map<number, { ts: number; data: any }>();
const gdLevelStringCache = new Map<number, { ts: number; data: string }>();
const gdSongMetaCache = new Map<number, { ts: number; data: GdSongRecord }>();
const gdUserCacheById = new Map<number, GdUserRecord>();
const gdUserCacheByName = new Map<string, GdUserRecord>();
let gdDailyCache: { ts: number; data: any } | null = null;
let boomlingsBlockedUntil = 0;

function trimMapCache<K, V>(map: Map<K, V>, maxEntries: number) {
  if (map.size <= maxEntries) return;
  const excess = map.size - maxEntries;
  let removed = 0;
  for (const key of map.keys()) {
    map.delete(key);
    removed++;
    if (removed >= excess) break;
  }
}

function sha1Hex(input: string): string {
  return crypto.createHash('sha1').update(input).digest('hex');
}

function gdGenSolo(levelString: string): string {
  const len = levelString.length;
  if (len < 41) return sha1Hex(`${levelString}xI25fpAapCQg`);
  const step = Math.floor(len / 40);
  let sample = '';
  for (let i = 0; i < 40; i++) {
    sample += levelString[i * step] || '';
  }
  return sha1Hex(`${sample}xI25fpAapCQg`);
}

function gdGenSolo2(somestring: string): string {
  return sha1Hex(`${somestring}xI25fpAapCQg`);
}

function gdGenMulti(items: Array<{ id: number; stars: number; verifiedCoins: number }>): string {
  let acc = '';
  for (const item of items) {
    const idStr = String(item.id);
    acc += `${idStr[0] || ''}${idStr[idStr.length - 1] || ''}${item.stars}${item.verifiedCoins}`;
  }
  return sha1Hex(`${acc}xI25fpAapCQg`);
}

function toBase64Url(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
}

function cleanGdString(val: unknown, fallback = ''): string {
  if (val === null || val === undefined) return fallback;
  return String(val).replace(/[:#~|]/g, ' ').trim();
}

function gdDifficultyFromFilterDiff(filterDiff: number): {
  diffDenom: number;
  diffNum: number;
  isDemon: number;
  demonDiff: number;
  isAuto: number;
} {
  switch (filterDiff) {
    case 1: return { diffDenom: 10, diffNum: 50, isDemon: 0, demonDiff: 0, isAuto: 1 };
    case 2: return { diffDenom: 10, diffNum: 10, isDemon: 0, demonDiff: 0, isAuto: 0 };
    case 3: return { diffDenom: 10, diffNum: 20, isDemon: 0, demonDiff: 0, isAuto: 0 };
    case 4: return { diffDenom: 10, diffNum: 30, isDemon: 0, demonDiff: 0, isAuto: 0 };
    case 5: return { diffDenom: 10, diffNum: 40, isDemon: 0, demonDiff: 0, isAuto: 0 };
    case 6: return { diffDenom: 10, diffNum: 50, isDemon: 0, demonDiff: 0, isAuto: 0 };
    case 8: return { diffDenom: 10, diffNum: 50, isDemon: 1, demonDiff: 3, isAuto: 0 };
    case 9: return { diffDenom: 10, diffNum: 50, isDemon: 1, demonDiff: 4, isAuto: 0 };
    case 10: return { diffDenom: 10, diffNum: 50, isDemon: 1, demonDiff: 0, isAuto: 0 };
    case 11: return { diffDenom: 10, diffNum: 50, isDemon: 1, demonDiff: 5, isAuto: 0 };
    case 12: return { diffDenom: 10, diffNum: 50, isDemon: 1, demonDiff: 6, isAuto: 0 };
    default: return { diffDenom: 0, diffNum: 0, isDemon: 0, demonDiff: 0, isAuto: 0 };
  }
}

function recordGdSongMeta(songId: number, name?: string | null, artistId?: number | null, artistName?: string | null, url?: string) {
  if (!songId || songId <= 0) return;
  const known = GD_KNOWN_SONG_URLS[songId];
  const existing = gdSongMetaCache.get(songId)?.data;
  const entry: GdSongRecord = {
    id: songId,
    name: cleanGdString(name || existing?.name || known?.name || `Song #${songId}`, `Song #${songId}`),
    artistId: Number(artistId || existing?.artistId || known?.artistId || 1) || 1,
    artistName: cleanGdString(artistName || existing?.artistName || known?.artistName || 'Newgrounds', 'Newgrounds'),
    sizeMb: existing?.sizeMb || '5.00',
    url: url || existing?.url || known?.url
  };
  gdSongMetaCache.set(songId, { ts: Date.now(), data: entry });
  trimMapCache(gdSongMetaCache, 1000);
}

function recordGdUserMeta(userId: number, username?: string | null, accountId?: number | null) {
  if (!userId || userId <= 0) return;
  const cleanName = cleanGdString(username || 'Player', 'Player') || 'Player';
  const entry: GdUserRecord = {
    userId,
    username: cleanName,
    accountId: Number(accountId || 0) || 0
  };
  gdUserCacheById.set(userId, entry);
  gdUserCacheByName.set(cleanName.toLowerCase(), entry);
  trimMapCache(gdUserCacheById, 2000);
  trimMapCache(gdUserCacheByName, 2000);
}

function extractBestLevelDetails(raw: any): any {
  if (!raw || typeof raw !== 'object') return null;
  const records: any[] = Array.isArray(raw.records) ? raw.records : [];
  let description = '';
  let descEncoded = false;
  let extraString = '29_29_29_40_29_29_29_29_29_29_29_29_29_29_29_29';
  let coins = 0;
  let coinsVerified = false;
  let requestedStars = 0;
  let levelVersion = 1;
  let password = 0;
  let officialSong = Number(raw.cache_audiotrack || 0) || 0;
  let songId = Number(raw.cache_song_id || 0) || 0;
  let songName = '';
  let artistId = Number(raw.cache_song_artist_id || 0) || 0;
  let artistName = '';
  let objectsCount = Number(raw.cache_object_count || 0) || 0;
  let gameVersion = Number(raw.cache_game_version || 22) || 22;
  let relativeUpload = '1 year';
  let relativeUpdate = '1 year';
  let songIdsStr = '';
  let sfxIdsStr = '';

  for (let i = records.length - 1; i >= 0; i--) {
    const r = records[i];
    if (!r || r.is_invalid) continue;
    if (!description && typeof r.description === 'string' && r.description.length > 0) {
      description = r.description;
      descEncoded = Boolean(r.description_encoded);
    }
    if (extraString.startsWith('29_29_') && typeof r.extra_string === 'string' && r.extra_string.length > 0) {
      extraString = r.extra_string;
    }
    if (coins === 0 && typeof r.coins === 'number' && r.coins > 0) {
      coins = r.coins;
    }
    if (!coinsVerified && typeof r.coins_verified === 'boolean') {
      coinsVerified = r.coins_verified;
    }
    if (requestedStars === 0 && typeof r.requested_stars === 'number' && r.requested_stars > 0) {
      requestedStars = r.requested_stars;
    }
    if (levelVersion === 1 && typeof r.level_version === 'number' && r.level_version > 1) {
      levelVersion = r.level_version;
    }
    if (password === 0 && typeof r.password === 'number' && r.password > 0) {
      password = r.password;
    }
    if (officialSong === 0 && typeof r.official_song === 'number' && r.official_song > 0) {
      officialSong = r.official_song;
    }
    if (!songName && r.song && r.song.song_name) {
      if (r.song.online_id && (!songId || songId === r.song.online_id)) {
        songId = Number(r.song.online_id) || songId;
      }
      songName = String(r.song.song_name);
      artistName = String(r.song.artist_name || '');
      artistId = Number(r.song.artist_id || artistId || 0) || 0;
    }
    if (objectsCount === 0 && typeof r.objects_count === 'number' && r.objects_count > 0) {
      objectsCount = r.objects_count;
    }
    if (typeof r.game_version === 'number' && r.game_version > 0 && gameVersion === 22) {
      gameVersion = r.game_version;
    }
    if (relativeUpload === '1 year' && typeof r.relative_upload_date === 'string' && r.relative_upload_date) {
      relativeUpload = r.relative_upload_date;
    }
    if (relativeUpdate === '1 year' && typeof r.relative_update_date === 'string' && r.relative_update_date) {
      relativeUpdate = r.relative_update_date;
    }
    if (!songIdsStr && Array.isArray(r.song_ids) && r.song_ids.length > 0) {
      songIdsStr = r.song_ids.join(',');
    }
    if (!sfxIdsStr && Array.isArray(r.sfx_ids) && r.sfx_ids.length > 0) {
      sfxIdsStr = r.sfx_ids.join(',');
    }
  }

  const id = Number(raw.online_id);
  const userId = Number(raw.cache_user_id || 0) || 0;
  const accountId = Number(raw.cache_account_id || 0) || 0;
  const username = cleanGdString(raw.cache_username || 'Unknown', 'Unknown') || 'Unknown';
  const stars = Number(raw.cache_stars || 0) || 0;
  const filterDiff = Number(raw.cache_filter_difficulty || 0) || 0;
  const verifiedCoins = stars > 0 && (coins > 0 || coinsVerified) ? 1 : 0;

  recordGdUserMeta(userId, username, accountId);
  if (songId > 0) {
    recordGdSongMeta(songId, songName, artistId, artistName);
  }

  return {
    id,
    name: cleanGdString(raw.cache_level_name || `Level ${id}`, `Level ${id}`) || `Level ${id}`,
    descB64: description ? (descEncoded ? description : toBase64Url(description)) : '',
    descText: descEncoded && description
      ? Buffer.from(description.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')
      : description,
    version: levelVersion,
    userId,
    accountId,
    username,
    filterDiff,
    downloads: Number(raw.cache_downloads || 0) || 0,
    likes: Number(raw.cache_likes || 0) || 0,
    officialSong,
    gameVersion,
    stars,
    featured: Number(raw.cache_featured || 0) || 0,
    epic: Number(raw.cache_epic || 0) || 0,
    objectsCount,
    length: Number(raw.cache_length || 0) || 0,
    original: Number(raw.cache_original || 0) || 0,
    twoPlayer: raw.cache_two_player ? 1 : 0,
    relativeUpload,
    relativeUpdate,
    songId,
    songName,
    artistId,
    artistName,
    extraString,
    coins,
    verifiedCoins,
    requestedStars,
    password,
    songIdsStr,
    sfxIdsStr
  };
}

async function fetchGdHistoryLevel(levelId: number, includeFull = true): Promise<any | null> {
  if (!Number.isFinite(levelId) || levelId <= 0) return null;
  const cached = gdLevelMetaCache.get(levelId);
  if (cached && Date.now() - cached.ts < 15 * 60 * 1000 && (!includeFull || cached.data._full)) {
    return cached.data;
  }
  try {
    const endpoint = includeFull
      ? `${GD_HISTORY_API}/level/${levelId}/`
      : `${GD_HISTORY_API}/level/${levelId}/brief`;
    const r = await fetch(endpoint, { signal: AbortSignal.timeout(4500) });
    if (!r.ok) return null;
    const json: any = await r.json();
    if (!json || !json.online_id) return null;
    const normalized = extractBestLevelDetails(json);
    if (!normalized) return null;
    normalized._full = includeFull;
    gdLevelMetaCache.set(levelId, { ts: Date.now(), data: normalized });
    trimMapCache(gdLevelMetaCache, 2000);
    return normalized;
  } catch {
    return null;
  }
}

async function fetchGdHistoryDaily(): Promise<any | null> {
  if (gdDailyCache && Date.now() - gdDailyCache.ts < 5 * 60 * 1000) {
    return gdDailyCache.data;
  }
  try {
    const r = await fetch(`${GD_HISTORY_API}/daily/`, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) return null;
    const json = await r.json();
    if (!json || typeof json !== 'object') return null;
    gdDailyCache = { ts: Date.now(), data: json };
    return json;
  } catch {
    return null;
  }
}

async function fetchPlayableLevelString(levelId: number): Promise<string | null> {
  const cached = gdLevelStringCache.get(levelId);
  if (cached && Date.now() - cached.ts < 6 * 60 * 60 * 1000) {
    return cached.data;
  }
  const src = GD_PLAYABLE_SOURCES[levelId];
  if (!src) return null;
  try {
    const r = await fetch(src.url, { signal: AbortSignal.timeout(15000) });
    if (!r.ok) return null;
    const raw = await r.text();
    let levelString = '';
    if (src.format === 'gmd') {
      const m = /<k>k4<\/k>\s*<s>([^<]+)<\/s>/i.exec(raw);
      if (m && m[1]) levelString = m[1].trim();
    } else if (src.format === 'js') {
      let body = raw.trim();
      body = body.replace(/^export\s+default\s+`/, '').replace(/`;?\s*$/, '');
      if (body.length > 50) {
        levelString = zlib.gzipSync(Buffer.from(body, 'utf8')).toString('base64').replace(/\+/g, '-').replace(/\//g, '_');
      }
    } else {
      levelString = raw.trim();
    }
    if (!levelString || levelString.length < 16) return null;
    gdLevelStringCache.set(levelId, { ts: Date.now(), data: levelString });
    trimMapCache(gdLevelStringCache, 80);
    return levelString;
  } catch {
    return null;
  }
}

async function resolveGdSongInfo(songId: number): Promise<GdSongRecord | null> {
  if (!Number.isFinite(songId) || songId <= 0) return null;
  const cached = gdSongMetaCache.get(songId);
  if (cached?.data?.url && Date.now() - cached.ts < 30 * 60 * 1000) {
    return cached.data;
  }

  // First race live Boomlings song relays (api.sngdu.com / api.ixl.college) for the exact song URL
  try {
    const relayEndpoints = [
      `https://api.sngdu.com/?b=${encodeURIComponent('database/getGJSongInfo.php')}`,
      `https://api.ixl.college/?b=${encodeURIComponent('database/getGJSongInfo.php')}`
    ];
    const songRaw = await Promise.any(
      relayEndpoints.map(async (url) => {
        const r = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': '' },
          body: `songID=${songId}&secret=Wmfd2893gb7`,
          signal: AbortSignal.timeout(3500)
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const text = await r.text();
        if (!text || text === '-1' || !text.includes('~|~') || isGdErrorPayload(text)) throw new Error('Invalid song payload');
        return text;
      })
    );
    const parts = songRaw.split('~|~');
    const sm: Record<string, string> = {};
    for (let i = 0; i + 1 < parts.length; i += 2) sm[parts[i]] = parts[i + 1];
    let resolvedUrl = sm['10'] ? decodeURIComponent(sm['10']).trim() : '';
    if ((!resolvedUrl || resolvedUrl === '-' || resolvedUrl === 'CUSTOM' || !/^https?:\/\//i.test(resolvedUrl)) && songId >= 10000000) {
      resolvedUrl = `https://geometrydashfiles.b-cdn.net/music/${songId}.ogg`;
    }
    if (resolvedUrl && resolvedUrl !== '-' && /^https?:\/\//i.test(resolvedUrl)) {
      const rec: GdSongRecord = {
        id: songId,
        name: cleanGdString(sm['2'] || `Song #${songId}`, `Song #${songId}`),
        artistId: Number(sm['3'] || 1) || 1,
        artistName: cleanGdString(sm['4'] || 'Newgrounds', 'Newgrounds'),
        sizeMb: sm['5'] || '5.00',
        url: resolvedUrl
      };
      gdSongMetaCache.set(songId, { ts: Date.now(), data: rec });
      trimMapCache(gdSongMetaCache, 1000);
      return rec;
    }
  } catch {}

  const known = GD_KNOWN_SONG_URLS[songId];
  if (known) {
    const rec: GdSongRecord = { id: songId, name: known.name, artistId: known.artistId, artistName: known.artistName, sizeMb: '5.00', url: known.url };
    gdSongMetaCache.set(songId, { ts: Date.now(), data: rec });
    return rec;
  }

  if (songId >= 10000000) {
    const oggUrl = `https://geometrydashfiles.b-cdn.net/music/${songId}.ogg`;
    try {
      const headRes = await fetch(oggUrl, { method: 'HEAD', signal: AbortSignal.timeout(2500) });
      if (headRes.ok) {
        const bytes = Number(headRes.headers.get('content-length') || 0) || 0;
        const mb = bytes > 0 ? (bytes / (1024 * 1024)).toFixed(2) : '3.00';
        const meta = cached?.data;
        const rec: GdSongRecord = {
          id: songId,
          name: meta?.name || `Song ${songId}`,
          artistId: meta?.artistId || 0,
          artistName: meta?.artistName || 'GD Music Library',
          sizeMb: mb,
          url: oggUrl
        };
        gdSongMetaCache.set(songId, { ts: Date.now(), data: rec });
        return rec;
      }
    } catch {}
  }

  // Try official GD whitelisted song CDN
  try {
    const gdcUrl = `https://geometrydashcontent.b-cdn.net/songs/${songId}.mp3`;
    const headRes = await fetch(gdcUrl, { method: 'HEAD', signal: AbortSignal.timeout(2500) });
    if (headRes.ok) {
      const bytes = Number(headRes.headers.get('content-length') || 0) || 0;
      const mb = bytes > 0 ? (bytes / (1024 * 1024)).toFixed(2) : '5.00';
      const meta = cached?.data;
      const rec: GdSongRecord = {
        id: songId,
        name: meta?.name || `Song #${songId}`,
        artistId: meta?.artistId || 1,
        artistName: meta?.artistName || 'Newgrounds',
        sizeMb: mb,
        url: gdcUrl
      };
      gdSongMetaCache.set(songId, { ts: Date.now(), data: rec });
      return rec;
    }
  } catch {}

  let songMeta = cached?.data;
  if (!songMeta) {
    try {
      const sRes = await fetch(`${GD_HISTORY_API}/search/level/advanced/?filter=${encodeURIComponent(`cache_song_id = ${songId}`)}&limit=1`, { signal: AbortSignal.timeout(3000) });
      if (sRes.ok) {
        const sJson: any = await sRes.json();
        const hitId = sJson?.hits?.[0]?.online_id;
        if (hitId) {
          await fetchGdHistoryLevel(Number(hitId), true);
          songMeta = gdSongMetaCache.get(songId)?.data;
        }
      }
    } catch {}
  }

  if (songMeta && songMeta.name) {
    const folder = Math.floor(songId / 1000) * 1000;
    const rawName = songMeta.name.trim();
    const slugForms = new Set<string>();
    for (const base of [
      rawName.replace(/[^a-zA-Z0-9]/g, '-'),
      rawName.replace(/[^a-zA-Z0-9]+/g, '-'),
      rawName.replace(/[^a-zA-Z0-9]/g, '_'),
      rawName.replace(/[^a-zA-Z0-9]+/g, '_')
    ]) {
      for (const len of [26, 25, 24, base.length]) {
        const cut = base.slice(0, len);
        if (cut) slugForms.add(cut);
        const trimmed = cut.replace(/^[-_]+|[-_]+$/g, '');
        if (trimmed) slugForms.add(trimmed);
      }
    }
    const candidateUrls = [...slugForms].slice(0, 12).map((sl) => `https://audio.ngfiles.com/${folder}/${songId}_${sl}.mp3`);
    try {
      const hitUrl = await Promise.any(
        candidateUrls.map(async (u) => {
          const r = await fetch(u, { method: 'HEAD', signal: AbortSignal.timeout(2200) });
          if (r.ok) return u;
          throw new Error('404');
        })
      );
      const out: GdSongRecord = { ...songMeta, url: hitUrl };
      gdSongMetaCache.set(songId, { ts: Date.now(), data: out });
      return out;
    } catch {}
  }

  return songMeta || null;
}

function formatGdSongString(song: GdSongRecord): string {
  const urlField = song.url ? encodeURIComponent(song.url) : '';
  return `1~|~${song.id}~|~2~|~${cleanGdString(song.name, 'Unknown')}~|~3~|~${song.artistId || 1}~|~4~|~${cleanGdString(song.artistName, 'Unknown')}~|~5~|~${song.sizeMb || '5.00'}~|~6~|~~|~10~|~${urlField}~|~7~|~~|~8~|~1`;
}

function formatGdLevelSummary(lvl: any): string {
  const diff = gdDifficultyFromFilterDiff(lvl.filterDiff);
  return [
    `1:${lvl.id}`,
    `2:${lvl.name}`,
    `5:${lvl.version}`,
    `6:${lvl.userId}`,
    `8:${diff.diffDenom}`,
    `9:${diff.diffNum}`,
    `10:${lvl.downloads}`,
    `12:${lvl.officialSong}`,
    `13:${lvl.gameVersion}`,
    `14:${lvl.likes}`,
    `17:${diff.isDemon}`,
    `43:${diff.demonDiff}`,
    `25:${diff.isAuto}`,
    `18:${lvl.stars}`,
    `19:${lvl.featured}`,
    `42:${lvl.epic}`,
    `45:${lvl.objectsCount}`,
    `15:${lvl.length}`,
    `30:${lvl.original}`,
    `31:${lvl.twoPlayer}`,
    `37:${lvl.coins}`,
    `38:${lvl.verifiedCoins}`,
    `39:${lvl.requestedStars}`,
    `46:1`,
    `47:2`,
    `40:0`,
    `35:${lvl.songId}`
  ].join(':');
}

function doesLevelMatchSearchParams(lvl: any, params: URLSearchParams): boolean {
  const diff = String(params.get('diff') || '-').trim();
  const demonFilter = Number(params.get('demonFilter') || 0) || 0;
  if (diff && diff !== '-') {
    if (diff === '-1') {
      if (lvl.filterDiff !== 0) return false;
    } else if (diff === '-3') {
      if (lvl.filterDiff !== 1) return false;
    } else if (diff === '-2') {
      if (lvl.filterDiff < 8 || lvl.filterDiff > 12) return false;
      if (demonFilter === 1 && lvl.filterDiff !== 8) return false;
      if (demonFilter === 2 && lvl.filterDiff !== 9) return false;
      if (demonFilter === 3 && lvl.filterDiff !== 10) return false;
      if (demonFilter === 4 && lvl.filterDiff !== 11) return false;
      if (demonFilter === 5 && lvl.filterDiff !== 12) return false;
    } else {
      const allowed = diff.split(',').map((d) => Number(d.trim()) + 1).filter((n) => n >= 2 && n <= 6);
      if (allowed.length > 0 && !allowed.includes(lvl.filterDiff)) return false;
    }
  }
  const len = String(params.get('len') || '-').trim();
  if (len && len !== '-') {
    const allowedLens = len.split(',').map((n) => Number(n.trim())).filter((n) => Number.isFinite(n));
    if (allowedLens.length > 0 && !allowedLens.includes(lvl.length)) return false;
  }
  if (params.get('star') === '1' && lvl.stars <= 0) return false;
  if (params.get('noStar') === '1' && lvl.stars !== 0) return false;
  if (params.get('twoPlayer') === '1' && lvl.twoPlayer !== 1) return false;
  if (params.get('original') === '1' && lvl.original !== 0) return false;
  if (params.get('coins') === '1' && (!lvl.verifiedCoins || lvl.coins <= 0)) return false;

  const wantFeat = params.get('featured') === '1';
  const wantEpic = params.get('epic') === '1';
  const wantLegend = params.get('legendary') === '1';
  const wantMythic = params.get('mythic') === '1';
  if (wantFeat || wantEpic || wantLegend || wantMythic) {
    const matched =
      (wantFeat && lvl.featured > 0) ||
      (wantEpic && lvl.epic === 1) ||
      (wantLegend && lvl.epic === 2) ||
      (wantMythic && lvl.epic === 3);
    if (!matched) return false;
  }

  const songParam = Number(params.get('song') || 0) || 0;
  if (songParam > 0) {
    if (params.get('customSong') === '1') {
      if (lvl.songId !== songParam) return false;
    } else {
      if (lvl.songId !== 0 || lvl.officialSong !== songParam - 1) return false;
    }
  }
  return true;
}

async function handleSyntheticGetGjLevels(params: URLSearchParams): Promise<string> {
  const type = Number(params.get('type') || 0) || 0;
  const page = Math.max(0, Number(params.get('page') || 0) || 0);
  const str = String(params.get('str') || '').trim();
  const offset = page * 10;

  let levels: any[] = [];
  let totalCount = 0;

  // Special lists: Daily safe (21), Weekly safe (22), Event safe (25)
  if (type === 21 || type === 22 || type === 25) {
    const dailyData = await fetchGdHistoryDaily();
    if (dailyData) {
      let pool: any[] = [];
      if (type === 22) {
        pool = Array.isArray(dailyData.Weekly) ? dailyData.Weekly : [];
      } else if (type === 25) {
        pool = Array.isArray(dailyData.Event) ? dailyData.Event : [];
      } else {
        const yearKeys = Object.keys(dailyData).filter((k) => /^\d{4}$/.test(k)).sort((a, b) => Number(b) - Number(a));
        for (const y of yearKeys) {
          if (Array.isArray(dailyData[y])) pool.push(...dailyData[y]);
        }
      }
      totalCount = pool.length;
      const slice = pool.slice(offset, offset + 10);
      const hydrated = await Promise.all(slice.map((h) => fetchGdHistoryLevel(Number(h.online_id), true)));
      levels = hydrated.filter(Boolean);
    }
  } else if ((type === 10 || type === 19) && str) {
    const ids = str.split(',').map((s) => Number(s.trim())).filter((n) => n > 0).slice(0, 10);
    totalCount = ids.length;
    const hydrated = await Promise.all(ids.map((id) => fetchGdHistoryLevel(id, true)));
    levels = hydrated.filter(Boolean);
  } else if (str && /^\d+$/.test(str) && type !== 5) {
    const exactId = Number(str);
    const exact = await fetchGdHistoryLevel(exactId, true);
    if (exact) {
      levels = [exact];
      totalCount = 1;
    }
  }

  if (levels.length === 0 && !(type === 21 || type === 22 || type === 25 || type === 10 || type === 19)) {
    const filters: string[] = ['is_deleted = false'];
    let sort = 'cache_likes:desc';

    if (!str) {
      filters.push('cache_likes < 500000000');
    }

    if (type === 5 && str) {
      if (/^\d+$/.test(str)) {
        filters.push(`cache_user_id = ${Number(str)}`);
      } else {
        filters.push(`cache_username = "${str.replace(/"/g, '')}"`);
      }
      sort = 'online_id:desc';
    } else if (type === 1) {
      sort = 'cache_downloads:desc';
    } else if (type === 2) {
      sort = 'cache_likes:desc';
    } else if (type === 3) {
      filters.push('online_id > 120000000');
      sort = 'cache_likes:desc';
    } else if (type === 4) {
      sort = 'online_id:desc';
    } else if (type === 6 || type === 17) {
      filters.push('cache_featured > 0');
      sort = 'cache_featured:desc';
    } else if (type === 7) {
      filters.push('cache_object_count > 9999');
      sort = 'online_id:desc';
    } else if (type === 11) {
      filters.push('cache_stars > 0');
      sort = 'cache_featured:desc';
    } else if (type === 16) {
      filters.push('cache_epic > 0');
      sort = 'cache_featured:desc';
    }

    const diff = String(params.get('diff') || '-').trim();
    const demonFilter = Number(params.get('demonFilter') || 0) || 0;
    if (diff && diff !== '-') {
      if (diff === '-1') {
        filters.push('cache_filter_difficulty = 0');
      } else if (diff === '-3') {
        filters.push('cache_filter_difficulty = 1');
      } else if (diff === '-2') {
        if (demonFilter === 1) filters.push('cache_filter_difficulty = 8');
        else if (demonFilter === 2) filters.push('cache_filter_difficulty = 9');
        else if (demonFilter === 3) filters.push('cache_filter_difficulty = 10');
        else if (demonFilter === 4) filters.push('cache_filter_difficulty = 11');
        else if (demonFilter === 5) filters.push('cache_filter_difficulty = 12');
        else filters.push('(cache_filter_difficulty >= 8 AND cache_filter_difficulty <= 12)');
      } else {
        const mapped = diff
          .split(',')
          .map((d) => Number(d.trim()) + 1)
          .filter((n) => Number.isFinite(n) && n >= 2 && n <= 6);
        if (mapped.length === 1) {
          filters.push(`cache_filter_difficulty = ${mapped[0]}`);
        } else if (mapped.length > 1) {
          filters.push(`(${mapped.map((n) => `cache_filter_difficulty = ${n}`).join(' OR ')})`);
        }
      }
    }

    const len = String(params.get('len') || '-').trim();
    if (len && len !== '-') {
      const lenParts = len.split(',').map((l) => Number(l.trim())).filter((n) => Number.isFinite(n) && n >= 0 && n <= 5);
      if (lenParts.length === 1) {
        filters.push(`cache_length = ${lenParts[0]}`);
      } else if (lenParts.length > 1) {
        filters.push(`(${lenParts.map((n) => `cache_length = ${n}`).join(' OR ')})`);
      }
    }

    if (params.get('star') === '1') filters.push('cache_stars > 0');
    if (params.get('noStar') === '1') filters.push('cache_stars = 0');
    if (params.get('twoPlayer') === '1') filters.push('cache_two_player = true');
    if (params.get('original') === '1') filters.push('cache_original = 0');

    const epicOrs: string[] = [];
    if (params.get('featured') === '1') epicOrs.push('cache_featured > 0');
    if (params.get('epic') === '1') epicOrs.push('cache_epic = 1');
    if (params.get('legendary') === '1') epicOrs.push('cache_epic = 2');
    if (params.get('mythic') === '1') epicOrs.push('cache_epic = 3');
    if (epicOrs.length === 1) filters.push(epicOrs[0]);
    else if (epicOrs.length > 1) filters.push(`(${epicOrs.join(' OR ')})`);

    const songParam = Number(params.get('song') || 0) || 0;
    if (songParam > 0) {
      if (params.get('customSong') === '1') {
        filters.push(`cache_song_id = ${songParam}`);
      } else {
        filters.push(`cache_audiotrack = ${songParam - 1}`);
        filters.push('cache_song_id = 0');
      }
    }

    const qs = new URLSearchParams();
    if (str && type !== 5) qs.set('query', str);
    qs.set('filter', filters.join(' AND '));
    qs.set('sort', sort);
    qs.set('limit', '10');
    qs.set('offset', String(offset));

    try {
      const searchRes = await fetch(`${GD_HISTORY_API}/search/level/advanced/?${qs.toString()}`, {
        signal: AbortSignal.timeout(5000)
      });
      if (searchRes.ok) {
        const searchJson: any = await searchRes.json();
        const hits: any[] = Array.isArray(searchJson?.hits) ? searchJson.hits : [];
        totalCount = Number(searchJson?.estimatedTotalHits || hits.length) || 0;
        const hydrated = await Promise.all(
          hits.map(async (h) => {
            const full = await fetchGdHistoryLevel(Number(h.online_id), true);
            return full || extractBestLevelDetails(h);
          })
        );
        levels = hydrated.filter(Boolean);
      }
    } catch {}
  }

  // On page 0 of general browse lists (Featured / Awarded / Hall of Fame / Top Liked / Top Downloaded),
  // surface matching playable iconic levels alongside live GDHistory results so Play works immediately.
  if (!str && page === 0 && [1, 2, 6, 11, 16, 17].includes(type)) {
    const fetchedPlayable = await Promise.all(GD_PRIORITY_PLAYABLE_IDS.map((id) => fetchGdHistoryLevel(id, true)));
    const matchingPlayable = fetchedPlayable.filter((lvl) => {
      if (!lvl) return false;
      if ((type === 6 || type === 17) && lvl.featured <= 0 && lvl.epic <= 0) return false;
      if (type === 11 && lvl.stars <= 0) return false;
      if (type === 16 && lvl.epic <= 0) return false;
      return doesLevelMatchSearchParams(lvl, params);
    });
    if (matchingPlayable.length > 0) {
      const seen = new Set<number>(matchingPlayable.map((l) => l.id));
      const merged = [...matchingPlayable, ...levels.filter((l) => !seen.has(l.id))].slice(0, 10);
      levels = merged;
      totalCount = Math.max(totalCount, levels.length);
    }
  }

  if (levels.length === 0) return '-1';

  const levelStrings: string[] = [];
  const userMap = new Map<number, string>();
  const songMap = new Map<number, string>();
  const hashItems: Array<{ id: number; stars: number; verifiedCoins: number }> = [];

  for (const lvl of levels) {
    levelStrings.push(formatGdLevelSummary(lvl));
    if (lvl.userId > 0 && !userMap.has(lvl.userId)) {
      userMap.set(lvl.userId, `${lvl.userId}:${lvl.username}:${lvl.accountId || 0}`);
    }
    if (lvl.songId > 0 && !songMap.has(lvl.songId)) {
      const cachedSong = gdSongMetaCache.get(lvl.songId)?.data;
      const songRec: GdSongRecord = cachedSong || {
        id: lvl.songId,
        name: lvl.songName || `Song #${lvl.songId}`,
        artistId: lvl.artistId || 1,
        artistName: lvl.artistName || 'Newgrounds',
        sizeMb: '5.00',
        url: GD_KNOWN_SONG_URLS[lvl.songId]?.url
      };
      songMap.set(lvl.songId, formatGdSongString(songRec));
    }
    hashItems.push({
      id: lvl.id,
      stars: lvl.stars,
      verifiedCoins: lvl.verifiedCoins
    });
  }

  const finalTotal = Math.max(totalCount, offset + levels.length);
  const gv = Number(params.get('gameVersion') || 22) || 22;
  const hash = gdGenMulti(hashItems);

  if (gv > 18) {
    return `${levelStrings.join('|')}#${[...userMap.values()].join('|')}#${[...songMap.values()].join('~:~')}#${finalTotal}:${offset}:10#${hash}`;
  }
  return `${levelStrings.join('|')}#${[...userMap.values()].join('|')}#${finalTotal}:${offset}:10#${hash}`;
}

async function handleSyntheticDownloadGjLevel(params: URLSearchParams): Promise<string> {
  const rawLevelId = Number(params.get('levelID') || 0) || 0;
  if (!rawLevelId) return '-1';

  let targetId = rawLevelId;
  let dailyId = 0;
  let isDaily = false;

  if (rawLevelId === -1 || rawLevelId === -2 || rawLevelId === -3) {
    const dailyData = await fetchGdHistoryDaily();
    if (!dailyData) return '-1';
    isDaily = true;
    if (rawLevelId === -2) {
      const weeklyEntry = dailyData.Weekly?.[0];
      if (!weeklyEntry?.online_id) return '-1';
      targetId = Number(weeklyEntry.online_id);
      dailyId = Number(weeklyEntry.cache_daily_id || 100001) || 100001;
    } else if (rawLevelId === -3) {
      const eventEntry = dailyData.Event?.[0];
      if (!eventEntry?.online_id) return '-1';
      targetId = Number(eventEntry.online_id);
      dailyId = Number(eventEntry.cache_daily_id || 200001) || 200001;
    } else {
      const yearKeys = Object.keys(dailyData).filter((k) => /^\d{4}$/.test(k)).sort((a, b) => Number(b) - Number(a));
      const latestEntry = yearKeys.length > 0 ? dailyData[yearKeys[0]]?.[0] : null;
      if (!latestEntry?.online_id) return '-1';
      targetId = Number(latestEntry.online_id);
      dailyId = Number(latestEntry.cache_daily_id || 1) || 1;
    }
  }

  const [lvl, levelString] = await Promise.all([
    fetchGdHistoryLevel(targetId, true),
    fetchPlayableLevelString(targetId)
  ]);

  if (!lvl || !levelString) return '-1';

  const diff = gdDifficultyFromFilterDiff(lvl.filterDiff);
  const rawPass = 0;
  const fields = [
    `1:${lvl.id}`,
    `2:${lvl.name}`,
    `3:${lvl.descB64}`,
    `4:${levelString}`,
    `5:${lvl.version}`,
    `6:${lvl.userId}`,
    `8:${diff.diffDenom}`,
    `9:${diff.diffNum}`,
    `10:${lvl.downloads}`,
    `11:1`,
    `12:${lvl.officialSong}`,
    `13:${lvl.gameVersion}`,
    `14:${lvl.likes}`,
    `17:${diff.isDemon}`,
    `43:${diff.demonDiff}`,
    `25:${diff.isAuto}`,
    `18:${lvl.stars}`,
    `19:${lvl.featured}`,
    `42:${lvl.epic}`,
    `45:${lvl.objectsCount}`,
    `15:${lvl.length}`,
    `30:${lvl.original}`,
    `31:${lvl.twoPlayer}`,
    `28:${cleanGdString(lvl.relativeUpload, '1 year')}`,
    `29:${cleanGdString(lvl.relativeUpdate, '1 year')}`,
    `35:${lvl.songId}`,
    `36:${lvl.extraString}`,
    `37:${lvl.coins}`,
    `38:${lvl.verifiedCoins}`,
    `39:${lvl.requestedStars}`,
    `46:1`,
    `47:2`,
    `48:0`,
    `40:0`,
    `27:${rawPass}`,
    `52:${lvl.songIdsStr}`,
    `53:${lvl.sfxIdsStr}`,
    `57:0`
  ];
  if (isDaily) {
    fields.push(`41:${dailyId}`);
  }

  const solo = gdGenSolo(levelString);
  const somestring = `${lvl.userId},${lvl.stars},${diff.isDemon},${lvl.id},${lvl.verifiedCoins},${lvl.featured},${rawPass},${dailyId}`;
  const solo2 = gdGenSolo2(somestring);
  let out = `${fields.join(':')}#${solo}#${solo2}`;
  if (isDaily) {
    out += `#${lvl.userId}:${lvl.username}:${lvl.accountId || 0}`;
  }
  return out;
}

async function handleSyntheticDailyLevel(params: URLSearchParams): Promise<string> {
  const isWeekly = params.get('weekly') === '1' || params.get('type') === '1';
  const dailyData = await fetchGdHistoryDaily();
  if (!dailyData) return '-1';

  const now = new Date();
  let dailyId = 1;
  let secondsLeft = 3600;

  if (isWeekly) {
    const weeklyEntry = dailyData.Weekly?.[0];
    if (!weeklyEntry) return '-1';
    dailyId = Number(weeklyEntry.cache_daily_id || 100001) || 100001;
    const daysUntilMonday = (8 - now.getUTCDay()) % 7 || 7;
    const nextReset = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + daysUntilMonday, 0, 0, 0);
    secondsLeft = Math.max(60, Math.floor((nextReset - now.getTime()) / 1000));
  } else {
    const yearKeys = Object.keys(dailyData).filter((k) => /^\d{4}$/.test(k)).sort((a, b) => Number(b) - Number(a));
    const latestEntry = yearKeys.length > 0 ? dailyData[yearKeys[0]]?.[0] : null;
    if (!latestEntry) return '-1';
    dailyId = Number(latestEntry.cache_daily_id || 1) || 1;
    const nextMidnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0);
    secondsLeft = Math.max(60, Math.floor((nextMidnight - now.getTime()) / 1000));
  }
  return `${dailyId}|${secondsLeft}`;
}

async function handleSyntheticGetGjUsers(params: URLSearchParams): Promise<string> {
  const str = String(params.get('str') || '').trim();
  if (!str) return '-1';
  const cached = gdUserCacheByName.get(str.toLowerCase());
  if (cached) {
    return `1:${cached.username}:2:${cached.userId}:13:0:17:0:6::9:0:10:0:11:3:14:0:15:0:16:${cached.accountId}:3:0:8:0:4:0:7:0:52:0#1:0:10`;
  }
  try {
    const r = await fetch(`${GD_HISTORY_API}/search/level/advanced/?filter=${encodeURIComponent(`cache_username = "${str.replace(/"/g, '')}"`)}&limit=1`, { signal: AbortSignal.timeout(3500) });
    if (r.ok) {
      const j: any = await r.json();
      const h = j?.hits?.[0];
      if (h?.cache_user_id) {
        const name = cleanGdString(h.cache_username || str, str);
        const userId = Number(h.cache_user_id);
        const accountId = Number(h.cache_account_id || 0) || 0;
        recordGdUserMeta(userId, name, accountId);
        return `1:${name}:2:${userId}:13:0:17:0:6::9:0:10:0:11:3:14:0:15:0:16:${accountId}:3:0:8:0:4:0:7:0:52:0#1:0:10`;
      }
    }
  } catch {}
  return '-1';
}

async function handleSyntheticGetGjUserInfo(params: URLSearchParams): Promise<string> {
  const targetAccountId = Number(params.get('targetAccountID') || 0) || 0;
  if (!targetAccountId) return '-1';
  for (const u of gdUserCacheById.values()) {
    if (u.accountId === targetAccountId || u.userId === targetAccountId) {
      return `1:${u.username}:2:${u.userId}:13:0:17:0:10:0:11:3:51:0:3:0:46:0:4:0:8:0:18:0:19:0:50:0:20:0:21:1:22:1:23:1:24:1:25:1:26:1:28:0:43:1:48:1:53:0:54:0:30:0:16:${u.accountId}:31:0:44::45::49:0:52:0`;
    }
  }
  try {
    const r = await fetch(`${GD_HISTORY_API}/search/level/advanced/?filter=${encodeURIComponent(`cache_account_id = ${targetAccountId}`)}&limit=1`, { signal: AbortSignal.timeout(3500) });
    if (r.ok) {
      const j: any = await r.json();
      const h = j?.hits?.[0];
      if (h?.cache_user_id) {
        const name = cleanGdString(h.cache_username || 'Player', 'Player');
        const userId = Number(h.cache_user_id);
        recordGdUserMeta(userId, name, targetAccountId);
        return `1:${name}:2:${userId}:13:0:17:0:10:0:11:3:51:0:3:0:46:0:4:0:8:0:18:0:19:0:50:0:20:0:21:1:22:1:23:1:24:1:25:1:26:1:28:0:43:1:48:1:53:0:54:0:30:0:16:${targetAccountId}:31:0:44::45::49:0:52:0`;
      }
    }
  } catch {}
  return '-1';
}

function parseGdFormParams(req: Request, bodyBuf?: Buffer): URLSearchParams {
  const params = new URLSearchParams();
  if (bodyBuf && bodyBuf.length > 0) {
    const raw = bodyBuf.toString('utf8');
    const parsed = new URLSearchParams(raw);
    parsed.forEach((v, k) => params.set(k, v));
  }
  for (const [k, v] of Object.entries(req.query || {})) {
    if (k !== 'url' && k !== 'via' && typeof v === 'string' && !params.has(k)) {
      params.set(k, v);
    }
  }
  return params;
}

function isGdErrorPayload(text: string): boolean {
  const headText = text.trimStart();
  if (!headText) return true;
  return (
    /^<!doctype\s+html/i.test(headText) ||
    /^<html\b/i.test(headText) ||
    /^error code:\s*\d+/i.test(headText) ||
    /^gd server error:/i.test(headText) ||
    /attention required!|just a moment\.\.\.|cf-error|endpoint not allowed/i.test(headText) ||
    (/^</.test(headText) && /<(?:html|head|body|title|h1|center)/i.test(headText))
  );
}

async function fetchBoomlingsRelay(dbPath: string, formBody: string): Promise<string | null> {
  const cleanDb = dbPath.replace(/^\/+/, '');
  const isSongCall = /getgjsonginfo\.php$/i.test(cleanDb);
  if (!isSongCall && Date.now() < boomlingsBlockedUntil) return null;
  const targetUrl = `https://www.boomlings.com/${cleanDb}`;
  const candidates = [
    `https://api.sngdu.com/?b=${encodeURIComponent(cleanDb)}`,
    `https://api.ixl.college/?b=${encodeURIComponent(cleanDb)}`,
    targetUrl,
    ...BOOMLINGS_WORKERS.map((base) => `${base}${encodeURIComponent(targetUrl)}`)
  ];
  try {
    return await Promise.any(
      candidates.map(async (url) => {
        const r = await fetch(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'User-Agent': ''
          },
          body: formBody,
          signal: AbortSignal.timeout(3500)
        });
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const text = await r.text();
        if (isGdErrorPayload(text)) throw new Error('Cloudflare/HTML error');
        return text;
      })
    );
  } catch {
    if (!isSongCall) {
      boomlingsBlockedUntil = Date.now() + 30 * 1000;
    }
    return null;
  }
}

const GD_OFFICIAL_SONGS: Array<{ name: string; author: string }> = [
  { name: 'Stereo Madness', author: 'ForeverBound' },
  { name: 'Back On Track', author: 'DJVI' },
  { name: 'Polargeist', author: 'Step' },
  { name: 'Dry Out', author: 'DJVI' },
  { name: 'Base After Base', author: 'DJVI' },
  { name: 'Cant Let Go', author: 'DJVI' },
  { name: 'Jumper', author: 'Waterflame' },
  { name: 'Time Machine', author: 'Waterflame' },
  { name: 'Cycles', author: 'DJVI' },
  { name: 'xStep', author: 'DJVI' },
  { name: 'Clutterfunk', author: 'Waterflame' },
  { name: 'Theory of Everything', author: 'dj-Nate' },
  { name: 'Electroman Adventures', author: 'Waterflame' },
  { name: 'Clubstep', author: 'dj-Nate' },
  { name: 'Electrodynamix', author: 'dj-Nate' },
  { name: 'Hexagon Force', author: 'Waterflame' },
  { name: 'Blast Processing', author: 'Waterflame' },
  { name: 'Theory of Everything 2', author: 'dj-Nate' },
  { name: 'Geometrical Dominator', author: 'Waterflame' },
  { name: 'Deadlocked', author: 'F-777' },
  { name: 'Fingerdash', author: 'MDK' },
  { name: 'Dash', author: 'MDK' }
];

async function resolveGdBrowserLevelJson(levelId: string): Promise<Record<string, any> | null> {
  const numericId = Number(levelId) || 0;
  const raw = await fetchBoomlingsRelay('database/downloadGJLevel22.php', `levelID=${encodeURIComponent(levelId)}&secret=Wmfd2893gb7`);
  if (raw && raw !== '-1' && raw.includes(':')) {
    const segments = raw.split('#');
    const lvlParts = (segments[0] || '').split(':');
    const m: Record<string, string> = {};
    for (let i = 0; i + 1 < lvlParts.length; i += 2) {
      m[lvlParts[i]] = lvlParts[i + 1];
    }

    let author = '-';
    for (const seg of segments.slice(1)) {
      const pm = /^\d+:([^:#|]+):\d+$/.exec(seg);
      if (pm) {
        author = pm[1];
        break;
      }
    }

    const officialIdx = parseInt(m['12'] || '0', 10) || 0;
    const customSongId = parseInt(m['35'] || '0', 10) || 0;
    let songName = GD_OFFICIAL_SONGS[officialIdx]?.name || `Track ${officialIdx}`;
    let songAuthor = GD_OFFICIAL_SONGS[officialIdx]?.author || 'RobTop';

    if (customSongId > 0) {
      const songInfo = await resolveGdSongInfo(customSongId);
      if (songInfo) {
        songName = songInfo.name;
        songAuthor = songInfo.artistName;
      }
    }

    const isAuto = m['25'] === '1';
    const isDemon = m['17'] === '1';
    const d9 = parseInt(m['9'] || '0', 10) || 0;
    const d43 = parseInt(m['43'] || '0', 10);
    let difficulty = 'N/A';
    if (isAuto) difficulty = 'Auto';
    else if (isDemon) {
      const demonNames: Record<number, string> = { 3: 'Easy Demon', 4: 'Medium Demon', 0: 'Hard Demon', 5: 'Insane Demon', 6: 'Extreme Demon' };
      difficulty = demonNames[d43] || 'Medium Demon';
    } else if (d9 > 0) {
      const diffs: Record<number, string> = { 10: 'Easy', 20: 'Normal', 30: 'Hard', 40: 'Harder', 50: 'Insane' };
      difficulty = diffs[d9] || 'N/A';
    }

    return {
      name: m['2'] || 'Unknown',
      id: m['1'] || levelId,
      description: m['3'] ? Buffer.from(m['3'].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8') : '',
      author,
      difficulty,
      downloads: parseInt(m['10'] || '0', 10) || 0,
      likes: parseInt(m['14'] || '0', 10) || 0,
      stars: parseInt(m['18'] || '0', 10) || 0,
      featured: (parseInt(m['19'] || '0', 10) || 0) > 0,
      epic: (parseInt(m['42'] || '0', 10) || 0) > 0,
      coins: parseInt(m['37'] || '0', 10) || 0,
      verifiedCoins: m['38'] === '1',
      songName,
      songAuthor,
      songID: customSongId || officialIdx
    };
  }

  const lvl = await fetchGdHistoryLevel(numericId, true);
  if (!lvl) return null;
  const diffNames: Record<number, string> = {
    0: 'N/A', 1: 'Auto', 2: 'Easy', 3: 'Normal', 4: 'Hard', 5: 'Harder', 6: 'Insane',
    8: 'Easy Demon', 9: 'Medium Demon', 10: 'Hard Demon', 11: 'Insane Demon', 12: 'Extreme Demon'
  };
  const officialIdx = lvl.officialSong || 0;
  return {
    name: lvl.name,
    id: String(lvl.id),
    description: lvl.descText || '',
    author: lvl.username,
    difficulty: diffNames[lvl.filterDiff] || 'N/A',
    downloads: lvl.downloads,
    likes: lvl.likes,
    stars: lvl.stars,
    featured: lvl.featured > 0,
    epic: lvl.epic > 0,
    coins: lvl.coins,
    verifiedCoins: lvl.verifiedCoins === 1,
    songName: lvl.songName || GD_OFFICIAL_SONGS[officialIdx]?.name || `Track ${officialIdx}`,
    songAuthor: lvl.artistName || GD_OFFICIAL_SONGS[officialIdx]?.author || 'RobTop',
    songID: lvl.songId || officialIdx
  };
}

async function handleBoomlingsFallback(endpointName: string, req: Request, bodyBuf?: Buffer): Promise<string | null> {
  const params = parseGdFormParams(req, bodyBuf);
  const lower = endpointName.toLowerCase();
  if (/^getgjlevels(?:19|20|21)\.php$/i.test(lower)) {
    return handleSyntheticGetGjLevels(params);
  }
  if (/^downloadgjlevel(?:19|20|21|22)\.php$/i.test(lower)) {
    return handleSyntheticDownloadGjLevel(params);
  }
  if (/^getgjsonginfo\.php$/i.test(lower)) {
    const songId = Number(params.get('songID') || 0) || 0;
    const song = await resolveGdSongInfo(songId);
    return song ? formatGdSongString(song) : '-1';
  }
  if (/^getgjdailylevel\.php$/i.test(lower)) {
    return handleSyntheticDailyLevel(params);
  }
  if (/^getgjusers(?:20)?\.php$/i.test(lower)) {
    return handleSyntheticGetGjUsers(params);
  }
  if (/^getgjuserinfo(?:20)?\.php$/i.test(lower)) {
    return handleSyntheticGetGjUserInfo(params);
  }
  if (/^getgj(?:comments|accountcomments|gauntlets|mappacks|scores|levelscores|challenges|rewards|topartists)/i.test(lower)) {
    return '-1';
  }
  return null;
}

async function proxyGdRequest(rawTarget: string, req: Request, res: Response) {
  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');
    res.status(204).end();
    return;
  }

  const parsed = isSafePublicUrl(rawTarget);
  if (!parsed) {
    res.status(400).send('Disallowed target URL');
    return;
  }

  const targetStr = parsed.toString();
  const host = parsed.hostname.toLowerCase();

  // Handle gdbrowser.com metadata calls reliably via GDHistory/Boomlings if Cloudflare blocks gdbrowser.com
  if (host === 'gdbrowser.com') {
    const levelMatch = /^\/api\/level\/(\d+)/i.exec(parsed.pathname);
    if (levelMatch) {
      try {
        const directRes = await fetch(targetStr, { signal: AbortSignal.timeout(3000) });
        if (directRes.ok) {
          const text = await directRes.text();
          if (!/^<!doctype|^<html/i.test(text.trimStart())) {
            res.setHeader('Access-Control-Allow-Origin', '*');
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.send(text);
            return;
          }
        }
      } catch {}
      const synthesized = await resolveGdBrowserLevelJson(levelMatch[1]);
      res.setHeader('Access-Control-Allow-Origin', '*');
      if (synthesized) {
        res.json(synthesized);
      } else {
        res.status(404).json({ error: 'Level not found' });
      }
      return;
    }
  }

  const bodyBuf = Buffer.isBuffer(req.body) && req.body.length > 0
    ? req.body
    : (typeof req.body === 'string' && req.body.length > 0 ? Buffer.from(req.body, 'utf8') : undefined);

  const isBoomlings = host === 'boomlings.com' || host.endsWith('.boomlings.com');
  const isRobtop = host === 'robtopgames.org' || host.endsWith('.robtopgames.org');
  const isNgAudio = host === 'audio.ngfiles.com' || host.endsWith('.ngfiles.com');
  const isNewgroundsHost = host === 'newgrounds.com' || host.endsWith('.newgrounds.com');
  const isGdBcdn = host === 'geometrydashfiles.b-cdn.net';
  const isGdContentCdn = host === 'geometrydashcontent.b-cdn.net';
  const isGdDatabase = isBoomlings || isRobtop;
  const isMediaRequest = isNgAudio || isNewgroundsHost || isGdBcdn || isGdContentCdn;

  const forwardHeaders: Record<string, string> = {};
  if (req.headers['content-type']) {
    forwardHeaders['Content-Type'] = String(req.headers['content-type']);
  }
  if (isGdDatabase && req.method === 'POST') {
    if (!forwardHeaders['Content-Type'] || /^(?:text\/plain|application\/x-www-form-urlencoded)\b/i.test(forwardHeaders['Content-Type'])) {
      forwardHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
    }
  }
  if (isGdDatabase) {
    forwardHeaders['User-Agent'] = '';
  }
  if (req.headers['range'] && (isMediaRequest || isRobtop)) {
    forwardHeaders['Range'] = String(req.headers['range']);
  }

  const rawPath = parsed.pathname.replace(/^\/+/, '') + parsed.search;
  const endpointName = parsed.pathname.split('/').filter(Boolean).pop() || '';

  if (isBoomlings) {
    const isSongEndpoint = /getgjsonginfo\.php$/i.test(endpointName);
    const canTryBoomlings =
      isSongEndpoint ||
      Date.now() >= boomlingsBlockedUntil ||
      /gjaccount|login|register|backup|sync|comment|like|rate|upload|delete/i.test(endpointName);
    if (canTryBoomlings) {
      const dbPath = !rawPath.startsWith('database/') && /^[a-z0-9_/-]+\.php(?:[?#]|$)/i.test(rawPath)
        ? `database/${rawPath}`
        : rawPath;
      const boomlingsTarget = `https://www.boomlings.com/${dbPath}`;
      const pathNoDb = dbPath.replace(/^database\//, '');
      const candidates = [
        `https://api.sngdu.com/?b=${encodeURIComponent(dbPath)}`,
        `https://api.ixl.college/?b=${encodeURIComponent(dbPath)}`,
        boomlingsTarget,
        ...BOOMLINGS_WORKERS.map((base) => `${base}${encodeURIComponent(boomlingsTarget)}`),
        `https://gd-proxy.webdashers.workers.dev/${pathNoDb}`
      ];
      try {
        const winner = await Promise.any(
          candidates.map(async (upstreamUrl) => {
            const upstreamRes = await fetch(upstreamUrl, {
              method: req.method,
              headers: forwardHeaders,
              body: req.method !== 'GET' && req.method !== 'HEAD' ? (bodyBuf as any) : undefined,
              signal: AbortSignal.timeout(3500)
            });
            if (!upstreamRes.ok) throw new Error(`HTTP ${upstreamRes.status}`);
            const buf = Buffer.from(await upstreamRes.arrayBuffer());
            const headText = buf.subarray(0, 512).toString('utf8');
            if (isGdErrorPayload(headText)) throw new Error('HTML/CF block');
            return { upstreamRes, buf };
          })
        );
        res.status(winner.upstreamRes.status);
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Headers', '*');
        res.send(winner.buf);
        return;
      } catch {
        if (!isSongEndpoint) {
          boomlingsBlockedUntil = Date.now() + 30 * 1000;
        }
      }
    }

    const fallbackText = await handleBoomlingsFallback(endpointName, req, bodyBuf);
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', '*');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.status(200).send(fallbackText ?? '-1');
    return;
  }

  let candidates: string[] = [];
  if (isNewgroundsHost) {
    const ngDlMatch = /^\/audio\/(?:download|listen)\/(\d+)/i.exec(parsed.pathname);
    if (ngDlMatch) {
      const resolvedSong = await resolveGdSongInfo(Number(ngDlMatch[1]));
      if (resolvedSong?.url && isSafePublicUrl(resolvedSong.url)) {
        candidates.push(resolvedSong.url);
      }
    }
    candidates.push(targetStr);
  } else if (isRobtop) {
    candidates = [
      `https://geometrydashfiles.b-cdn.net/${rawPath}`,
      `https://api.sngdu.com/?r=${encodeURIComponent(rawPath)}`,
      `https://api.ixl.college/?r=${encodeURIComponent(rawPath)}`,
      `https://api.sngdu.com/?c=${encodeURIComponent(rawPath)}`,
      targetStr
    ];
  } else if (isNgAudio) {
    candidates = [
      targetStr,
      `https://api.sngdu.com/?n=${encodeURIComponent(rawPath)}`,
      `https://api.ixl.college/?n=${encodeURIComponent(rawPath)}`
    ];
    const ngIdMatch = /\/(\d+)_[^/]+$/i.exec(parsed.pathname);
    if (ngIdMatch) {
      candidates.push(`https://geometrydashcontent.b-cdn.net/songs/${ngIdMatch[1]}.mp3`);
    }
  } else if (isGdContentCdn) {
    candidates = [targetStr];
    const gdcMatch = /^\/songs\/(\d+)\.mp3/i.exec(parsed.pathname);
    if (gdcMatch) {
      const resolvedSong = await resolveGdSongInfo(Number(gdcMatch[1]));
      if (resolvedSong?.url && resolvedSong.url !== targetStr && isSafePublicUrl(resolvedSong.url)) {
        candidates.push(resolvedSong.url);
      }
    }
  } else if (isGdBcdn) {
    candidates = [
      targetStr,
      `https://api.sngdu.com/?c=${encodeURIComponent(rawPath)}`,
      `https://api.ixl.college/?c=${encodeURIComponent(rawPath)}`
    ];
  } else {
    candidates = [targetStr];
  }

  const upstreamTimeoutMs = isMediaRequest ? 45000 : 12000;
  for (const upstreamUrl of candidates) {
    try {
      const upstreamRes = await fetch(upstreamUrl, {
        method: req.method,
        headers: forwardHeaders,
        body: req.method !== 'GET' && req.method !== 'HEAD' ? (bodyBuf as any) : undefined,
        signal: AbortSignal.timeout(upstreamTimeoutMs)
      });

      if (upstreamRes.ok) {
        if (req.method === 'HEAD') {
          res.status(upstreamRes.status);
          const upstreamCT = upstreamRes.headers.get('content-type');
          if (upstreamCT) res.setHeader('Content-Type', upstreamCT);
          for (const h of ['content-length', 'content-range', 'accept-ranges', 'etag', 'last-modified']) {
            const val = upstreamRes.headers.get(h);
            if (val) res.setHeader(h, val);
          }
          res.setHeader('Access-Control-Allow-Origin', '*');
          res.setHeader('Access-Control-Allow-Headers', '*');
          res.end();
          return;
        }

        const buf = Buffer.from(await upstreamRes.arrayBuffer());
        const headText = buf.subarray(0, 512).toString('utf8');
        if (buf.length > 0 && !isGdErrorPayload(headText)) {
          res.status(upstreamRes.status);
          const upstreamCT = upstreamRes.headers.get('content-type') || '';
          const isBinaryGd = /(octet-stream|audio|ogg|mpeg|zip|gzip)/i.test(upstreamCT);
          if (isGdDatabase && !isBinaryGd) {
            res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          } else {
            res.setHeader('Content-Type', upstreamCT || (isMediaRequest ? 'audio/mpeg' : 'text/plain; charset=utf-8'));
          }
          for (const h of ['content-range', 'accept-ranges', 'etag', 'last-modified']) {
            const val = upstreamRes.headers.get(h);
            if (val) res.setHeader(h, val);
          }
          res.setHeader('Content-Length', String(buf.length));
          res.setHeader('Access-Control-Allow-Origin', '*');
          res.setHeader('Access-Control-Allow-Headers', '*');
          res.send(buf);
          return;
        }
      }
    } catch {
      // try next candidate
    }
  }

  res.setHeader('Access-Control-Allow-Origin', '*');
  res.status(502).send('-1');
}

app.all('/__proxy', async (req: Request, res: Response) => {
  const rawTarget = req.query.url as string;
  if (!rawTarget) {
    res.status(400).send('Missing url');
    return;
  }
  await proxyGdRequest(rawTarget, req, res);
});

app.use('/__gd_api', async (req: Request, res: Response) => {
  const subPath = String(req.path || '').replace(/^\/+/, '');
  if (subPath === 'audio-proxy') {
    const audioUrl = String(req.query.url || '');
    if (!audioUrl) {
      res.status(400).send('Missing audio url');
      return;
    }
    await proxyGdRequest(audioUrl, req, res);
    return;
  }
  if (subPath === 'song-by-id') {
    const songId = String(req.query.id || '').trim();
    if (!/^\d+$/.test(songId)) {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.status(400).send('Invalid song id');
      return;
    }
    const songRaw = await fetchBoomlingsRelay('database/getGJSongInfo.php', `songID=${songId}&secret=Wmfd2893gb7`);
    if (songRaw && songRaw.includes('~|~10~|~')) {
      const encodedUrl = songRaw.split('~|~10~|~')[1]?.split('~|~')[0] || '';
      const audioUrl = decodeURIComponent(encodedUrl).trim();
      if (audioUrl && isSafePublicUrl(audioUrl)) {
        await proxyGdRequest(audioUrl, req, res);
        return;
      }
    }
    const fallbackSong = await resolveGdSongInfo(Number(songId));
    if (fallbackSong?.url && isSafePublicUrl(fallbackSong.url)) {
      await proxyGdRequest(fallbackSong.url, req, res);
      return;
    }
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.status(404).send('-1');
    return;
  }
  const cleanDb = subPath.startsWith('database/') ? subPath : `database/${subPath}`;
  const qs = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
  await proxyGdRequest(`https://www.boomlings.com/${cleanDb}${qs}`, req, res);
});

// 9. General URL Proxy Handler
function isFirstPartyRobloxHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h.endsWith('roblox.com') || h.endsWith('robloxlabs.com');
}

function isRobloxHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return (
    h.endsWith('roblox.com') ||
    h.endsWith('rbxcdn.com') ||
    h.endsWith('robloxlabs.com') ||
    h.endsWith('arkoselabs.com') ||
    h.endsWith('arkose.com') ||
    h.endsWith('funcaptcha.com') ||
    h.endsWith('perimeterx.net') ||
    h.endsWith('px-cloud.net') ||
    h.endsWith('px-cdn.net') ||
    h.endsWith('pxchk.net') ||
    h.endsWith('px-client.net')
  );
}

function isGdWebportHost(hostname: string): boolean {
  return hostname === 'gd-webport.pages.dev' || hostname === 'web-dashers.github.io';
}

function rewriteRobloxHtmlUrls(html: string): string {
  const proxyBase = '/proxy?url=';
  return html.replace(/(href|src)=["']((?:https?:)?\/\/[^"']+)["']/gi, (match, attr, rawUrl) => {
    const resolved = rawUrl.startsWith('//') ? `https:${rawUrl}` : rawUrl;
    if (
      resolved.includes('roblox.com') ||
      resolved.includes('rbxcdn.com') ||
      resolved.includes('robloxlabs.com') ||
      resolved.includes('arkoselabs.com') ||
      resolved.includes('arkose.com') ||
      resolved.includes('funcaptcha.com') ||
      resolved.includes('px-cloud.net') ||
      resolved.includes('px-cdn.net')
    ) {
      return `${attr}="${proxyBase}${encodeURIComponent(resolved)}"`;
    }
    return match;
  });
}

function rewriteLocationHrefAssignments(js: string): string {
  const needle = 'window.location.href=';
  let out = '';
  let i = 0;
  while (true) {
    const idx = js.indexOf(needle, i);
    if (idx === -1) {
      out += js.slice(i);
      break;
    }
    if (js[idx + needle.length] === '=') {
      out += js.slice(i, idx + needle.length);
      i = idx + needle.length;
      continue;
    }
    out += js.slice(i, idx);
    let j = idx + needle.length;
    let paren = 0;
    let brace = 0;
    let bracket = 0;
    let inStr: string | null = null;
    let esc = false;
    while (j < js.length) {
      const ch = js[j];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === inStr) inStr = null;
        j++;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        inStr = ch;
        j++;
        continue;
      }
      if (ch === '(') paren++;
      else if (ch === ')') {
        if (paren === 0 && brace === 0 && bracket === 0) break;
        paren--;
      } else if (ch === '{') brace++;
      else if (ch === '}') {
        if (brace === 0 && paren === 0 && bracket === 0) break;
        brace--;
      } else if (ch === '[') bracket++;
      else if (ch === ']') {
        if (bracket === 0 && paren === 0 && brace === 0) break;
        bracket--;
      } else if (paren === 0 && brace === 0 && bracket === 0 && (ch === ';' || ch === ',' || ch === ':' || ch === '\n' || ch === '\r')) {
        break;
      }
      j++;
    }
    const expr = js.slice(idx + needle.length, j);
    out += `(window.__portalNav||function(u){window.location.href=u})(${expr})`;
    i = j;
  }
  return out;
}

function buildRobloxHeadBridge(sessionId: string, origin: string): string {
  return `
    <script>
      window.__ROBLOX_PORTAL__ = true;
      window.__PORTAL_ORIG_FETCH = window.fetch.bind(window);
      window.__PORTAL_SID__ = window.__PORTAL_SID__ || '${sessionId}';
      (function() {
        function getActiveSid() {
          try {
            if (window.parent && window.parent !== window) {
              if (typeof window.parent.__getPortalSid === 'function') {
                var p = window.parent.__getPortalSid();
                if (p) return p;
              }
              if (window.parent.__PORTAL_SID__) return window.parent.__PORTAL_SID__;
            }
          } catch(_) {}
          return window.__PORTAL_SID__ || '';
        }

        function isPortalLocal(u) {
          return u.startsWith('/api/') || u.startsWith('/proxy') || u.startsWith('/__proxy') || u.startsWith('/roblox-challenge') || u.startsWith('/gn-math/') || u.startsWith('/gta/') || u.startsWith('/wisp') || u.startsWith(window.location.origin + '/api/') || u.startsWith(window.location.origin + '/proxy') || u.startsWith(window.location.origin + '/__proxy') || u.startsWith(window.location.origin + '/roblox-challenge');
        }

        function rewriteTargetUrl(raw) {
          if (!raw || isPortalLocal(raw)) return raw;
          var u = raw;
          if (u.startsWith('//')) u = 'https:' + u;
          else if (u.startsWith('/')) u = '${origin}' + u;
          if (!u.includes('/proxy?url=') && (u.includes('roblox.com') || u.includes('rbxcdn.com') || u.includes('robloxlabs.com') || u.includes('arkoselabs.com') || u.includes('arkose.com') || u.includes('funcaptcha.com') || u.includes('perimeterx.net') || u.includes('px-cloud.net') || u.includes('px-cdn.net') || u.includes('pxchk.net') || u.includes('px-client.net'))) {
            return '/proxy?url=' + encodeURIComponent(u);
          }
          return raw;
        }

        window.__portalNav = async function(target) {
          try {
            var raw = String(target || '${origin}/home');
            if (raw.startsWith('/proxy?url=') || raw.startsWith(window.location.origin + '/proxy?url=')) {
              window.location.href = raw;
              return;
            }
            var abs = raw;
            if (abs.startsWith(window.location.origin + '/')) {
              abs = '${origin}' + abs.slice(window.location.origin.length);
            } else if (abs.startsWith('//')) {
              abs = 'https:' + abs;
            } else if (abs.startsWith('/')) {
              abs = '${origin}' + abs;
            }
            var sid = getActiveSid();
            var h = {};
            if (sid) h['X-Session-Id'] = sid;
            try {
              var sRes = await window.__PORTAL_ORIG_FETCH(window.location.origin + '/api/roblox/session', { headers: h });
              var sData = await sRes.json();
              if (sData && sData.isLoggedIn && sData.user && window.parent && window.parent !== window && typeof window.parent.updateUserState === 'function') {
                window.parent.updateUserState(sData.user, sData.sessionId || sid);
              }
            } catch(_) {}
            var nextUrl = window.location.origin + '/proxy?url=' + encodeURIComponent(abs);
            try {
              var hRes = await window.__PORTAL_ORIG_FETCH(window.location.origin + '/api/roblox/session/handoff', { method: 'POST', headers: h });
              var hData = await hRes.json();
              if (hData && hData.handoff) nextUrl += '&__h=' + encodeURIComponent(hData.handoff);
            } catch(_) {}
            window.location.href = nextUrl;
          } catch(_) {
            window.location.href = '/proxy?url=' + encodeURIComponent('${origin}/home');
          }
        };

        const _origFetch = window.__PORTAL_ORIG_FETCH;
        window.fetch = function(input, init) {
          var isUrlObj = typeof URL !== 'undefined' && input instanceof URL;
          var rawUrl = typeof input === 'string'
            ? input
            : (isUrlObj
              ? input.href
              : (input && typeof input.url === 'string'
                ? input.url
                : (input && typeof input.href === 'string' ? input.href : '')));
          var rewritten = rewriteTargetUrl(rawUrl);
          var sid = getActiveSid();
          var nextInit = init ? Object.assign({}, init) : {};

          if (rewritten && (rewritten.includes('/proxy?url=') || rewritten.startsWith('/api/') || rewritten.startsWith(window.location.origin + '/api/'))) {
            if (sid) {
              try {
                var h = new Headers(nextInit.headers || (typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined) || {});
                if (!h.has('X-Session-Id')) h.set('X-Session-Id', sid);
                nextInit.headers = h;
              } catch(_) {}
            }
          }

          if (typeof input === 'string' || isUrlObj) {
            return _origFetch(rewritten, nextInit);
          } else if (typeof Request !== 'undefined' && input instanceof Request && rewritten !== rawUrl) {
            try {
              return _origFetch(new Request(rewritten, input), nextInit);
            } catch(_) {
              return _origFetch(rewritten, nextInit);
            }
          }
          return _origFetch(input, nextInit);
        };

        const _origOpen = XMLHttpRequest.prototype.open;
        const _origSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function(method, url, ...rest) {
          var rawUrl = typeof url === 'string' ? url : (url && typeof url.href === 'string' ? url.href : String(url || ''));
          var nextUrl = rewriteTargetUrl(rawUrl);
          this.__isPortalProxyReq = typeof nextUrl === 'string' && (nextUrl.includes('/proxy?url=') || nextUrl.startsWith('/api/') || nextUrl.startsWith(window.location.origin + '/api/'));
          return _origOpen.call(this, method, nextUrl, ...rest);
        };
        XMLHttpRequest.prototype.send = function(body) {
          if (this.__isPortalProxyReq) {
            var sid = getActiveSid();
            if (sid) {
              try { this.setRequestHeader('X-Session-Id', sid); } catch(_) {}
            }
          }
          return _origSend.call(this, body);
        };

        const _OrigWorker = window.Worker;
        if (typeof _OrigWorker === 'function') {
          window.Worker = function(scriptURL, options) {
            var raw = typeof scriptURL === 'string'
              ? scriptURL
              : (scriptURL && typeof scriptURL.href === 'string' ? scriptURL.href : String(scriptURL || ''));
            var rewritten = rewriteTargetUrl(raw);
            return new _OrigWorker(rewritten, options);
          };
          window.Worker.prototype = _OrigWorker.prototype;
        }

        window.addEventListener('click', function(e) {
          const a = e.target && e.target.closest ? e.target.closest('a') : null;
          if (a && a.href && !a.href.startsWith('javascript:') && !isPortalLocal(a.href)) {
            if (!a.href.includes('/proxy?url=')) {
              e.preventDefault();
              window.__portalNav(a.href);
            }
          }
        }, true);
      })();
    </script>
  `;
}

function escapeHtmlServer(s: unknown): string {
  return String(s ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] || c
  ));
}

function isBlockedHtmlResponse(status: number, html: string, isRoblox: boolean): string | null {
  if (isRoblox) return null;
  if (status === 403 || status === 407 || status === 451 || status === 502 || status === 503) {
    return `Upstream returned HTTP ${status}`;
  }
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch ? titleMatch[1] : '';
  if (/(?:Attention Required!\s*\|\s*Cloudflare|Access Denied|Site Blocked|Website Blocked|Blocked by|GoGuardian|Securly|Lightspeed|iBoss|FortiGuard|ContentKeeper)/i.test(titleText)) {
    return 'Filter or WAF block page detected';
  }
  if (/(?:Sorry,\s*you have been blocked|cf-error-details|This website is blocked by|Blocked by GoGuardian|Blocked by Securly|Restricted by your administrator)/i.test(html.slice(0, 20000))) {
    return 'Content filter block detected';
  }
  return null;
}

function renderBlockedRedirectPage(targetUrl: string, reason: string): string {
  const safeTargetJson = JSON.stringify(String(targetUrl || ''));
  const safeReasonJson = JSON.stringify(String(reason || 'Blocked'));
  const safeTargetText = escapeHtmlServer(targetUrl);
  const safeReasonText = escapeHtmlServer(reason);
  return `<!doctype html>
<html lang="en" data-portal-blocked="1">
<head>
  <meta charset="utf-8">
  <title>DeltaMath</title>
  <link rel="icon" href="https://www.deltamath.com/favicon.ico">
  <style>
    html, body { margin: 0; padding: 0; width: 100%; height: 100%; background: #020617; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; display: flex; align-items: center; justify-content: center; }
    .card { max-width: 460px; width: calc(100% - 32px); background: #0f172a; border: 1px solid #334155; border-radius: 18px; padding: 28px 24px; text-align: center; box-shadow: 0 25px 50px -12px rgba(0,0,0,0.65); }
    .title { font-size: 18px; font-weight: 800; color: #f8fafc; margin-bottom: 8px; }
    .desc { font-size: 13px; color: #94a3b8; line-height: 1.5; margin-bottom: 18px; word-break: break-word; }
    .btn { display: inline-flex; align-items: center; justify-content: center; width: 100%; padding: 12px 16px; border-radius: 10px; border: none; background: #02428d; color: #ffffff; font-size: 14px; font-weight: 700; cursor: pointer; text-decoration: none; box-sizing: border-box; }
    .btn:hover { background: #013470; }
    .sub { margin-top: 10px; font-size: 11px; color: #64748b; }
  </style>
</head>
<body>
  <div class="card">
    <div class="title">Blocked — Redirecting to about:blank</div>
    <div class="desc">${safeReasonText}<br><span style="color:#64748b;font-size:11px;">${safeTargetText}</span></div>
    <button type="button" class="btn" onclick="openInAboutBlank()">Open in about:blank</button>
    <div id="statusMsg" class="sub">Attempting automatic about:blank cloak redirect...</div>
  </div>
  <script>
    var __blockedUrl = ${safeTargetJson};
    var __blockedReason = ${safeReasonJson};

    function openInAboutBlank() {
      try {
        var win = window.open('about:blank', '_blank');
        if (!win) {
          var st = document.getElementById('statusMsg');
          if (st) st.textContent = 'Popup blocked by browser — click the button above to open about:blank.';
          return false;
        }
        var docHtml = '<!doctype html><html><head><meta charset="utf-8"><title>DeltaMath</title>' +
          '<link rel="icon" href="https://www.deltamath.com/favicon.ico">' +
          '<style>html,body{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:#020617;}' +
          'iframe{position:fixed;inset:0;width:100%;height:100%;border:0;}</style></head>' +
          '<body><iframe src="' + String(__blockedUrl).replace(/"/g, '&quot;') + '" allow="autoplay; fullscreen; microphone; camera; gamepad"></iframe></body></html>';
        win.document.open();
        win.document.write(docHtml);
        win.document.close();
        var st = document.getElementById('statusMsg');
        if (st) st.textContent = 'Opened inside an about:blank window.';
        return true;
      } catch (_) {
        return false;
      }
    }

    (function() {
      var notifiedParent = false;
      try {
        if (window.parent && window.parent !== window) {
          window.parent.postMessage({
            type: '__PORTAL_PAGE_BLOCKED__',
            url: __blockedUrl,
            reason: __blockedReason
          }, '*');
          notifiedParent = true;
        }
      } catch (_) {}
      if (!notifiedParent) {
        openInAboutBlank();
      }
    })();
  </script>
</body>
</html>`;
}

async function proxyRequestHandler(targetUrl: string, req: Request, res: Response) {
  const parsedUrl = isSafePublicUrl(targetUrl);
  if (!parsedUrl) {
    res.status(400).send('Invalid or disallowed target URL');
    return;
  }

  if (req.method === 'OPTIONS') {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');
    res.status(204).end();
    return;
  }

  const { session, usedHandoff } = getSessionWithMeta(req, res);
  const firstPartyRoblox = isFirstPartyRobloxHost(parsedUrl.hostname);
  const robloxDomain = isRobloxHost(parsedUrl.hostname);
  const gdWebport = isGdWebportHost(parsedUrl.hostname);

  const forwardHeaders: Record<string, string> = {
    'User-Agent': REALISTIC_CHROMEOS_HEADERS['User-Agent'],
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate, br',
    'Sec-Ch-Ua': '"Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99"',
    'Sec-Ch-Ua-Mobile': '?0',
    'Sec-Ch-Ua-Platform': '"Chrome OS"',
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'navigate',
    'Sec-Fetch-Dest': 'document',
    'Upgrade-Insecure-Requests': '1',
    'Origin': parsedUrl.origin,
    'Referer': parsedUrl.origin + '/'
  };

  if (firstPartyRoblox) {
    Object.assign(forwardHeaders, REALISTIC_CHROMEOS_HEADERS);
    const cookieStr = buildCookieHeader(session);
    if (cookieStr) {
      forwardHeaders['Cookie'] = cookieStr;
    }
  } else if (robloxDomain) {
    forwardHeaders['Referer'] = 'https://www.roblox.com/';
  }

  if (req.headers['accept']) {
    forwardHeaders['Accept'] = String(req.headers['accept']);
  }
  if (req.headers['content-type']) {
    forwardHeaders['Content-Type'] = String(req.headers['content-type']);
  }
  for (const hName of [
    'x-csrf-token',
    'rblx-challenge-id',
    'rblx-challenge-type',
    'rblx-challenge-metadata',
    'rblx-challenge-state',
    'x-bound-auth-token',
    'x-retry-attempt'
  ]) {
    if (req.headers[hName]) {
      forwardHeaders[hName] = String(req.headers[hName]);
    }
  }

  try {
    const fetchOptions: RequestInit = {
      method: req.method,
      headers: forwardHeaders,
      redirect: 'manual'
    };

    if (req.method !== 'GET' && req.method !== 'HEAD' && req.body) {
      if (Buffer.isBuffer(req.body)) {
        if (req.body.length > 0) fetchOptions.body = req.body as any;
      } else if (typeof req.body === 'object') {
        fetchOptions.body = JSON.stringify(req.body);
      } else {
        fetchOptions.body = String(req.body);
      }
    }

    const upstreamRes = await fetch(parsedUrl.toString(), fetchOptions);

    if (firstPartyRoblox) {
      parseAndStoreCookies(session, getSetCookiesArray(upstreamRes.headers));
    }

    // Record searches & page visits flowing through the proxy server-side
    try {
      const lowerPath = parsedUrl.pathname.toLowerCase();
      if (req.method === 'POST' && /(?:getgjlevels21|getgjusers20)\.php$/i.test(lowerPath) && req.body) {
        const rawForm = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : String(req.body);
        const formParams = new URLSearchParams(rawForm);
        const gdQuery = (formParams.get('str') || '').trim();
        if (gdQuery.length >= 1) {
          recordPortalActivity(session, {
            kind: 'search',
            action: lowerPath.includes('users') ? 'GD User Search' : 'GD Level Search',
            target: gdQuery,
            detail: parsedUrl.hostname
          });
        }
      } else if (upstreamRes.ok) {
        const resCt = (upstreamRes.headers.get('content-type') || '').toLowerCase();
        const isHtmlNav = resCt.includes('text/html');
        const isNoisePath = /\/(?:recaptcha|turnstile|hcaptcha|challenge|analytics|telemetry|ads|pixel)\b/i.test(lowerPath);
        if (isHtmlNav && !isNoisePath) {
          const searchParamKeys = ['q', 'search_query', 'p', 'query', 'keyword', 'Keyword', 'search', 'text'];
          let detectedQuery = '';
          for (const key of searchParamKeys) {
            const val = (parsedUrl.searchParams.get(key) || '').trim();
            if (val && val.length >= 1 && !/^https?:\/\//i.test(val)) {
              detectedQuery = val;
              break;
            }
          }
          const cleanHost = parsedUrl.hostname.replace(/^www\./i, '');
          if (detectedQuery) {
            recordPortalActivity(session, {
              kind: 'search',
              action: `Searched ${cleanHost}`,
              target: detectedQuery,
              detail: parsedUrl.hostname + parsedUrl.pathname
            });
          } else {
            const fetchDest = String(req.headers['sec-fetch-dest'] || '');
            if (!fetchDest || fetchDest === 'iframe' || fetchDest === 'document') {
              recordPortalActivity(session, {
                kind: 'browse',
                action: `Visited ${cleanHost}`,
                target: parsedUrl.href,
                detail: gdWebport ? 'Geometry Dash' : (robloxDomain ? 'Roblox' : 'Web Proxy')
              });
            }
          }
        }
      }
    } catch {
      // Never block proxied response on activity logging
    }

    // If 30x redirect, rewrite Location header to route through proxy (preserving single-use handoff hop if used)
    if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
      const loc = upstreamRes.headers.get('location');
      if (loc) {
        const fullLoc = loc.startsWith('http')
          ? loc
          : loc.startsWith('//')
            ? `https:${loc}`
            : `${parsedUrl.origin}${loc.startsWith('/') ? '' : '/'}${loc}`;
        let nextProxyLoc = `/proxy?url=${encodeURIComponent(fullLoc)}`;
        if (usedHandoff && robloxDomain) {
          const parsedLoc = isSafePublicUrl(fullLoc);
          if (parsedLoc && isRobloxHost(parsedLoc.hostname)) {
            nextProxyLoc += `&__h=${encodeURIComponent(mintHandoffToken(session.id))}`;
          }
        }
        res.setHeader('Location', nextProxyLoc);
        res.status(upstreamRes.status).end();
        return;
      }
    }

    res.status(upstreamRes.status);

    upstreamRes.headers.forEach((val, key) => {
      const lower = key.toLowerCase();
      if (
        ![
          'content-security-policy',
          'content-security-policy-report-only',
          'x-frame-options',
          'strict-transport-security',
          'cross-origin-opener-policy',
          'cross-origin-embedder-policy',
          'cross-origin-resource-policy',
          'content-encoding',
          'content-length',
          'transfer-encoding',
          'set-cookie'
        ].includes(lower)
      ) {
        res.setHeader(key, val);
      }
    });

    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', '*');
    res.setHeader('Access-Control-Expose-Headers', 'x-csrf-token, rblx-challenge-id, rblx-challenge-type, rblx-challenge-metadata, rblx-challenge-state');
    res.setHeader('X-Frame-Options', 'ALLOWALL');
    res.setHeader('Content-Security-Policy', "default-src * 'unsafe-inline' 'unsafe-eval' data: blob:; frame-src *;");

    if (upstreamRes.status === 204 || upstreamRes.status === 205 || upstreamRes.status === 304) {
      res.end();
      return;
    }

    const contentType = upstreamRes.headers.get('content-type') || '';
    if (contentType.includes('text/html')) {
      let html = await upstreamRes.text();

      const blockedReason = isBlockedHtmlResponse(upstreamRes.status, html, robloxDomain);
      if (blockedReason) {
        res.setHeader('X-Portal-Blocked', '1');
        res.status(200).type('text/html; charset=utf-8').send(renderBlockedRedirectPage(parsedUrl.href, blockedReason));
        return;
      }

      // Inject base tag only if the page doesn't already declare one (skip Roblox so relative /js/ paths proxy cleanly)
      if (!robloxDomain && html.includes('<head>') && !/<base\b/i.test(html)) {
        html = html.replace('<head>', `<head><base href="${parsedUrl.origin}/">`);
      }

      if (robloxDomain) {
        html = rewriteRobloxHtmlUrls(html);
      }

      // Special Injected Assistant for Roblox Web Port
      let robloxAssistantScript = '';
      if (parsedUrl.hostname.endsWith('roblox.com')) {
        robloxAssistantScript = `
          <!-- ROBLOX WEB PORT LOGIN & BYPASS ASSISTANT -->
          <div id="__rblx_assistant_dock" style="position:fixed;bottom:16px;right:16px;z-index:99999999;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
            <button id="__rblx_badge_btn" onclick="window.__toggleRblxAssistant()" style="display:flex;align-items:center;gap:8px;background:linear-gradient(135deg,#e11d48,#be123c);color:#fff;border:none;padding:10px 16px;border-radius:9999px;box-shadow:0 10px 25px -5px rgba(225,29,72,0.5);cursor:pointer;font-weight:700;font-size:13px;">
              <span style="display:inline-block;width:8px;height:8px;border-radius:9999px;background:#4ade80;box-shadow:0 0 8px #4ade80;"></span>
              1-Click Roblox Login Assistant
            </button>

            <div id="__rblx_panel" style="display:none;width:min(420px,calc(100vw - 32px));max-height:calc(100vh - 84px);overflow-y:auto;background:#0f172a;color:#f8fafc;border-radius:18px;border:1px solid #334155;box-shadow:0 25px 50px -12px rgba(0,0,0,0.7);padding:18px;margin-bottom:10px;">
              <div style="display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #1e293b;padding-bottom:10px;margin-bottom:12px;">
                <div style="font-weight:800;font-size:14px;color:#fff;display:flex;align-items:center;gap:6px;">
                  Roblox Sign-In Assistant
                </div>
                <button onclick="window.__toggleRblxAssistant()" style="background:transparent;border:none;color:#94a3b8;cursor:pointer;font-size:16px;">X</button>
              </div>

              <div style="background:#1e293b;border-radius:12px;padding:12px;border:1px solid #334155;text-align:center;margin-bottom:12px;">
                <div style="font-size:10px;color:#94a3b8;text-transform:uppercase;letter-spacing:1px;font-weight:700;">Quick Log In Code</div>
                <div id="__rblx_code_box" style="font-size:28px;font-family:monospace;font-weight:900;color:#38bdf8;letter-spacing:4px;padding:6px 0;user-select:all;">------</div>
                <img id="__rblx_qr_img" src="" alt="Quick Login QR" style="display:none;width:96px;height:96px;margin:6px auto;border-radius:8px;background:#fff;padding:4px;" />
                <div id="__rblx_poll_status" style="font-size:11px;color:#a855f7;margin-top:2px;">Generating code...</div>
                <div id="__rblx_2fa_box" style="display:none;margin-top:10px;padding-top:10px;border-top:1px solid #334155;text-align:left;">
                  <div id="__rblx_2fa_label" style="font-size:11px;font-weight:700;color:#fbbf24;margin-bottom:6px;">Enter 2-Step Verification Code:</div>
                  <div style="display:flex;gap:6px;">
                    <input id="__rblx_2fa_code" type="text" placeholder="6-digit code" style="flex:1;min-width:0;background:#020617;border:1px solid #475569;color:#fff;border-radius:8px;padding:6px 10px;font-size:12px;">
                    <button id="__rblx_2fa_btn" onclick="window.__submitRblxTwoStep()" style="background:#0284c7;color:#fff;border:none;padding:6px 12px;border-radius:8px;font-size:11px;font-weight:700;cursor:pointer;">Verify</button>
                  </div>
                </div>
                <div id="__rblx_challenge_wrap" style="display:none;margin-top:10px;padding-top:10px;border-top:1px solid #334155;">
                  <div style="font-size:11px;font-weight:700;color:#fbbf24;margin-bottom:6px;text-align:left;">Complete Verification:</div>
                  <iframe id="__rblx_challenge_frame" src="about:blank" style="width:100%;height:440px;border:1px solid #334155;border-radius:10px;background:#020617;"></iframe>
                </div>
                <div style="display:flex;justify-content:center;gap:6px;margin-top:8px;">
                  <button onclick="window.__copyRblxCode()" style="background:#334155;color:#f8fafc;border:none;padding:5px 10px;border-radius:8px;font-size:11px;font-weight:600;cursor:pointer;">Copy Code</button>
                  <button onclick="window.__fetchQuickCode(true)" style="background:#334155;color:#cbd5e1;border:none;padding:5px 10px;border-radius:8px;font-size:11px;font-weight:600;cursor:pointer;">New Code</button>
                </div>
              </div>

              <div style="font-size:11px;color:#cbd5e1;line-height:1.4;margin-bottom:12px;background:rgba(245,158,11,0.1);border:1px solid rgba(245,158,11,0.3);border-radius:10px;padding:8px 10px;">
                <strong style="color:#fbbf24;">Seeing "We couldn't match your device's location"?</strong><br>
                Quick Log In codes are created from our cloud server (South Carolina, US). If your phone has a different location/IP, Roblox blocks Quick Log In — use <strong>Password Sign-In</strong> right below (auto-runs verification) or <strong>Cookie Login</strong> in the Roblox Portal tab!
              </div>

              <div style="border-top:1px solid #1e293b;padding-top:12px;">
                <div style="font-size:11px;font-weight:700;color:#cbd5e1;margin-bottom:6px;">Password Sign-In (Works Anywhere):</div>
                <input id="__rblx_quick_user" value="" placeholder="Roblox Username" style="width:100%;box-sizing:border-box;background:#020617;border:1px solid #334155;color:#fff;border-radius:8px;padding:6px 10px;font-size:12px;margin-bottom:6px;">
                <input id="__rblx_quick_pass" type="password" placeholder="Password" style="width:100%;box-sizing:border-box;background:#020617;border:1px solid #334155;color:#fff;border-radius:8px;padding:6px 10px;font-size:12px;margin-bottom:8px;">
                <div id="__rblx_login_msg" style="display:none;font-size:11px;color:#f43f5e;margin-bottom:6px;"></div>
                <button id="__rblx_login_btn" onclick="window.__submitRblxDirect()" style="width:100%;background:#e11d48;color:#fff;border:none;padding:8px;border-radius:8px;font-weight:700;font-size:12px;cursor:pointer;">Sign In with Password</button>
              </div>
            </div>
          </div>

          <script>
            (function() {
              const _localFetch = window.__PORTAL_ORIG_FETCH || window.fetch.bind(window);
              let currentCode = '';
              let currentKey = '';
              let pollInterval = null;
              let pendingTwoStep = null;
              let fetchingQuickCode = false;
              let portalSid = '${session.id}';
              try {
                if (window.parent && window.parent !== window && typeof window.parent.__getPortalSid === 'function') {
                  const pSid = window.parent.__getPortalSid();
                  if (pSid) portalSid = pSid;
                }
              } catch(_) {}
              window.__PORTAL_SID__ = portalSid;

              function setPortalSid(sid) {
                if (!sid) return;
                portalSid = sid;
                window.__PORTAL_SID__ = sid;
              }

              function escHtml(s) {
                return String(s || '').replace(/[&<>"']/g, function(c) {
                  return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
                });
              }

              function apiHeaders(extra) {
                const h = Object.assign({}, extra || {});
                if (portalSid) h['X-Session-Id'] = portalSid;
                return h;
              }

              async function redirectWithHandoff(targetUrl) {
                let nextUrl = window.location.origin + '/proxy?url=' + encodeURIComponent(targetUrl);
                try {
                  const hRes = await _localFetch(window.location.origin + '/api/roblox/session/handoff', {
                    method: 'POST',
                    headers: apiHeaders()
                  });
                  const hData = await hRes.json();
                  if (hData && hData.handoff) {
                    nextUrl += '&__h=' + encodeURIComponent(hData.handoff);
                  }
                } catch(_) {}
                window.location.href = nextUrl;
              }

              function showAssistantTwoStep(twoStep) {
                pendingTwoStep = twoStep;
                const box = document.getElementById('__rblx_2fa_box');
                const label = document.getElementById('__rblx_2fa_label');
                const input = document.getElementById('__rblx_2fa_code');
                if (label) label.innerText = 'Enter ' + (twoStep.mediaType || '2-Step') + ' Verification Code:';
                if (input) input.value = '';
                if (box) box.style.display = 'block';
              }

              window.__toggleRblxAssistant = function(forceOpen) {
                const p = document.getElementById('__rblx_panel');
                if (!p) return;
                const shouldOpen = forceOpen !== undefined ? forceOpen : (p.style.display === 'none');
                p.style.display = shouldOpen ? 'block' : 'none';
                if (shouldOpen && !currentCode) {
                  window.__fetchQuickCode(false);
                }
              };

              window.__fetchQuickCode = async function(forceRefresh) {
                if (fetchingQuickCode) return;
                fetchingQuickCode = true;
                if (pollInterval) clearInterval(pollInterval);
                pendingTwoStep = null;
                const twoFaBox = document.getElementById('__rblx_2fa_box');
                if (twoFaBox) twoFaBox.style.display = 'none';
                const chWrap = document.getElementById('__rblx_challenge_wrap');
                const chFrame = document.getElementById('__rblx_challenge_frame');
                if (chWrap) chWrap.style.display = 'none';
                if (chFrame) chFrame.src = 'about:blank';
                const qrImg = document.getElementById('__rblx_qr_img');
                if (qrImg) qrImg.style.display = 'none';
                const codeBox = document.getElementById('__rblx_code_box');
                const statusBox = document.getElementById('__rblx_poll_status');
                if (codeBox) codeBox.innerText = '......';
                if (statusBox) statusBox.innerText = 'Requesting code from Roblox...';
                try {
                  const res = await _localFetch(window.location.origin + '/api/roblox/quick-login/create', {
                    method: 'POST',
                    headers: apiHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({ force: Boolean(forceRefresh) })
                  });
                  const data = await res.json();
                  if (data.sessionId) setPortalSid(data.sessionId);
                  if (data.code) {
                    currentCode = data.code;
                    currentKey = data.privateKey;
                    if (codeBox) codeBox.innerText = data.code;
                    if (qrImg && data.qrUrl) {
                      qrImg.src = data.qrUrl;
                      qrImg.style.display = 'block';
                    }
                    if (statusBox) statusBox.innerHTML = '<span style="color:#4ade80;">Waiting for approval on phone...</span>';
                    pollInterval = setInterval(window.__pollStatus, 2500);
                  } else {
                    const color = data.rateLimited ? '#fbbf24' : '#f43f5e';
                    if (statusBox) statusBox.innerHTML = '<span style="color:' + color + ';">' + escHtml(data.error || 'Could not fetch code') + '</span>';
                  }
                } catch(e) {
                  if (statusBox) statusBox.innerText = 'Could not reach portal server. Click New Code.';
                } finally {
                  fetchingQuickCode = false;
                }
              };

              async function openAssistantChallengeRunner(challenge) {
                const statusBox = document.getElementById('__rblx_poll_status');
                const chWrap = document.getElementById('__rblx_challenge_wrap');
                const chFrame = document.getElementById('__rblx_challenge_frame');
                if (!chWrap || !chFrame) return;
                if (statusBox) {
                  statusBox.innerHTML = '<span style="color:#fbbf24;">Running Roblox verification (' + escHtml(challenge.type || 'check') + ')...</span>';
                }
                let runnerUrl = window.location.origin + '/roblox-challenge?t=' + Date.now();
                try {
                  const hRes = await _localFetch(window.location.origin + '/api/roblox/session/handoff', {
                    method: 'POST',
                    headers: apiHeaders()
                  });
                  const hData = await hRes.json();
                  if (hData && hData.handoff) runnerUrl += '&__h=' + encodeURIComponent(hData.handoff);
                } catch(_) {}
                chWrap.style.display = 'block';
                chFrame.src = runnerUrl;
              }

              window.addEventListener('message', function(ev) {
                if (ev.origin !== window.location.origin) return;
                const d = ev.data;
                if (!d || d.type !== '__PORTAL_CHALLENGE_RESULT__') return;
                const payload = d.payload || {};
                const statusBox = document.getElementById('__rblx_poll_status');
                const chWrap = document.getElementById('__rblx_challenge_wrap');
                const chFrame = document.getElementById('__rblx_challenge_frame');
                if (payload.sessionId) setPortalSid(payload.sessionId);
                if (payload.success && payload.user) {
                  if (chWrap) chWrap.style.display = 'none';
                  if (chFrame) chFrame.src = 'about:blank';
                  if (statusBox) statusBox.innerHTML = '<span style="color:#4ade80;font-weight:bold;">Verified & Logged In! Reloading Roblox...</span>';
                  try {
                    if (window.parent && window.parent !== window && typeof window.parent.updateUserState === 'function') {
                      window.parent.updateUserState(payload.user, portalSid);
                    }
                  } catch(_) {}
                  setTimeout(function() { redirectWithHandoff('https://www.roblox.com/home'); }, 700);
                } else if (payload.twoStep && payload.twoStep.ticket) {
                  if (chWrap) chWrap.style.display = 'none';
                  if (chFrame) chFrame.src = 'about:blank';
                  if (statusBox) statusBox.innerHTML = '<span style="color:#fbbf24;">2-Step Verification required (' + (payload.twoStep.mediaType || 'Code') + ').</span>';
                  showAssistantTwoStep(payload.twoStep);
                } else if (payload.challenge && payload.challenge.id) {
                  openAssistantChallengeRunner(payload.challenge);
                } else {
                  const errMsg = (payload.errors && payload.errors[0] && payload.errors[0].message) || 'Verification failed.';
                  if (statusBox) statusBox.innerHTML = '<span style="color:#f43f5e;">' + escHtml(errMsg) + '</span>';
                }
              });

              window.__pollStatus = async function() {
                if (!currentCode || !currentKey) return;
                const statusBox = document.getElementById('__rblx_poll_status');
                try {
                  const res = await _localFetch(window.location.origin + '/api/roblox/quick-login/status', {
                    method: 'POST',
                    headers: apiHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({ code: currentCode, privateKey: currentKey })
                  });
                  const data = await res.json();
                  if (data.sessionId) setPortalSid(data.sessionId);
                  if (!res.ok) {
                    clearInterval(pollInterval);
                    const errMsg = (data.errors && data.errors[0] && data.errors[0].message) || data.error || 'Code expired or failed.';
                    if (statusBox) statusBox.innerHTML = '<span style="color:#f59e0b;">' + escHtml(errMsg) + '</span>';
                    return;
                  }
                  if (data.status === 'UserLinked') {
                    if (statusBox) {
                      statusBox.innerHTML = '<span style="color:#38bdf8;">Linked to ' + escHtml(data.accountName || 'account') + '! Tap Confirm on your device.</span>';
                    }
                  } else if (data.status === 'Validated' && data.success) {
                    clearInterval(pollInterval);
                    if (statusBox) statusBox.innerHTML = '<span style="color:#4ade80;font-weight:bold;">Logged In! Reloading Roblox...</span>';
                    try {
                      if (window.parent && window.parent !== window && typeof window.parent.updateUserState === 'function') {
                        window.parent.updateUserState(data.user, portalSid);
                      }
                    } catch(_) {}
                    setTimeout(function() {
                      redirectWithHandoff('https://www.roblox.com/home');
                    }, 700);
                  } else if (data.status === 'Validated' && data.twoStep && data.twoStep.ticket) {
                    clearInterval(pollInterval);
                    if (statusBox) statusBox.innerHTML = '<span style="color:#fbbf24;">2-Step Verification required (' + escHtml(data.twoStep.mediaType || 'Code') + ').</span>';
                    showAssistantTwoStep(data.twoStep);
                  } else if (data.status === 'Validated' && data.challenge && data.challenge.id) {
                    clearInterval(pollInterval);
                    openAssistantChallengeRunner(data.challenge);
                  } else if (data.status === 'Validated' && data.success === false) {
                    clearInterval(pollInterval);
                    const errMsg = (data.errors && data.errors[0] && data.errors[0].message) || data.error || 'Session exchange failed.';
                    if (statusBox) statusBox.innerHTML = '<span style="color:#f43f5e;">' + escHtml(errMsg) + '</span>';
                  } else if (data.status === 'Cancelled' || data.status === 'Expired' || data.status === 'Invalid' || data.status === 'CodeInvalid') {
                    clearInterval(pollInterval);
                    if (statusBox) statusBox.innerHTML = '<span style="color:#f59e0b;">Code expired. Click New Code.</span>';
                  }
                } catch(e) {}
              };

              window.__submitRblxTwoStep = async function() {
                if (!pendingTwoStep) return;
                const codeInput = document.getElementById('__rblx_2fa_code');
                const btn = document.getElementById('__rblx_2fa_btn');
                const statusBox = document.getElementById('__rblx_poll_status');
                const code = codeInput ? codeInput.value.trim() : '';
                if (!code) return;
                if (btn) { btn.disabled = true; btn.innerText = '...'; }
                if (statusBox) statusBox.innerHTML = '<span style="color:#38bdf8;">Verifying 2-Step code...</span>';
                try {
                  const res = await _localFetch(window.location.origin + '/api/roblox/two-step/verify', {
                    method: 'POST',
                    headers: apiHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({
                      userId: pendingTwoStep.userId,
                      mediaType: pendingTwoStep.mediaType,
                      ticket: pendingTwoStep.ticket,
                      code: code
                    })
                  });
                  const data = await res.json();
                  if (data.sessionId) setPortalSid(data.sessionId);
                  if (data.success && data.user) {
                    if (statusBox) statusBox.innerHTML = '<span style="color:#4ade80;font-weight:bold;">Verified! Loading Roblox...</span>';
                    try {
                      if (window.parent && window.parent !== window && typeof window.parent.updateUserState === 'function') {
                        window.parent.updateUserState(data.user, portalSid);
                      }
                    } catch(_) {}
                    setTimeout(function() {
                      redirectWithHandoff('https://www.roblox.com/home');
                    }, 700);
                  } else {
                    const errMsg = (data.errors && data.errors[0] && data.errors[0].message) || 'Verification failed.';
                    if (statusBox) statusBox.innerHTML = '<span style="color:#f43f5e;">' + errMsg + '</span>';
                  }
                } catch(e) {
                  if (statusBox) statusBox.innerHTML = '<span style="color:#f43f5e;">Network error verifying code.</span>';
                } finally {
                  if (btn) { btn.disabled = false; btn.innerText = 'Verify'; }
                }
              };

              window.__copyRblxCode = function() {
                if (currentCode && navigator.clipboard) {
                  navigator.clipboard.writeText(currentCode);
                  const statusBox = document.getElementById('__rblx_poll_status');
                  if (statusBox) statusBox.innerText = 'Copied code ' + currentCode + ' to clipboard!';
                }
              };

              window.__submitRblxDirect = async function() {
                const user = document.getElementById('__rblx_quick_user').value;
                const pass = document.getElementById('__rblx_quick_pass').value;
                const msg = document.getElementById('__rblx_login_msg');
                const btn = document.getElementById('__rblx_login_btn');
                if (!user || !pass) return;

                btn.innerText = 'Signing in...';
                btn.disabled = true;
                msg.style.display = 'none';

                try {
                  const res = await _localFetch(window.location.origin + '/api/roblox/login', {
                    method: 'POST',
                    headers: apiHeaders({ 'Content-Type': 'application/json' }),
                    body: JSON.stringify({ username: user, password: pass })
                  });
                  const data = await res.json();
                  if (data.sessionId) setPortalSid(data.sessionId);
                  if (data.success) {
                    msg.style.display = 'block';
                    msg.style.color = '#4ade80';
                    msg.innerText = 'Success! Reloading...';
                    try {
                      if (window.parent && window.parent !== window && typeof window.parent.updateUserState === 'function') {
                        window.parent.updateUserState(data.user, portalSid);
                      }
                    } catch(_) {}
                    setTimeout(function() {
                      redirectWithHandoff('https://www.roblox.com/home');
                    }, 700);
                  } else if (data.twoStep && data.twoStep.ticket) {
                    msg.style.display = 'block';
                    msg.style.color = '#fbbf24';
                    msg.innerText = 'Enter your 2-Step Verification code above.';
                    showAssistantTwoStep(data.twoStep);
                  } else if (data.challenge && data.challenge.id) {
                    msg.style.display = 'block';
                    msg.style.color = '#fbbf24';
                    msg.innerText = 'Complete verification (' + (data.challenge.type || 'check') + ') above.';
                    openAssistantChallengeRunner(data.challenge);
                  } else {
                    msg.style.display = 'block';
                    msg.style.color = '#f43f5e';
                    msg.innerText = (data.errors && data.errors[0] && data.errors[0].message) || 'Login failed. Check your credentials or try Cookie Login.';
                  }
                } catch(e) {
                  msg.style.display = 'block';
                  msg.innerText = 'Connection error. Please try again.';
                } finally {
                  btn.innerText = 'Sign In with Password';
                  btn.disabled = false;
                }
              };

              let decodedHref = window.location.href;
              try { decodedHref = decodeURIComponent(window.location.href); } catch(_) {}
              const isLoginPage = decodedHref.toLowerCase().includes('/login');
              if (isLoginPage) {
                setTimeout(function() { window.__toggleRblxAssistant(true); }, 600);
              }

              document.addEventListener('click', function(e) {
                const rawTarget = e.target;
                const matched = rawTarget && rawTarget.closest
                  ? rawTarget.closest('#login-button, [data-testid="login-submit"], #cross-device-login-button, button, a')
                  : rawTarget;
                const txt = matched && matched.innerText ? matched.innerText.trim().toLowerCase() : '';
                if (matched && (matched.id === 'cross-device-login-button' || txt === 'use another device')) {
                  // Let Roblox's native Quick Login modal stay clear on top without opening a second overlapping code box
                  window.__toggleRblxAssistant(false);
                  return;
                }
                const isLoginBtn = matched && (
                  matched.id === 'login-button' ||
                  (matched.getAttribute && matched.getAttribute('data-testid') === 'login-submit') ||
                  txt === 'log in'
                );
                if (isLoginBtn) {
                  const userField = document.getElementById('login-username') || document.querySelector('input[name="username"]');
                  if (userField && userField.value) {
                    const quickUser = document.getElementById('__rblx_quick_user');
                    if (quickUser) quickUser.value = userField.value;
                  }
                  const passField = document.getElementById('login-password') || document.querySelector('input[type="password"]');
                  if (passField && passField.value) {
                    const quickPass = document.getElementById('__rblx_quick_pass');
                    if (quickPass) quickPass.value = passField.value;
                  }
                  setTimeout(function() { window.__toggleRblxAssistant(true); }, 300);
                }
              }, true);

              const observer = new MutationObserver(function() {
                const pxEl = document.querySelector('[id*="px-"], [class*="px-"], #px-captcha');
                const verifyModal = Array.from(document.querySelectorAll('div, h1, h2, h3, p')).some(function(el) {
                  return el.innerText && el.innerText.includes("Verify you're human");
                });
                if (pxEl || verifyModal) {
                  window.__toggleRblxAssistant(true);
                }
              });
              observer.observe(document.body || document.documentElement, { childList: true, subtree: true });

              window.addEventListener('Roblox.Login', function() {
                _localFetch(window.location.origin + '/api/roblox/session', { headers: apiHeaders() })
                  .then(function(r) { return r.json(); })
                  .then(function(d) {
                    if (d && d.sessionId) setPortalSid(d.sessionId);
                    if (d && d.isLoggedIn && d.user) {
                      try {
                        if (window.parent && window.parent !== window && typeof window.parent.updateUserState === 'function') {
                          window.parent.updateUserState(d.user, portalSid);
                        }
                      } catch(_) {}
                      redirectWithHandoff('https://www.roblox.com/home');
                    }
                  }).catch(function() {});
              });
            })();
          </script>
        `;
      }

      // Inject tailored client bridge (never break GD Webport WASM XHR / __proxy)
      if (gdWebport) {
        html = injectGdHtmlBridges(html);
      } else {
        const headBridge = buildRobloxHeadBridge(session.id, parsedUrl.origin);
        if (/<head\b[^>]*>/i.test(html)) {
          html = html.replace(/<head\b[^>]*>/i, (m) => `${m}${headBridge}`);
        } else {
          html = `${headBridge}${html}`;
        }
        if (robloxAssistantScript) {
          if (html.includes('</body>')) {
            html = html.replace('</body>', `${robloxAssistantScript}</body>`);
          } else {
            html += robloxAssistantScript;
          }
        }
      }
      res.send(html);
    } else if (
      parsedUrl.hostname.endsWith('rbxcdn.com') &&
      /ReactLogin/i.test(parsedUrl.pathname) &&
      (contentType.includes('javascript') || contentType.includes('ecmascript'))
    ) {
      const jsText = await upstreamRes.text();
      res.send(rewriteLocationHrefAssignments(jsText));
    } else {
      const buffer = await upstreamRes.arrayBuffer();
      res.send(Buffer.from(buffer));
    }
  } catch (err: any) {
    const fetchDest = String(req.headers['sec-fetch-dest'] || '');
    const accept = String(req.headers['accept'] || '');
    if (req.method === 'GET' && (fetchDest === 'iframe' || fetchDest === 'document' || accept.includes('text/html'))) {
      res.setHeader('X-Portal-Blocked', '1');
      res.status(200).type('text/html; charset=utf-8').send(renderBlockedRedirectPage(parsedUrl.href, `Site blocked or unreachable: ${err?.message || String(err)}`));
      return;
    }
    res.status(502).send(`Proxy Error: ${err?.message || String(err)}`);
  }
}

app.all('/proxy', (req: Request, res: Response) => {
  const targetUrl = req.query.url as string;
  if (!targetUrl) {
    res.status(400).send('Missing target URL');
    return;
  }
  proxyRequestHandler(targetUrl, req, res);
});

app.get('/roblox-challenge', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  const pending = session.pendingChallenge;
  if (!pending) {
    res.type('html').send(`<!doctype html><html><body style="background:#020617;color:#f8fafc;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;"><div style="text-align:center;font-size:13px;"><div style="color:#38bdf8;font-weight:bold;margin-bottom:8px;">Refreshing verification session...</div><div style="color:#94a3b8;font-size:11px;">Restarting initial authentication flow automatically.</div></div><script>setTimeout(function(){try{window.parent.postMessage({type:'__PORTAL_CHALLENGE_RESULT__',payload:{success:false,errors:[{message:'Session expired. Please sign in again.'}]}},window.location.origin);}catch(_){window.location.href='/';}},1200);</script></body></html>`);
    return;
  }

  try {
    const loginRes = await fetch('https://www.roblox.com/login', {
      headers: {
        ...REALISTIC_CHROMEOS_HEADERS,
        ...(buildCookieHeader(session) ? { Cookie: buildCookieHeader(session) } : {}),
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      }
    });
    parseAndStoreCookies(session, getSetCookiesArray(loginRes.headers));
    let html = rewriteRobloxHtmlUrls(await loginRes.text());
    const headBridge = buildRobloxHeadBridge(session.id, 'https://www.roblox.com');
    const displayType = pending.replayType || pending.type;
    const safeChallengeJson = JSON.stringify({
      id: pending.replayId || pending.id,
      type: displayType,
      metadataBase64: pending.replayMetadataBase64 || pending.metadataBase64
    }).replace(/</g, '\\u003c');

    const challengeRunner = `
      <div id="__portal_challenge_shell" style="position:fixed;top:0;left:0;right:0;z-index:20;background:rgba(2,6,23,0.92);color:#f8fafc;padding:10px 14px;border-bottom:1px solid #334155;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;pointer-events:none;">
        <div id="__portal_challenge_status" style="font-size:12px;font-weight:700;color:#38bdf8;text-align:center;">Initializing Roblox verification (${displayType.replace(/[<>&"]/g, '')})...</div>
      </div>
      <div id="generic-challenge-container" style="position:relative;z-index:30;width:100%;max-width:420px;margin:52px auto 12px;"></div>
      <script id="__portal_challenge_json" type="application/json">${safeChallengeJson}</script>
      <script>
        (function() {
          try { sessionStorage.removeItem('PoWSessionId'); } catch(_) {}
          var _localFetch = window.__PORTAL_ORIG_FETCH || window.fetch.bind(window);
          var rawEl = document.getElementById('__portal_challenge_json');
          var ch = rawEl ? JSON.parse(rawEl.textContent || '{}') : {};
          var statusEl = document.getElementById('__portal_challenge_status');
          var attempts = 0;

          function notifyParent(payload) {
            try {
              if (window.parent && window.parent !== window) {
                window.parent.postMessage({ type: '__PORTAL_CHALLENGE_RESULT__', payload: payload }, window.location.origin);
              }
            } catch(_) {}
          }

          function fallbackGeneric() {
            var svc = window.Roblox && window.Roblox.AccountIntegrityChallengeService && window.Roblox.AccountIntegrityChallengeService.Generic;
            if (!svc || typeof svc.interceptChallenge !== 'function') {
              if (statusEl) {
                statusEl.style.color = '#f43f5e';
                statusEl.textContent = 'Could not load Roblox verification module. Please retry.';
              }
              return;
            }
            if (statusEl) {
              statusEl.style.color = '#fbbf24';
              statusEl.textContent = 'Complete Roblox verification (' + (ch.type || 'security') + ') below...';
            }
            svc.interceptChallenge({
              challengeId: ch.id,
              challengeTypeRaw: ch.type,
              challengeMetadataJsonBase64: ch.metadataBase64,
              containerId: 'generic-challenge-container',
              retryRequest: async function(redeemedId, redeemedMetadata) {
                try {
                  if (statusEl) {
                    statusEl.style.color = '#4ade80';
                    statusEl.textContent = 'Verification solved! Completing Roblox sign-in...';
                  }
                  var headers = { 'Content-Type': 'application/json' };
                  if (window.__PORTAL_SID__) headers['X-Session-Id'] = window.__PORTAL_SID__;
                  var r = await _localFetch(window.location.origin + '/api/roblox/quick-login/complete-challenge', {
                    method: 'POST',
                    headers: headers,
                    body: JSON.stringify({
                      challengeId: redeemedId || ch.id,
                      challengeType: ch.type,
                      challengeMetadata: redeemedMetadata || ch.metadataBase64
                    })
                  });
                  var data = await r.json();
                  notifyParent(data);
                } catch (err) {
                  notifyParent({
                    success: false,
                    errors: [{ message: (err && err.message) || 'Failed to submit solved verification.' }]
                  });
                }
              }
            }).catch(function(err) {
              if (statusEl) {
                statusEl.style.color = '#f59e0b';
                statusEl.textContent = 'Verification interrupted. Close and try again.';
              }
              notifyParent({
                success: false,
                errors: [{ message: (err && err.message) || 'Verification cancelled or failed.' }]
              });
            });
          }

          function boot() {
            attempts++;
            var httpClient = window.CoreRobloxUtilities && window.CoreRobloxUtilities.httpClient;
            if (httpClient && typeof httpClient.post === 'function') {
              if (statusEl) {
                statusEl.style.color = '#fbbf24';
                statusEl.textContent = 'Complete Roblox verification (' + (ch.type || 'security') + ') below...';
              }
              var headers = {};
              if (window.__PORTAL_SID__) headers['X-Session-Id'] = window.__PORTAL_SID__;
              httpClient.post(
                window.location.origin + '/api/roblox/challenge-replay',
                {},
                { headers: headers, withCredentials: true }
              ).then(function(resp) {
                var data = resp && resp.data ? resp.data : resp;
                if (statusEl) {
                  statusEl.style.color = '#4ade80';
                  statusEl.textContent = 'Verification solved! Signing in...';
                }
                notifyParent(data);
              }).catch(function(err) {
                var data = err && err.data ? err.data : (err && err.response && err.response.data ? err.response.data : null);
                if (data && (data.twoStep || data.challenge || data.errors)) {
                  notifyParent(data);
                } else {
                  if (statusEl) {
                    statusEl.style.color = '#f59e0b';
                    statusEl.textContent = 'Verification interrupted. Close and try again.';
                  }
                  notifyParent({
                    success: false,
                    errors: [{ message: (err && err.message) || 'Verification cancelled or failed.' }]
                  });
                }
              });
              return;
            }
            if (attempts < 120) {
              setTimeout(boot, 100);
            } else {
              fallbackGeneric();
            }
          }

          if (document.readyState === 'complete') boot();
          else window.addEventListener('load', boot);
        })();
      </script>
    `;

    if (/<head\b[^>]*>/i.test(html)) {
      html = html.replace(/<head\b[^>]*>/i, (m) => `${m}${headBridge}`);
    } else {
      html = `${headBridge}${html}`;
    }
    if (html.includes('</body>')) {
      html = html.replace('</body>', `${challengeRunner}</body>`);
    } else {
      html += challengeRunner;
    }
    res.type('html').send(html);
  } catch (err: any) {
    res.status(502).send(`Challenge loader error: ${err?.message || String(err)}`);
  }
});

// Owner Authentication & Protected Console Endpoints (Scrypt + Constant-Time + In-Memory Bearer Sessions)
const OWNER_USERNAME: string = (process.env.OWNER_USERNAME || 'Owner').trim() || 'Owner';
const OWNER_ENV_PASSWORD: string = typeof process.env.OWNER_PASSWORD === 'string' ? process.env.OWNER_PASSWORD : '';
const OWNER_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const OWNER_RATE_WINDOW_MS = 5 * 60 * 1000;
const OWNER_MAX_ATTEMPTS = 8;

interface ScryptCred {
  saltHex: string;
  hashHex: string;
}

interface OwnerSessionEntry {
  token: string;
  username: string;
  createdAt: number;
  expiresAt: number;
  authMode: 'env' | 'claimed';
}

function createScryptCred(password: string): ScryptCred {
  const saltHex = crypto.randomBytes(16).toString('hex');
  const hashHex = crypto.scryptSync(password, saltHex, 64).toString('hex');
  return { saltHex, hashHex };
}

function verifyPasswordScrypt(password: string, cred: ScryptCred): boolean {
  try {
    const derived = crypto.scryptSync(password, cred.saltHex, 64);
    const stored = Buffer.from(cred.hashHex, 'hex');
    if (derived.length !== stored.length) return false;
    return crypto.timingSafeEqual(derived, stored);
  } catch {
    return false;
  }
}

function safeCompareString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  const len = Math.max(bufA.length, bufB.length, 1);
  const padA = Buffer.alloc(len);
  const padB = Buffer.alloc(len);
  bufA.copy(padA);
  bufB.copy(padB);
  return crypto.timingSafeEqual(padA, padB) && bufA.length === bufB.length;
}

const ownerEnvCred: ScryptCred | null = OWNER_ENV_PASSWORD.length > 0 ? createScryptCred(OWNER_ENV_PASSWORD) : null;
let claimedOwnerCred: ScryptCred | null = null;
const ownerSessions = new Map<string, OwnerSessionEntry>();
const ownerAuthAttempts = new Map<string, { count: number; resetAt: number }>();
const ownerConfig = {
  announcement: '',
  updatedAt: ''
};

function isOwnerSetupNeeded(): boolean {
  return !ownerEnvCred && !claimedOwnerCred;
}

function checkOwnerRateLimit(ip: string): { allowed: boolean; retryAfterSec: number } {
  const now = Date.now();
  const entry = ownerAuthAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    return { allowed: true, retryAfterSec: 0 };
  }
  if (entry.count >= OWNER_MAX_ATTEMPTS) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
  }
  return { allowed: true, retryAfterSec: 0 };
}

function recordOwnerAuthFailure(ip: string): void {
  const now = Date.now();
  const entry = ownerAuthAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    ownerAuthAttempts.set(ip, { count: 1, resetAt: now + OWNER_RATE_WINDOW_MS });
  } else {
    entry.count += 1;
  }
}

function extractOwnerBearer(req: Request): string | null {
  const raw = req.headers.authorization;
  if (typeof raw !== 'string') return null;
  const match = raw.match(/^Bearer\s+([a-f0-9]{48,128})$/i);
  return match ? match[1] : null;
}

function getActiveOwnerSession(req: Request): OwnerSessionEntry | null {
  const token = extractOwnerBearer(req);
  if (!token) return null;
  const session = ownerSessions.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    ownerSessions.delete(token);
    return null;
  }
  return session;
}

function mintOwnerSession(username: string, authMode: 'env' | 'claimed'): OwnerSessionEntry {
  const now = Date.now();
  for (const [k, v] of ownerSessions.entries()) {
    if (v.expiresAt <= now) ownerSessions.delete(k);
  }
  const token = crypto.randomBytes(32).toString('hex');
  const entry: OwnerSessionEntry = {
    token,
    username,
    createdAt: now,
    expiresAt: now + OWNER_SESSION_TTL_MS,
    authMode
  };
  ownerSessions.set(token, entry);
  return entry;
}

function requireOwnerAuth(req: Request, res: Response, next: NextFunction): void {
  const session = getActiveOwnerSession(req);
  if (!session) {
    res.status(401).json({ error: 'Owner authentication required.' });
    return;
  }
  next();
}

app.get('/api/owner/status', (req: Request, res: Response) => {
  const session = getActiveOwnerSession(req);
  res.json({
    authenticated: Boolean(session),
    username: session ? session.username : null,
    expectedUsername: OWNER_USERNAME,
    needsInitialClaim: isOwnerSetupNeeded(),
    authMode: session ? session.authMode : (ownerEnvCred ? 'env' : 'claimed')
  });
});

app.post('/api/owner/claim', (req: Request, res: Response) => {
  if (!isOwnerSetupNeeded()) {
    res.status(403).json({ error: 'Owner password is already configured. Sign in with your Owner password.' });
    return;
  }
  const ip = req.ip || 'unknown';
  const rate = checkOwnerRateLimit(ip);
  if (!rate.allowed) {
    res.status(429).json({ error: `Too many attempts. Try again in ${rate.retryAfterSec}s.` });
    return;
  }

  const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!rawUsername || !safeCompareString(rawUsername, OWNER_USERNAME)) {
    recordOwnerAuthFailure(ip);
    res.status(400).json({ error: `Username must match configured owner account (${OWNER_USERNAME}).` });
    return;
  }
  if (rawPassword.length < 8 || rawPassword.length > 128) {
    recordOwnerAuthFailure(ip);
    res.status(400).json({ error: 'Owner password must be between 8 and 128 characters.' });
    return;
  }

  claimedOwnerCred = createScryptCred(rawPassword);
  ownerAuthAttempts.delete(ip);
  const session = mintOwnerSession(OWNER_USERNAME, 'claimed');
  res.status(201).json({
    success: true,
    token: session.token,
    username: session.username,
    authMode: session.authMode
  });
});

app.post('/api/owner/login', (req: Request, res: Response) => {
  const ip = req.ip || 'unknown';
  const rate = checkOwnerRateLimit(ip);
  if (!rate.allowed) {
    res.status(429).json({ error: `Too many failed sign-in attempts. Try again in ${rate.retryAfterSec}s.` });
    return;
  }

  if (isOwnerSetupNeeded()) {
    res.status(403).json({
      error: 'Owner password has not been set up yet. Complete first-run setup first.',
      needsInitialClaim: true
    });
    return;
  }

  const rawUsername = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
  const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';

  if (!rawUsername || !rawPassword || rawUsername.length > 64 || rawPassword.length > 128) {
    recordOwnerAuthFailure(ip);
    res.status(400).json({ error: 'Enter both Owner username and password.' });
    return;
  }

  const activeCred = ownerEnvCred || claimedOwnerCred;
  const usernameOk = safeCompareString(rawUsername, OWNER_USERNAME);
  const passwordOk = activeCred ? verifyPasswordScrypt(rawPassword, activeCred) : false;

  if (!usernameOk || !passwordOk) {
    recordOwnerAuthFailure(ip);
    res.status(401).json({ error: 'Invalid Owner username or password.' });
    return;
  }

  ownerAuthAttempts.delete(ip);
  const authMode: 'env' | 'claimed' = ownerEnvCred ? 'env' : 'claimed';
  const session = mintOwnerSession(OWNER_USERNAME, authMode);
  res.json({
    success: true,
    token: session.token,
    username: session.username,
    authMode: session.authMode
  });
});

app.post('/api/owner/logout', (req: Request, res: Response) => {
  const token = extractOwnerBearer(req);
  if (token) ownerSessions.delete(token);
  res.json({ success: true });
});

type ActivityKind = 'search' | 'play' | 'movie' | 'browse' | 'tab' | 'roblox';

interface ActivityEvent {
  id: string;
  ts: string;
  tsMs: number;
  sessionShort: string;
  actor: string;
  kind: ActivityKind;
  action: string;
  target: string;
  detail: string;
}

const MAX_ACTIVITY_EVENTS = 300;
const ALLOWED_ACTIVITY_KINDS = new Set<ActivityKind>(['search', 'play', 'movie', 'browse', 'tab', 'roblox']);
const activityFeed: ActivityEvent[] = [];

function sanitizeActivityText(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

function sanitizeActivityTarget(val: unknown, maxLen: number): string {
  const clean = sanitizeActivityText(val, maxLen * 2);
  if (!clean) return '';
  if (/^https?:\/\//i.test(clean)) {
    try {
      const parsed = new URL(clean);
      const sensitiveKeys = ['password', 'passwd', 'token', 'secret', 'cookie', '__h', 'auth', 'key'];
      for (const k of Array.from(parsed.searchParams.keys())) {
        if (sensitiveKeys.some((s) => k.toLowerCase().includes(s))) {
          parsed.searchParams.set(k, '[redacted]');
        }
      }
      return parsed.toString().slice(0, maxLen);
    } catch {
      return clean.slice(0, maxLen);
    }
  }
  return clean.slice(0, maxLen);
}

function getSessionActorLabel(session: UserSession): { sessionShort: string; actor: string } {
  const sessionShort = session.id.slice(0, 8);
  const name = sanitizeActivityText(session.displayName || session.username || '', 40);
  return {
    sessionShort,
    actor: name ? `${name} (#${sessionShort})` : `Visitor #${sessionShort}`
  };
}

function recordPortalActivity(
  session: UserSession,
  payload: { kind: ActivityKind; action: string; target: string; detail?: string }
): void {
  const action = sanitizeActivityText(payload.action, 48);
  const target = sanitizeActivityTarget(payload.target, 160);
  const detail = sanitizeActivityTarget(payload.detail || '', 120);
  if (!action || !target || !ALLOWED_ACTIVITY_KINDS.has(payload.kind)) return;

  const now = Date.now();
  const { sessionShort, actor } = getSessionActorLabel(session);

  const recentDup = activityFeed.find(
    (ev) =>
      now - ev.tsMs < 2000 &&
      ev.sessionShort === sessionShort &&
      ev.kind === payload.kind &&
      ev.action === action &&
      ev.target === target
  );
  if (recentDup) return;

  activityFeed.unshift({
    id: crypto.randomBytes(6).toString('hex'),
    ts: new Date(now).toISOString(),
    tsMs: now,
    sessionShort,
    actor,
    kind: payload.kind,
    action,
    target,
    detail
  });

  if (activityFeed.length > MAX_ACTIVITY_EVENTS) {
    activityFeed.length = MAX_ACTIVITY_EVENTS;
  }
}

app.post('/api/activity', (req: Request, res: Response) => {
  const session = getSession(req, res);
  const rawKind = typeof req.body?.kind === 'string' ? req.body.kind.trim() : '';
  if (!ALLOWED_ACTIVITY_KINDS.has(rawKind as ActivityKind)) {
    res.status(400).json({ error: 'Invalid activity kind' });
    return;
  }
  const action = sanitizeActivityText(req.body?.action, 48);
  const target = sanitizeActivityTarget(req.body?.target, 160);
  const detail = sanitizeActivityTarget(req.body?.detail, 120);
  if (!action || !target) {
    res.status(400).json({ error: 'Action and target required' });
    return;
  }

  recordPortalActivity(session, {
    kind: rawKind as ActivityKind,
    action,
    target,
    detail
  });
  res.json({ ok: true, sessionId: session.id });
});

app.get('/api/owner/overview', requireOwnerAuth, (req: Request, res: Response) => {
  const session = getActiveOwnerSession(req);
  let robloxSignedInCount = 0;
  for (const s of sessions.values()) {
    if (s.username || s.userId || s.roblosecurity || s.cookies.has('.ROBLOSECURITY')) {
      robloxSignedInCount += 1;
    }
  }
  const now = Date.now();
  let activeOwnerSessions = 0;
  for (const [k, v] of ownerSessions.entries()) {
    if (v.expiresAt > now) activeOwnerSessions += 1;
    else ownerSessions.delete(k);
  }
  res.json({
    username: session ? session.username : OWNER_USERNAME,
    authMode: session ? session.authMode : (ownerEnvCred ? 'env' : 'claimed'),
    portalSessions: sessions.size,
    robloxSignedInCount,
    activeOwnerSessions,
    activityCount: activityFeed.length,
    config: ownerConfig
  });
});

app.get('/api/owner/activity', requireOwnerAuth, (req: Request, res: Response) => {
  const kindFilter = typeof req.query.kind === 'string' ? req.query.kind.trim() : 'all';
  const queryFilter = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';

  const filtered = activityFeed.filter((ev) => {
    if (kindFilter !== 'all' && ev.kind !== kindFilter) return false;
    if (!queryFilter) return true;
    return (
      ev.actor.toLowerCase().includes(queryFilter) ||
      ev.action.toLowerCase().includes(queryFilter) ||
      ev.target.toLowerCase().includes(queryFilter) ||
      ev.detail.toLowerCase().includes(queryFilter)
    );
  });

  const visitorCounts = new Map<string, { count: number; lastAction: string; lastTarget: string }>();
  for (const ev of activityFeed) {
    const existing = visitorCounts.get(ev.sessionShort);
    if (!existing) {
      visitorCounts.set(ev.sessionShort, { count: 1, lastAction: ev.action, lastTarget: ev.target });
    } else {
      existing.count += 1;
    }
  }

  const activeVisitors = Array.from(sessions.values())
    .sort((a, b) => b.lastActive - a.lastActive)
    .slice(0, 24)
    .map((s) => {
      const { sessionShort, actor } = getSessionActorLabel(s);
      const summary = visitorCounts.get(sessionShort);
      return {
        sessionShort,
        actor,
        lastActive: new Date(s.lastActive).toISOString(),
        isRobloxSignedIn: Boolean(s.username || s.userId || s.roblosecurity),
        eventCount: summary ? summary.count : 0,
        lastAction: summary ? summary.lastAction : 'Idle in portal',
        lastTarget: summary ? summary.lastTarget : ''
      };
    });

  res.json({
    events: filtered.slice(0, 150),
    total: filtered.length,
    totalAll: activityFeed.length,
    activeVisitors
  });
});

app.post('/api/owner/activity/clear', requireOwnerAuth, (_req: Request, res: Response) => {
  activityFeed.length = 0;
  res.json({ success: true });
});

app.post('/api/owner/settings', requireOwnerAuth, (req: Request, res: Response) => {
  const rawAnnouncement = typeof req.body?.announcement === 'string' ? req.body.announcement.trim() : '';
  if (rawAnnouncement.length > 160) {
    res.status(400).json({ error: 'Announcement must be 160 characters or fewer.' });
    return;
  }
  ownerConfig.announcement = rawAnnouncement;
  ownerConfig.updatedAt = new Date().toISOString();
  res.json({ success: true, config: ownerConfig });
});

app.get('/api/portal/announcement', (_req: Request, res: Response) => {
  res.json({
    announcement: ownerConfig.announcement,
    updatedAt: ownerConfig.updatedAt
  });
});

function renderDeltaMathLandingPage(_req: Request, res: Response) {
  res.type('html').send(getDeltaMathHtml());
}

app.get('/deltamath', (req: Request, res: Response) => {
  renderDeltaMathLandingPage(req, res);
});

app.get(['/students', '/students/'], (_req: Request, res: Response) => {
  res.redirect('/?mode=student_games');
});

function extractYoutubeVideoIdServer(raw: string): string | null {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^[A-Za-z0-9_-]{11}$/.test(s)) return s;
  try {
    const parsed = new URL(/^https?:\/\//i.test(s) ? s : `https://${s}`);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (host === 'youtu.be') {
      const seg = parsed.pathname.split('/').filter(Boolean)[0] || '';
      return /^[A-Za-z0-9_-]{11}$/.test(seg) ? seg : null;
    }
    if (
      host === 'youtube.com' ||
      host === 'm.youtube.com' ||
      host === 'music.youtube.com' ||
      host === 'youtube-nocookie.com'
    ) {
      const vParam = parsed.searchParams.get('v') || '';
      if (/^[A-Za-z0-9_-]{11}$/.test(vParam)) return vParam;
      const m = parsed.pathname.match(/\/(?:embed|shorts|live|v)\/([A-Za-z0-9_-]{11})/);
      if (m?.[1]) return m[1];
    }
  } catch {
    // fallback regex below
  }
  const m = s.match(/(?:v=|\/embed\/|\/shorts\/|\/live\/|youtu\.be\/)([A-Za-z0-9_-]{11})/);
  return m?.[1] || null;
}

interface YtSearchResult {
  id: string;
  title: string;
  channel: string;
  duration: string;
  views: string;
  published: string;
  thumbnail: string;
}

function collectYoutubeVideoRenderers(node: any, out: YtSearchResult[], seen: Set<string>) {
  if (!node || typeof node !== 'object' || out.length >= 24) return;
  if (Array.isArray(node)) {
    for (const item of node) collectYoutubeVideoRenderers(item, out, seen);
    return;
  }
  if (node.videoRenderer && typeof node.videoRenderer.videoId === 'string') {
    const v = node.videoRenderer;
    const id = v.videoId.trim();
    if (/^[A-Za-z0-9_-]{11}$/.test(id) && !seen.has(id)) {
      seen.add(id);
      const title = Array.isArray(v.title?.runs)
        ? v.title.runs.map((r: any) => String(r?.text || '')).join('')
        : String(v.title?.simpleText || 'Untitled Video');
      const channel = Array.isArray(v.ownerText?.runs)
        ? String(v.ownerText.runs[0]?.text || 'YouTube')
        : Array.isArray(v.longBylineText?.runs)
          ? String(v.longBylineText.runs[0]?.text || 'YouTube')
          : 'YouTube';
      const duration = String(
        v.lengthText?.simpleText ||
        (Array.isArray(v.thumbnailOverlays)
          ? v.thumbnailOverlays.find((o: any) => o?.thumbnailOverlayTimeStatusRenderer?.text?.simpleText)
              ?.thumbnailOverlayTimeStatusRenderer?.text?.simpleText || ''
          : '')
      );
      const views = String(v.shortViewCountText?.simpleText || v.viewCountText?.simpleText || '');
      const published = String(v.publishedTimeText?.simpleText || '');
      out.push({
        id,
        title,
        channel,
        duration,
        views,
        published,
        thumbnail: `https://i.ytimg.com/vi/${id}/hqdefault.jpg`
      });
    }
    return;
  }
  for (const key of Object.keys(node)) {
    if (key === 'responseContext' || key === 'topbar' || key === 'trackingParams') continue;
    collectYoutubeVideoRenderers(node[key], out, seen);
  }
}

app.get('/api/yt/search', async (req: Request, res: Response) => {
  const session = getSession(req, res);
  const rawQuery = typeof req.query.q === 'string' ? req.query.q.trim() : '';
  const query = rawQuery.slice(0, 120) || 'popular music and gaming videos';

  const directId = rawQuery ? extractYoutubeVideoIdServer(rawQuery) : null;
  if (directId) {
    recordPortalActivity(session, {
      kind: 'movie',
      action: 'Opened YouTube No-Cookie Link',
      target: directId,
      detail: 'youtube-nocookie.com/embed/' + directId
    });
    res.json({
      query: rawQuery,
      directId,
      results: [
        {
          id: directId,
          title: `YouTube Video (${directId})`,
          channel: 'Direct No-Cookie Embed',
          duration: '',
          views: '',
          published: '',
          thumbnail: `https://i.ytimg.com/vi/${directId}/hqdefault.jpg`
        }
      ]
    });
    return;
  }

  if (rawQuery) {
    recordPortalActivity(session, {
      kind: 'search',
      action: 'YouTube No-Cookie Search',
      target: rawQuery,
      detail: 'youtube-nocookie.com'
    });
  }

  try {
    const ytRes = await fetch(
      `https://www.youtube.com/results?search_query=${encodeURIComponent(query)}&hl=en&gl=US`,
      {
        headers: {
          'User-Agent': REALISTIC_CHROMEOS_HEADERS['User-Agent'],
          'Accept-Language': 'en-US,en;q=0.9',
          'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
        },
        signal: AbortSignal.timeout(10000)
      }
    );
    const html = await ytRes.text();
    const results: YtSearchResult[] = [];
    const markerA = 'var ytInitialData = {';
    const markerB = 'window["ytInitialData"] = {';
    let jsonStart = -1;
    const idxA = html.indexOf(markerA);
    if (idxA !== -1) {
      jsonStart = idxA + 'var ytInitialData = '.length;
    } else {
      const idxB = html.indexOf(markerB);
      if (idxB !== -1) {
        jsonStart = idxB + 'window["ytInitialData"] = '.length;
      }
    }
    if (jsonStart !== -1) {
      const jsonEnd = html.indexOf(';</script>', jsonStart);
      if (jsonEnd > jsonStart) {
        const parsed = JSON.parse(html.slice(jsonStart, jsonEnd));
        collectYoutubeVideoRenderers(parsed, results, new Set<string>());
      }
    }
    res.json({ query, results });
  } catch (err: any) {
    res.status(502).json({
      query,
      results: [],
      error: err?.message || 'Could not fetch search results.'
    });
  }
});

export function renderYtNoCookieHtml(initialVideoId: string, initialQuery: string, hasRawV: boolean, options?: { staticMode?: boolean }): string {
  const staticMode = Boolean(options && options.staticMode);
  const safeVideoJson = JSON.stringify(initialVideoId).replace(/</g, '\\u003c');
  const safeQueryJson = JSON.stringify(initialQuery).replace(/</g, '\\u003c');

  return `<!doctype html>
<html lang="en" class="h-full bg-slate-950 text-slate-100">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>YouTube No-Cookie Player</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
</head>
<body class="min-h-full bg-slate-950 text-slate-100 flex flex-col">
  <header class="sticky top-0 z-20 bg-slate-900/95 backdrop-blur border-b border-slate-800 px-4 py-3">
    <div class="max-w-6xl mx-auto flex flex-col md:flex-row md:items-center gap-3">
      <div class="flex items-center justify-between gap-3 shrink-0">
        <div class="flex items-center gap-2.5">
          <div class="w-9 h-9 rounded-xl bg-rose-600/20 border border-rose-500/40 flex items-center justify-center text-rose-400">
            <i class="fa-brands fa-youtube text-lg"></i>
          </div>
          <div>
            <div class="text-sm font-black text-white leading-tight flex items-center gap-2">
              <span>YouTube No-Cookie</span>
              <span class="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">No Sign-In</span>
            </div>
            <div class="text-[11px] text-slate-400">Streams via youtube-nocookie.com privacy embed</div>
          </div>
        </div>
      </div>

      <form onsubmit="handleYtSearch(event)" class="flex-1 flex items-center gap-2">
        <div class="relative flex-1">
          <i class="fa-solid fa-magnifying-glass absolute left-3.5 top-3 text-slate-400 text-xs"></i>
          <input id="ytSearchInput" type="text" placeholder="Search YouTube or paste a youtube.com / youtu.be / nocookie URL..." class="w-full bg-slate-950 border border-slate-800 focus:border-rose-500 rounded-xl py-2 pl-9 pr-3 text-xs sm:text-sm text-white placeholder-slate-500 focus:outline-none">
        </div>
        <button type="submit" class="px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold transition whitespace-nowrap">
          Search / Load
        </button>
      </form>
    </div>

    <div class="max-w-6xl mx-auto flex items-center gap-1.5 overflow-x-auto pt-2.5 text-[11px] font-semibold">
      <button type="button" onclick="quickSearch('lofi hip hop beats')" class="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap">Lofi Beats</button>
      <button type="button" onclick="quickSearch('geometry dash showcase')" class="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap">Geometry Dash</button>
      <button type="button" onclick="quickSearch('south park clips')" class="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap">South Park</button>
      <button type="button" onclick="quickSearch('movie trailers 2025')" class="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap">Movie Trailers</button>
      <button type="button" onclick="quickSearch('gaming highlights')" class="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap">Gaming</button>
      <button type="button" onclick="quickSearch('funny animations')" class="px-3 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap">Animations</button>
    </div>
  </header>

  <main class="max-w-6xl w-full mx-auto p-4 sm:p-6 space-y-6 flex-1">
    <section class="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-2xl">
      <div class="aspect-video w-full bg-black">
        <iframe
          id="ytPlayerFrame"
          src=""
          title="YouTube No-Cookie Privacy Player"
          referrerpolicy="strict-origin-when-cross-origin"
          allow="autoplay; encrypted-media; picture-in-picture; fullscreen"
          allowfullscreen
          class="w-full h-full border-0"
        ></iframe>
      </div>
      <div class="p-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800">
        <div class="min-w-0">
          <h1 id="ytNowTitle" class="text-sm sm:text-base font-bold text-white truncate">Loading player...</h1>
          <div id="ytNowMeta" class="text-xs text-slate-400 truncate mt-0.5">youtube-nocookie.com privacy-enhanced player</div>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          <button type="button" onclick="copyEmbedLink()" id="ytCopyBtn" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition">
            Copy No-Cookie Link
          </button>
        </div>
      </div>
    </section>

    <section class="space-y-3">
      <div class="flex items-center justify-between">
        <h2 id="ytResultsHeading" class="text-sm font-bold text-slate-200">Videos</h2>
        <span id="ytResultsStatus" class="text-xs text-slate-400"></span>
      </div>
      <div id="ytResultsGrid" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4"></div>
    </section>
  </main>

  <script>
    var STATIC_MODE = ${JSON.stringify(staticMode)};
    var _qs = new URLSearchParams(window.location.search);
    var _urlV = STATIC_MODE ? (_qs.get('v') || '') : '';
    var _urlQ = STATIC_MODE ? (_qs.get('q') || '') : '';
    var INITIAL_VIDEO_ID = ${safeVideoJson};
    var INITIAL_QUERY = ${safeQueryJson};
    var HAS_RAW_V = ${JSON.stringify(hasRawV)};
    var activeVideoId = INITIAL_VIDEO_ID;

    var STATIC_PRESET_VIDEOS = [
      { id: 'jfKfPfyJRdk', title: 'lofi hip hop radio - beats to relax/study to', channel: 'Lofi Girl', duration: 'LIVE', thumbnail: 'https://i.ytimg.com/vi/jfKfPfyJRdk/hqdefault.jpg' },
      { id: '4xDzrJKXOOY', title: 'synthwave radio - chill synth / retro beats', channel: 'Lofi Girl', duration: 'LIVE', thumbnail: 'https://i.ytimg.com/vi/4xDzrJKXOOY/hqdefault.jpg' },
      { id: 'SzINZZ6iqxY', title: 'The Beekeeper - Official Trailer', channel: 'MGM', duration: '2:25', thumbnail: 'https://i.ytimg.com/vi/SzINZZ6iqxY/hqdefault.jpg' },
      { id: 'LEjhY15eCx0', title: 'Inside Out 2 - Official Trailer', channel: 'Pixar', duration: '2:22', thumbnail: 'https://i.ytimg.com/vi/LEjhY15eCx0/hqdefault.jpg' },
      { id: '73_1biulkYk', title: 'Deadpool & Wolverine - Official Trailer', channel: 'Marvel Entertainment', duration: '2:39', thumbnail: 'https://i.ytimg.com/vi/73_1biulkYk/hqdefault.jpg' },
      { id: 'hDZ7y8RP5HE', title: 'Moana 2 - Official Trailer', channel: 'Walt Disney Animation', duration: '2:27', thumbnail: 'https://i.ytimg.com/vi/hDZ7y8RP5HE/hqdefault.jpg' },
      { id: 'x0Yi8a8gV7I', title: 'Geometry Dash 2.2 - Official Sneak Peek & Showcase', channel: 'RobTopGames', duration: '4:10', thumbnail: 'https://i.ytimg.com/vi/x0Yi8a8gV7I/hqdefault.jpg' },
      { id: 'q-RBA0xoaWU', title: 'The Magnificent Seven - Official Trailer', channel: 'Sony Pictures', duration: '2:28', thumbnail: 'https://i.ytimg.com/vi/q-RBA0xoaWU/hqdefault.jpg' },
      { id: 'xOz-T3NPtLA', title: 'Alien: Romulus - Official Trailer', channel: '20th Century Studios', duration: '2:18', thumbnail: 'https://i.ytimg.com/vi/xOz-T3NPtLA/hqdefault.jpg' }
    ];

    function getPortalSid() {
      try {
        if (window.parent && window.parent !== window && typeof window.parent.__getPortalSid === 'function') {
          return window.parent.__getPortalSid() || '';
        }
      } catch (_) {}
      return '';
    }

    function reportYtActivity(kind, action, target, detail) {
      if (STATIC_MODE) return;
      var headers = { 'Content-Type': 'application/json' };
      var sid = getPortalSid();
      if (sid) headers['X-Session-Id'] = sid;
      fetch('/api/activity', {
        method: 'POST',
        headers: headers,
        body: JSON.stringify({ kind: kind, action: action, target: target, detail: detail || '' })
      }).catch(function() {});
    }

    function extractVideoIdClient(raw) {
      var s = String(raw || '').trim();
      if (!s) return null;
      if (/^[A-Za-z0-9_-]{11}$/.test(s)) return s;
      try {
        var u = new URL(s.indexOf('http') === 0 ? s : 'https://' + s);
        var h = u.hostname.toLowerCase().replace(/^www[.]/, '');
        if (h === 'youtu.be') {
          var p = u.pathname.split('/').filter(Boolean)[0] || '';
          if (/^[A-Za-z0-9_-]{11}$/.test(p)) return p;
        }
        if (h === 'youtube.com' || h === 'm.youtube.com' || h === 'music.youtube.com' || h === 'youtube-nocookie.com') {
          var v = u.searchParams.get('v') || '';
          if (/^[A-Za-z0-9_-]{11}$/.test(v)) return v;
          var segs = u.pathname.split('/').filter(Boolean);
          if (segs.length >= 2 && (segs[0] === 'embed' || segs[0] === 'shorts' || segs[0] === 'live' || segs[0] === 'v') && /^[A-Za-z0-9_-]{11}$/.test(segs[1])) {
            return segs[1];
          }
        }
      } catch (_) {}
      return null;
    }

    if (STATIC_MODE) {
      var parsedV = extractVideoIdClient(_urlV);
      if (parsedV) {
        INITIAL_VIDEO_ID = parsedV;
        HAS_RAW_V = true;
      }
      if (_urlQ) INITIAL_QUERY = _urlQ.slice(0, 120);
      activeVideoId = INITIAL_VIDEO_ID;
    }

    function playNoCookieVideo(id, title, channel, skipLog) {
      if (!id) return;
      activeVideoId = id;
      var frame = document.getElementById('ytPlayerFrame');
      var titleEl = document.getElementById('ytNowTitle');
      var metaEl = document.getElementById('ytNowMeta');
      if (frame) {
        frame.src = 'https://www.youtube-nocookie.com/embed/' + encodeURIComponent(id) + '?autoplay=1&rel=0';
      }
      if (titleEl) titleEl.textContent = title || ('YouTube Video (' + id + ')');
      if (metaEl) metaEl.textContent = (channel ? channel + ' · ' : '') + 'youtube-nocookie.com/embed/' + id;
      if (!skipLog) {
        reportYtActivity('movie', 'Watched YouTube No-Cookie', title || id, 'youtube-nocookie.com/embed/' + id);
      }
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    function copyEmbedLink() {
      var url = 'https://www.youtube-nocookie.com/embed/' + encodeURIComponent(activeVideoId);
      var btn = document.getElementById('ytCopyBtn');
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(url).then(function() {
          if (btn) {
            btn.textContent = 'Copied!';
            setTimeout(function() { btn.textContent = 'Copy No-Cookie Link'; }, 1500);
          }
        }).catch(function() {});
      }
    }

    function renderResults(items) {
      var grid = document.getElementById('ytResultsGrid');
      if (!grid) return;
      grid.innerHTML = '';
      if (!items || !items.length) {
        var empty = document.createElement('div');
        empty.className = 'col-span-full bg-slate-900 border border-slate-800 rounded-xl p-6 text-center text-xs text-slate-400';
        empty.textContent = 'No videos found. Try another search or paste a YouTube URL.';
        grid.appendChild(empty);
        return;
      }
      items.forEach(function(item) {
        var card = document.createElement('button');
        card.type = 'button';
        card.className = 'text-left bg-slate-900 border border-slate-800 hover:border-rose-500/60 rounded-2xl overflow-hidden transition flex flex-col group';
        card.onclick = function() {
          playNoCookieVideo(item.id, item.title, item.channel, false);
        };

        var thumbWrap = document.createElement('div');
        thumbWrap.className = 'relative aspect-video w-full bg-slate-950 overflow-hidden';
        var img = document.createElement('img');
        img.src = item.thumbnail;
        img.alt = item.title || 'Video thumbnail';
        img.loading = 'lazy';
        img.referrerPolicy = 'no-referrer';
        img.className = 'w-full h-full object-cover group-hover:scale-105 transition';
        thumbWrap.appendChild(img);

        if (item.duration) {
          var durBadge = document.createElement('span');
          durBadge.className = 'absolute bottom-2 right-2 px-1.5 py-0.5 rounded bg-black/80 text-white text-[10px] font-mono font-bold';
          durBadge.textContent = item.duration;
          thumbWrap.appendChild(durBadge);
        }

        var body = document.createElement('div');
        body.className = 'p-3.5 space-y-1 flex-1 flex flex-col justify-between';
        var t = document.createElement('div');
        t.className = 'text-xs sm:text-sm font-bold text-white line-clamp-2 group-hover:text-rose-300 transition';
        t.textContent = item.title || 'Untitled Video';
        var meta = document.createElement('div');
        meta.className = 'text-[11px] text-slate-400 truncate';
        var parts = [];
        if (item.channel) parts.push(item.channel);
        if (item.views) parts.push(item.views);
        if (item.published) parts.push(item.published);
        meta.textContent = parts.join(' · ');

        body.appendChild(t);
        body.appendChild(meta);
        card.appendChild(thumbWrap);
        card.appendChild(body);
        grid.appendChild(card);
      });
    }

    async function staticPublicSearch(query) {
      var qLower = String(query || '').toLowerCase();
      var pipedMirrors = [
        'https://pipedapi.kavin.rocks/search?filter=videos&q=' + encodeURIComponent(query),
        'https://pipedapi.adminforge.de/search?filter=videos&q=' + encodeURIComponent(query)
      ];
      for (var i = 0; i < pipedMirrors.length; i++) {
        try {
          var res = await fetch(pipedMirrors[i], { signal: AbortSignal.timeout(4500) });
          if (!res.ok) continue;
          var json = await res.json();
          var arr = Array.isArray(json.items) ? json.items : [];
          var mapped = arr.map(function(it) {
            var vid = extractVideoIdClient(it.url || '');
            if (!vid && it.url && it.url.indexOf('/watch?v=') !== -1) {
              vid = it.url.split('/watch?v=')[1].slice(0, 11);
            }
            if (!vid || !/^[A-Za-z0-9_-]{11}$/.test(vid)) return null;
            return {
              id: vid,
              title: it.title || 'YouTube Video',
              channel: it.uploaderName || '',
              duration: '',
              views: '',
              published: it.uploadedDate || '',
              thumbnail: 'https://i.ytimg.com/vi/' + vid + '/hqdefault.jpg'
            };
          }).filter(Boolean);
          if (mapped.length > 0) return mapped.slice(0, 18);
        } catch (_) {}
      }
      var filtered = STATIC_PRESET_VIDEOS.filter(function(v) {
        return !qLower || v.title.toLowerCase().indexOf(qLower) !== -1 || v.channel.toLowerCase().indexOf(qLower) !== -1;
      });
      return filtered.length ? filtered : STATIC_PRESET_VIDEOS;
    }

    async function runSearch(query, autoPlayFirst) {
      var status = document.getElementById('ytResultsStatus');
      var heading = document.getElementById('ytResultsHeading');
      if (status) status.textContent = 'Searching...';
      if (heading) heading.textContent = query ? ('Results for "' + query + '"') : 'Recommended Videos';
      try {
        var results = [];
        var directId = null;
        if (STATIC_MODE) {
          directId = extractVideoIdClient(query);
          if (directId) {
            results = [{
              id: directId,
              title: 'YouTube Video (' + directId + ')',
              channel: 'Direct No-Cookie Embed',
              duration: '',
              thumbnail: 'https://i.ytimg.com/vi/' + directId + '/hqdefault.jpg'
            }];
          } else {
            results = await staticPublicSearch(query);
          }
        } else {
          var headers = {};
          var sid = getPortalSid();
          if (sid) headers['X-Session-Id'] = sid;
          var res = await fetch('/api/yt/search?q=' + encodeURIComponent(query || ''), { headers: headers });
          var data = await res.json();
          results = Array.isArray(data.results) ? data.results : [];
          directId = data.directId || null;
        }
        if (directId) {
          playNoCookieVideo(directId, 'YouTube Video (' + directId + ')', 'Direct No-Cookie Embed', true);
        } else if (autoPlayFirst && results.length > 0) {
          playNoCookieVideo(results[0].id, results[0].title, results[0].channel, false);
        }
        renderResults(results);
        if (status) status.textContent = results.length + ' videos';
      } catch (e) {
        if (status) status.textContent = 'Search unavailable';
      }
    }

    function handleYtSearch(e) {
      e.preventDefault();
      var input = document.getElementById('ytSearchInput');
      var val = input ? input.value.trim() : '';
      if (!val) return;
      var directId = extractVideoIdClient(val);
      if (directId) {
        playNoCookieVideo(directId, 'YouTube Video (' + directId + ')', 'Direct No-Cookie Embed', false);
        return;
      }
      runSearch(val, false);
    }

    function quickSearch(q) {
      var input = document.getElementById('ytSearchInput');
      if (input) input.value = q;
      runSearch(q, false);
    }

    if (INITIAL_QUERY) {
      var inp = document.getElementById('ytSearchInput');
      if (inp) inp.value = INITIAL_QUERY;
      runSearch(INITIAL_QUERY, !HAS_RAW_V);
    } else {
      playNoCookieVideo(INITIAL_VIDEO_ID, 'lofi hip hop radio · No-Cookie Stream', 'Lofi Girl', true);
      runSearch('lofi hip hop beats', false);
    }
  </script>
</body>
</html>`;
}

app.get('/yt-nocookie', (req: Request, res: Response) => {
  const rawV = typeof req.query.v === 'string' ? req.query.v.trim() : '';
  const initialVideoId = extractYoutubeVideoIdServer(rawV) || 'jfKfPfyJRdk';
  const initialQuery = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 120) : '';
  res.type('html').send(renderYtNoCookieHtml(initialVideoId, initialQuery, Boolean(rawV), { staticMode: false }));
});

export function renderPortalAppHtml(options?: { staticMode?: boolean }): string {
  const staticMode = Boolean(options && options.staticMode);
  const staticMeta = staticMode ? '\n  <script>window.__QX_STATIC_MODE__ = true;</script>' : '';
  let html = `<!doctype html>
<html lang="en" class="h-full bg-slate-950 text-slate-100">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">${staticMeta}
  <title>DeltaMath</title>
  <link rel="icon" id="dynamicFavicon" href="https://www.deltamath.com/favicon.ico">
  <meta name="description" content="QuantumX Web Portal with Geometry Dash Webport, Unblocked Games, Movies, YouTube No-Cookie, and Roblox 1-Click Login.">
  <script src="https://cdn.tailwindcss.com"></script>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@500;700&family=Outfit:wght@600;700;800&family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
  <style>
    .glass-nav {
      background: rgba(15, 23, 42, 0.88);
      backdrop-filter: blur(16px);
      border-bottom: 1px solid rgba(255, 255, 255, 0.08);
    }
    .game-badge {
      font-size: 10px;
      padding: 2px 6px;
      border-radius: 6px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    .font-slides-display {
      font-family: 'Outfit', sans-serif;
    }
    .font-slides-body {
      font-family: 'Plus Jakarta Sans', sans-serif;
    }
    .font-slides-mono {
      font-family: 'JetBrains Mono', monospace;
      font-variant-numeric: tabular-nums;
    }
    .slide-stage-transition {
      transition: opacity 160ms cubic-bezier(0.16, 1, 0.3, 1), transform 160ms cubic-bezier(0.16, 1, 0.3, 1);
    }
    @media (prefers-reduced-motion: reduce) {
      .slide-stage-transition { transition: none; }
    }
  </style>
</head>
<body class="h-full flex flex-col font-sans antialiased overflow-hidden selection:bg-red-500 selection:text-white">

  <!-- Top Unblocked Navigation Header -->
  <header class="h-14 glass-nav flex items-center justify-between px-4 z-30 shrink-0">
    <div class="flex items-center gap-4">
      <div class="flex items-center gap-2.5 cursor-pointer" onclick="switchMainTab('games')">
        <div class="w-8 h-8 rounded-xl bg-gradient-to-tr from-cyan-400 via-indigo-500 to-fuchsia-500 flex items-center justify-center font-black text-sm text-white shadow-lg shadow-cyan-500/25 tracking-wider">
          QX
        </div>
        <div>
          <span class="font-extrabold text-sm tracking-wider bg-gradient-to-r from-white via-cyan-200 to-indigo-300 bg-clip-text text-transparent">
            QuantumX
          </span>
          <span class="text-[10px] bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 px-1.5 py-0.5 rounded font-mono font-medium ml-1">PORTAL</span>
        </div>
      </div>
      <a href="/" class="text-xs px-2.5 py-1 rounded-lg bg-indigo-600/20 hover:bg-indigo-600/30 text-indigo-300 border border-indigo-500/30 transition flex items-center gap-1.5 font-semibold">
        <i class="fa-solid fa-graduation-cap"></i> DeltaMath
      </a>

      <!-- Main Navigation Tabs -->
      <nav class="flex items-center gap-1 bg-slate-900/90 p-1 rounded-xl border border-slate-800 text-xs font-semibold overflow-x-auto max-w-[64vw] sm:max-w-none">
        <button id="navGamesBtn" onclick="switchMainTab('games')" class="px-3 py-1.5 rounded-lg bg-amber-600 text-white transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
          <i class="fa-solid fa-gamepad"></i> Games
        </button>
        <button id="navMoviesBtn" onclick="switchMainTab('movies')" class="px-3 py-1.5 rounded-lg text-amber-300 hover:text-white transition flex items-center gap-1.5 font-bold whitespace-nowrap shrink-0">
          <i class="fa-solid fa-film text-amber-400"></i> Movies
        </button>
        <button id="navRobloxBtn" onclick="switchMainTab('roblox')" class="px-3 py-1.5 rounded-lg text-slate-400 hover:text-white transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
          <i class="fa-solid fa-shield-halved text-rose-400"></i> Roblox
        </button>
        <button id="navSurfBtn" onclick="switchMainTab('surf')" class="px-3 py-1.5 rounded-lg text-slate-400 hover:text-white transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
          <i class="fa-solid fa-compass"></i> Surf Proxy
        </button>
        <button id="navCloakBtn" onclick="switchMainTab('cloak')" class="px-3 py-1.5 rounded-lg text-slate-400 hover:text-white transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
          <i class="fa-solid fa-mask"></i> Cloaking
        </button>
      </nav>
    </div>

    <!-- Right Controls: Panic Key & User State -->
    <div class="flex items-center gap-2.5">
      <button id="ownerHeaderBtn" onclick="switchMainTab('owner')" title="Owner Sign In" class="text-xs bg-slate-800/90 hover:bg-slate-700 text-amber-300 hover:text-white px-2.5 py-1.5 rounded-lg border border-amber-500/40 transition flex items-center gap-1.5 font-semibold whitespace-nowrap shrink-0">
        <i id="ownerHeaderIcon" class="fa-solid fa-lock text-amber-400"></i>
        <span id="ownerHeaderText">Owner Sign In</span>
      </button>

      <button onclick="launchAboutBlank()" title="Open in about:blank (hides from extensions)" class="hidden sm:flex text-xs bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white px-2.5 py-1.5 rounded-lg border border-slate-700 transition items-center gap-1 whitespace-nowrap shrink-0">
        <i class="fa-solid fa-ghost text-amber-400"></i>
        <span>about:blank</span>
      </button>

      <button onclick="panicRedirect()" title="Panic Button (Press Escape)" class="text-xs bg-rose-600/20 hover:bg-rose-600 text-rose-300 hover:text-white px-3 py-1.5 rounded-lg border border-rose-500/30 transition flex items-center gap-1.5 font-bold whitespace-nowrap shrink-0">
        <i class="fa-solid fa-triangle-exclamation"></i>
        <span class="hidden sm:inline">Panic (Esc)</span>
      </button>

      <div id="userBar" class="hidden items-center gap-2">
        <div class="flex items-center gap-2 bg-slate-800/80 px-2.5 py-1 rounded-full border border-slate-700">
          <img id="userAvatar" src="" class="w-5 h-5 rounded-full bg-slate-700" alt="Avatar">
          <span id="userName" class="text-xs font-semibold text-slate-200">User</span>
          <div class="flex items-center gap-1 text-amber-400 font-bold text-xs pl-1.5 border-l border-slate-700">
            <i class="fa-solid fa-coins text-[10px]"></i>
            <span id="userRobux">0</span>
          </div>
        </div>
        <button onclick="logout()" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-400 hover:text-white px-2 py-1 rounded-md border border-slate-700 transition">
          Log Out
        </button>
      </div>
    </div>
  </header>

  <!-- Main Viewport -->
  <main class="flex-1 relative flex flex-col overflow-hidden">

    <!-- Owner Portal Announcement Bar (rendered with textContent only) -->
    <div id="portalAnnouncementBar" class="hidden bg-amber-950/70 border-b border-amber-500/30 px-4 py-2 text-xs text-amber-200 flex items-center justify-center gap-2 shrink-0">
      <i class="fa-solid fa-bullhorn text-amber-400 shrink-0"></i>
      <span id="portalAnnouncementText" class="font-medium truncate"></span>
    </div>

    <!-- TAB 1: GN MATH GAMES CATALOG -->
    <div id="viewGames" class="flex-1 overflow-y-auto p-4 sm:p-6">
      <div class="max-w-6xl mx-auto space-y-6">

        <!-- FEATURED BANNER: MOVIES CAROUSEL & SLIDES (TUBI · DISNEY+ · HULU) -->
        <div class="w-full bg-gradient-to-r from-amber-950/60 via-slate-900 to-sky-950/70 border border-amber-500/40 rounded-3xl p-6 shadow-2xl relative overflow-hidden">
          <div class="flex flex-col md:flex-row items-center justify-between gap-6 relative z-10">
            <div class="flex items-center gap-5">
              <div class="w-16 h-16 sm:w-20 sm:h-20 rounded-2xl bg-gradient-to-br from-amber-500 via-orange-500 to-sky-600 flex items-center justify-center text-3xl text-white shadow-xl shrink-0">
                <i class="fa-solid fa-film"></i>
              </div>
              <div>
                <div class="text-xs text-amber-300 font-semibold mb-1">
                  Tubi · Disney+ · Hulu
                </div>
                <h3 class="text-xl sm:text-2xl font-black text-white">
                  Movies Slides &amp; Poster Carousels
                </h3>
                <p class="text-xs sm:text-sm text-slate-300 max-w-xl mt-1">
                  Browse featured movie posters, descriptions, inline official trailers, and streaming slides across Tubi (free), Disney+, and Hulu.
                </p>
              </div>
            </div>
            <div class="flex flex-wrap items-center gap-2.5 w-full md:w-auto">
              <button type="button" onclick="switchMainTab('movies')" class="flex-1 md:flex-none px-5 py-3 bg-amber-500 hover:bg-amber-400 active:scale-95 text-slate-950 font-black text-sm rounded-xl shadow-xl transition flex items-center justify-center gap-2 whitespace-nowrap">
                <i class="fa-solid fa-play"></i> Open Movies
              </button>
              <button type="button" onclick="switchMainTab('movies'); setMovieDeck('tubi');" class="px-3.5 py-3 bg-slate-800 hover:bg-slate-700 text-amber-300 text-xs font-bold rounded-xl border border-slate-700 transition whitespace-nowrap">
                Tubi Free
              </button>
              <button type="button" onclick="switchMainTab('movies'); setMovieDeck('disney');" class="px-3.5 py-3 bg-slate-800 hover:bg-slate-700 text-sky-300 text-xs font-bold rounded-xl border border-slate-700 transition whitespace-nowrap">
                Disney+
              </button>
              <button type="button" onclick="switchMainTab('movies'); setMovieDeck('hulu');" class="px-3.5 py-3 bg-slate-800 hover:bg-slate-700 text-emerald-300 text-xs font-bold rounded-xl border border-slate-700 transition whitespace-nowrap">
                Hulu
              </button>
            </div>
          </div>
        </div>

        <!-- SEARCH & CATEGORY FILTER BAR -->
        <div class="flex flex-col sm:flex-row items-center gap-3">
          <div class="relative flex-1 w-full">
            <i class="fa-solid fa-magnifying-glass absolute left-3.5 top-3.5 text-slate-400 text-sm"></i>
            <input type="text" id="gameSearchInput" oninput="filterGames()" onkeydown="if(event.key==='Enter') flushGameSearchLog()" onblur="flushGameSearchLog()" placeholder="Search all 850+ games (GTA, Geometry Dash, OvO, Retro Bowl, FNAF)..." class="w-full bg-slate-900 border border-slate-800 rounded-xl py-2.5 pl-10 pr-4 text-sm text-white placeholder-slate-500 focus:outline-none focus:border-amber-500 transition">
          </div>
          <div class="flex items-center gap-1.5 overflow-x-auto w-full sm:w-auto pb-1 sm:pb-0 text-xs font-semibold">
            <button onclick="setCategoryFilter('all', this)" class="cat-pill px-3 py-2 rounded-xl bg-amber-600 text-white transition whitespace-nowrap">All (<span id="totalGameCount">...</span>)</button>
            <button onclick="setCategoryFilter('gta', this)" class="cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap">GTA Series (10)</button>
            <button onclick="setCategoryFilter('gd', this)" class="cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap">Geometry Dash</button>
            <button onclick="setCategoryFilter('featured', this)" class="cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap">Popular</button>
            <button onclick="setCategoryFilter('port', this)" class="cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap">Ports</button>
            <button onclick="setCategoryFilter('emulator', this)" class="cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap">Emulators</button>
            <button onclick="setCategoryFilter('flash', this)" class="cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap">Flash</button>
          </div>
        </div>

        <!-- GN MATH GAMES GRID -->
        <div id="gamesGrid" class="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 gap-3.5">
          <!-- Populated by JavaScript with full GN Math catalog -->
        </div>

        <div id="loadMoreWrap" class="hidden flex justify-center pt-2 pb-6">
          <button onclick="showMoreGames()" class="px-6 py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold rounded-xl border border-slate-700 transition">
            Show More Games (<span id="remainingGamesCount">0</span> remaining)
          </button>
        </div>

      </div>
    </div>

    <!-- TAB 1B: STREAMING & MOVIES SLIDES (TUBI · DISNEY+ · HULU) -->
    <div id="viewMovies" class="hidden flex-1 overflow-y-auto bg-slate-950 font-slides-body">
      <!-- Streaming Tabs & Presenter Toolbar -->
      <div class="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-900/95 backdrop-blur px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div class="flex flex-wrap items-center gap-2.5">
          <div role="tablist" aria-label="Streaming Platforms" class="flex items-center gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800 text-xs font-medium">
            <button role="tab" id="deckBtnAll" onclick="setMovieDeck('all')" class="px-3 py-1.5 rounded-md bg-amber-600 text-white transition whitespace-nowrap shrink-0">All Streaming (21)</button>
            <button role="tab" id="deckBtnTubi" onclick="setMovieDeck('tubi')" class="px-3 py-1.5 rounded-md text-slate-400 hover:text-white transition whitespace-nowrap shrink-0">Tubi (7)</button>
            <button role="tab" id="deckBtnDisney" onclick="setMovieDeck('disney')" class="px-3 py-1.5 rounded-md text-slate-400 hover:text-white transition whitespace-nowrap shrink-0">Disney+ (7)</button>
            <button role="tab" id="deckBtnHulu" onclick="setMovieDeck('hulu')" class="px-3 py-1.5 rounded-md text-slate-400 hover:text-white transition whitespace-nowrap shrink-0">Hulu (7)</button>
          </div>
          <div class="relative">
            <i class="fa-solid fa-magnifying-glass absolute left-3 top-2.5 text-slate-500 text-xs"></i>
            <input type="text" id="movieSlideSearch" oninput="filterMovieSlides()" onkeydown="if(event.key==='Enter') flushMovieSearchLog()" onblur="flushMovieSearchLog()" placeholder="Filter movies..." class="w-44 sm:w-56 bg-slate-950 border border-slate-800 rounded-lg py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-amber-500">
          </div>
        </div>

        <div class="flex items-center gap-2">
          <div class="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-1">
            <button type="button" onclick="prevMovieSlide()" title="Previous Slide (Left Arrow)" class="w-8 h-8 rounded-md hover:bg-slate-800 text-slate-300 hover:text-white flex items-center justify-center text-xs transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500">
              <i class="fa-solid fa-chevron-left"></i>
            </button>
            <span id="movieSlideCounter" class="font-slides-mono text-xs text-slate-200 px-2.5 whitespace-nowrap">Slide 1 / 18</span>
            <button type="button" onclick="nextMovieSlide()" title="Next Slide (Right Arrow)" class="w-8 h-8 rounded-md hover:bg-slate-800 text-slate-300 hover:text-white flex items-center justify-center text-xs transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500">
              <i class="fa-solid fa-chevron-right"></i>
            </button>
          </div>

          <button type="button" id="movieGridToggleBtn" onclick="toggleMovieGridMode()" class="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
            <i class="fa-solid fa-table-cells"></i>
            <span id="movieGridToggleLabel">Slide Sorter</span>
          </button>

          <button type="button" id="movieAutoplayBtn" onclick="toggleMovieAutoplay()" class="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
            <i id="movieAutoplayIcon" class="fa-solid fa-clock"></i>
            <span id="movieAutoplayLabel">Auto-Advance</span>
          </button>

          <button type="button" onclick="presentMovieSlidesFullscreen()" class="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold transition flex items-center gap-1.5 whitespace-nowrap shrink-0 shadow-sm">
            <i class="fa-solid fa-expand"></i>
            <span>Present</span>
          </button>
        </div>
      </div>

      <div class="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-8">
        <!-- FEATURED MOVIE POSTER CAROUSEL / SLIDESHOW FOR ACTIVE STREAMING TAB -->
        <section id="featuredPosterCarouselSection" aria-label="Featured Movie Poster Slideshow" onmouseenter="setCarouselHovered(true)" onmouseleave="setCarouselHovered(false)" class="rounded-2xl border border-slate-800 bg-slate-900/70 overflow-hidden shadow-xl">
          <div class="px-5 py-3.5 border-b border-slate-800/90 flex flex-wrap items-center justify-between gap-3">
            <div class="flex items-center gap-2.5 text-sm">
              <h2 id="carouselPlatformHeading" class="font-slides-display font-bold text-white tracking-tight">Featured on All Streaming</h2>
              <span aria-hidden="true" class="text-slate-600">·</span>
              <span id="carouselPlatformSub" class="text-xs text-slate-400">Poster &amp; Description Slideshow</span>
            </div>
            <div class="flex items-center gap-2">
              <span id="carouselCounterText" class="font-slides-mono text-xs text-slate-400 mr-1">01 / 18</span>
              <button type="button" id="carouselAutoBtn" onclick="toggleCarouselAuto()" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0">
                <i id="carouselAutoIcon" class="fa-solid fa-pause text-[10px]"></i>
                <span id="carouselAutoLabel">Slideshow On</span>
              </button>
              <button type="button" onclick="prevCarouselSlide()" aria-label="Previous Featured Movie" class="w-8 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center justify-center text-xs transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500">
                <i class="fa-solid fa-chevron-left"></i>
              </button>
              <button type="button" onclick="nextCarouselSlide()" aria-label="Next Featured Movie" class="w-8 h-8 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center justify-center text-xs transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500">
                <i class="fa-solid fa-chevron-right"></i>
              </button>
            </div>
          </div>

          <!-- Horizontal Sliding Carousel Viewport -->
          <div class="relative overflow-hidden">
            <div id="featuredCarouselTrack" class="flex transition-transform duration-300 ease-out" style="transform: translateX(0%);">
              <!-- Populated dynamically with poster + description slides -->
            </div>
          </div>

          <!-- Bottom Poster Strip & Dot Indicators -->
          <div id="featuredCarouselIndicators" class="px-5 py-3 border-t border-slate-800/80 bg-slate-950/60 flex items-center gap-2 overflow-x-auto">
            <!-- Populated dynamically -->
          </div>
        </section>

        <!-- INTERACTIVE PRESENTATION SLIDE DECK (FILMSTRIP + 16:9 STAGE OR GRID SORTER) -->
        <section aria-label="Interactive Presentation Slide Deck" class="rounded-2xl border border-slate-800 bg-slate-900/40 overflow-hidden">
          <div id="moviesStudioSplit" class="flex flex-col lg:flex-row min-h-[540px]">
            <!-- Left Filmstrip Sidebar -->
            <aside class="lg:w-72 border-b lg:border-b-0 lg:border-r border-slate-800 bg-slate-900/50 overflow-x-auto lg:overflow-y-auto lg:max-h-[620px] shrink-0 p-3 flex lg:flex-col gap-2.5" id="moviesFilmstrip">
              <!-- Populated dynamically by JS -->
            </aside>

            <!-- Main Slide Stage Viewport -->
            <div id="moviesSlidePresenterStage" class="flex-1 bg-slate-950 p-4 sm:p-6 flex flex-col justify-between gap-4">
              <div id="moviesActiveSlideCanvas" class="w-full max-w-5xl mx-auto slide-stage-transition">
                <!-- Rendered active 16:9 slide goes here -->
              </div>

              <!-- Presenter Speaker Notes & Browse Bar -->
              <div id="moviesSpeakerNotesBar" class="w-full max-w-5xl mx-auto border-t border-slate-800/80 pt-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-400">
                <div id="moviesSpeakerNotesText" class="leading-relaxed">
                  Speaker Notes · Use Left / Right arrow keys to step through slides.
                </div>
                <div class="flex items-center gap-3 shrink-0">
                  <button type="button" onclick="launchProxy('https://cineby.rocks')" class="text-purple-300 hover:text-purple-200 font-medium transition whitespace-nowrap">Cineby</button>
                  <span aria-hidden="true" class="text-slate-700">·</span>
                  <button type="button" onclick="launchProxy('https://tubitv.com/movies')" class="text-amber-300 hover:text-amber-200 font-medium transition whitespace-nowrap">Browse All Free on Tubi</button>
                  <span aria-hidden="true" class="text-slate-700">·</span>
                  <button type="button" onclick="launchProxy('https://www.disneyplus.com')" class="text-sky-300 hover:text-sky-200 font-medium transition whitespace-nowrap">Disney+</button>
                  <span aria-hidden="true" class="text-slate-700">·</span>
                  <button type="button" onclick="launchProxy('https://www.hulu.com')" class="text-emerald-300 hover:text-emerald-200 font-medium transition whitespace-nowrap">Hulu</button>
                </div>
              </div>
            </div>
          </div>

          <!-- Slide Sorter Grid Mode -->
          <div id="moviesGridSorterView" class="hidden p-4 sm:p-6 bg-slate-950">
            <div id="moviesGridSorterContainer" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              <!-- Populated dynamically by JS -->
            </div>
          </div>
        </section>
      </div>
    </div>

    <!-- TAB 2: ROBLOX ACCESS & LOGIN PORTAL -->
    <div id="viewRoblox" class="hidden flex-1 overflow-y-auto p-4 sm:p-8 flex flex-col items-center justify-center">
      <div class="w-full max-w-lg bg-slate-900/90 border border-slate-800 rounded-3xl p-6 sm:p-8 shadow-2xl relative overflow-hidden">

        <div class="text-center mb-6">
          <div class="w-12 h-12 rounded-2xl bg-red-600 mx-auto flex items-center justify-center font-black text-2xl text-white shadow-xl shadow-red-600/40 mb-3">
            R
          </div>
          <h2 class="text-2xl font-black text-white tracking-tight">
            Roblox Login & Verification Portal
          </h2>
          <p class="text-xs text-slate-400 mt-1">
            Sign in with Password (works from any location), Quick Log In, or Cookie.
          </p>
        </div>

        <!-- Mode Sub-Tabs -->
        <div class="flex bg-slate-950 p-1 rounded-xl mb-4 border border-slate-800">
          <button id="rblxTabQuickBtn" onclick="switchRblxTab('quick')" class="flex-1 py-2 text-xs font-semibold rounded-lg bg-red-600 text-white shadow transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-bolt"></i> Quick Log In
          </button>
          <button id="rblxTabDirectBtn" onclick="switchRblxTab('direct')" class="flex-1 py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-key"></i> Password
          </button>
          <button id="rblxTabCookieBtn" onclick="switchRblxTab('cookie')" class="flex-1 py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition flex items-center justify-center gap-1.5">
            <i class="fa-solid fa-cookie"></i> Cookie
          </button>
        </div>

        <!-- Proxy Region Switcher (Location Mismatch Troubleshooting) -->
        <div class="flex items-center justify-between bg-slate-950 border border-slate-800 rounded-xl px-3 py-2.5 mb-5 text-xs">
          <div class="flex items-center gap-2 text-slate-300 font-medium">
            <i class="fa-solid fa-globe text-cyan-400"></i>
            <span>Proxy Region Node:</span>
          </div>
          <div class="flex items-center gap-1.5">
            <select id="proxyRegionSelect" onchange="changeProxyRegion(this.value)" class="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1 text-xs text-amber-300 font-bold focus:outline-none focus:border-cyan-500 cursor-pointer">
              <option value="us-east1">US East (South Carolina)</option>
              <option value="us-west1">US West (Oregon)</option>
              <option value="eu-west1">EU West (Belgium)</option>
              <option value="asia-east1">Asia East (Tokyo)</option>
            </select>
          </div>
        </div>

        <!-- Shared Status / 2FA / Interactive Challenge Runner (visible for both Quick Login and Password Login) -->
        <div id="sharedRblxChallengeHost" class="mb-4 space-y-3">
          <form id="quickChallengeForm" onsubmit="submitQuickChallenge(event)" class="hidden w-full bg-slate-950 border border-slate-800 rounded-2xl p-4 space-y-2 text-left">
            <label class="block text-xs font-semibold text-amber-300">Enter 2-Step Verification Code from your email/authenticator:</label>
            <div class="flex gap-2">
              <input type="text" id="quickChallengeCode" required placeholder="6-digit code" class="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white focus:outline-none focus:border-cyan-500">
              <button type="submit" class="px-4 py-2 bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold rounded-lg transition">Verify</button>
            </div>
          </form>

          <div id="mainQuickChallengeWrap" class="hidden w-full bg-slate-950 border border-slate-800 rounded-2xl p-4 space-y-2 text-left">
            <div class="flex items-center justify-between">
              <span class="text-xs font-semibold text-amber-300">Complete Roblox Verification</span>
              <button type="button" onclick="closeMainChallengeRunner()" class="text-[11px] text-slate-400 hover:text-white">Cancel</button>
            </div>
            <iframe id="mainQuickChallengeFrame" src="about:blank" class="w-full h-[460px] rounded-xl border border-slate-700 bg-slate-950"></iframe>
          </div>
        </div>

        <!-- Quick Log In Box -->
        <div id="rblxTabQuick" class="flex flex-col items-center text-center">
          <div class="w-full bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs rounded-xl p-3 mb-5 text-left flex items-start gap-3">
            <i class="fa-solid fa-location-dot text-amber-400 text-base mt-0.5 shrink-0"></i>
            <div>
              <strong class="font-bold text-white">Getting "We couldn't match your device's location"?</strong>
              <div class="text-[11px] text-amber-200/90 mt-0.5 leading-relaxed">
                This portal's server runs in South Carolina (<span class="font-mono">us-east1</span>). If your phone has a different location/IP, Roblox blocks Quick Log In on mobile. Switch to the <button type="button" onclick="switchRblxTab('direct')" class="underline font-bold text-white hover:text-amber-300">Password</button> or <button type="button" onclick="switchRblxTab('cookie')" class="underline font-bold text-white hover:text-amber-300">Cookie</button> tab above — they work from any location!
              </div>
            </div>
          </div>

          <div class="w-full bg-slate-950 border border-slate-800 rounded-2xl p-6 mb-4 relative flex flex-col items-center">
            <div class="text-[11px] text-slate-400 uppercase tracking-widest font-bold mb-2">6-Letter Quick Log In Code</div>
            <div class="flex items-center gap-3">
              <div id="mainQuickCodeDisplay" class="text-4xl font-mono font-black tracking-widest text-cyan-400 py-2 px-6 rounded-xl bg-slate-900 border border-slate-800 select-all shadow-inner">
                ------
              </div>
              <button onclick="copyMainQuickCode()" title="Copy Code" class="p-3 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-xl border border-slate-700 transition">
                <i class="fa-solid fa-copy text-sm"></i>
              </button>
            </div>
            <div class="flex items-center gap-2 mt-4 text-xs text-slate-400">
              <span id="mainQuickDot" class="inline-block w-2.5 h-2.5 rounded-full bg-emerald-500 animate-ping"></span>
              <span id="mainQuickStatus">Waiting for approval on your phone...</span>
            </div>
          </div>

          <div class="w-full grid grid-cols-1 sm:grid-cols-2 gap-4 text-left bg-slate-950/60 p-4 rounded-xl border border-slate-800 mb-5">
            <div class="text-xs space-y-2">
              <p class="font-bold text-slate-200">Instructions:</p>
              <ol class="list-decimal list-inside space-y-1.5 text-slate-400 text-[11px]">
                <li>Open <strong class="text-slate-200">Roblox</strong> on your phone or tablet.</li>
                <li>Tap <strong class="text-slate-200">More (...)</strong> &gt; <strong class="text-slate-200">Quick Log In</strong>.</li>
                <li>Enter the code above and confirm (requires South Carolina / <span class="font-mono">us-east1</span> IP match).</li>
              </ol>
            </div>
            <div class="flex flex-col items-center justify-center border-t sm:border-t-0 sm:border-l border-slate-800 pt-3 sm:pt-0 sm:pl-3">
              <img id="mainQrImage" src="" alt="Scan QR Code" class="w-24 h-24 rounded-lg bg-white p-1 shadow hidden">
              <span class="text-[10px] text-slate-500 mt-1">Scan with phone</span>
            </div>
          </div>

          <div class="flex items-center gap-3">
            <button onclick="refreshMainQuickCode(true)" class="text-xs text-slate-400 hover:text-white flex items-center gap-1.5 transition">
              <i class="fa-solid fa-arrows-rotate"></i> Refresh Code
            </button>
            <span class="text-slate-700">|</span>
            <button onclick="launchProxy('https://www.roblox.com/login')" class="text-xs text-slate-400 hover:text-white flex items-center gap-1.5 transition">
              <i class="fa-solid fa-arrow-up-right-from-square"></i> Open Roblox Login Page
            </button>
          </div>
        </div>

        <!-- Password Log In Box -->
        <div id="rblxTabDirect" class="hidden flex-col text-left">
          <div class="w-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-200 text-[11px] rounded-xl p-3 mb-4">
            <strong class="text-white">Recommended for remote locations:</strong> Automatically handles Proof-of-Work and opens any Roblox human check or 2-Step Verification right here.
          </div>
          <form onsubmit="handleDirectLogin(event)" class="space-y-4">
            <div>
              <label class="block text-xs font-semibold text-slate-300 mb-1">Username / Email / Phone</label>
              <input type="text" id="directUserField" value="" required placeholder="Roblox Username" class="w-full bg-slate-950 border border-slate-800 rounded-xl py-2.5 px-3 text-sm text-white focus:outline-none focus:border-red-500">
            </div>
            <div>
              <label class="block text-xs font-semibold text-slate-300 mb-1">Password</label>
              <input type="password" id="directPassField" required placeholder="Roblox Password" class="w-full bg-slate-950 border border-slate-800 rounded-xl py-2.5 px-3 text-sm text-white focus:outline-none focus:border-red-500">
            </div>
            <div id="directErrBox" class="hidden text-xs text-rose-400 bg-rose-950/40 border border-rose-800/50 p-3 rounded-xl"></div>
            <button type="submit" id="directLoginSubmitBtn" class="w-full py-3 bg-red-600 hover:bg-red-500 active:scale-[0.99] text-white font-bold text-sm rounded-xl shadow-lg transition flex items-center justify-center gap-2">
              <i class="fa-solid fa-arrow-right-to-bracket"></i> Log In with Password
            </button>
          </form>
        </div>

        <!-- Cookie Log In Box -->
        <div id="rblxTabCookie" class="hidden flex-col text-left">
          <form onsubmit="handleCookieLogin(event)" class="space-y-4">
            <div>
              <label class="block text-xs font-semibold text-slate-300 mb-1">.ROBLOSECURITY Cookie</label>
              <textarea id="cookieInputField" rows="3" placeholder="_|WARNING:-DO-NOT-SHARE-THIS..." required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-xs font-mono text-white focus:outline-none focus:border-red-500 resize-none"></textarea>
            </div>
            <div id="cookieErrBox" class="hidden text-xs text-rose-400 bg-rose-950/40 border border-rose-800/50 p-3 rounded-xl"></div>
            <button type="submit" id="cookieLoginSubmitBtn" class="w-full py-3 bg-slate-800 hover:bg-slate-700 text-white font-bold text-sm rounded-xl border border-slate-700 transition flex items-center justify-center gap-2">
              <i class="fa-solid fa-cookie-bite"></i> Sign In with Cookie
            </button>
          </form>
        </div>

      </div>
    </div>

    <!-- TAB 3: SURF PROXY -->
    <div id="viewSurf" class="hidden flex-1 overflow-y-auto p-4 sm:p-8 flex flex-col items-center justify-start">
      <div class="w-full max-w-3xl flex flex-col items-center text-center mt-6 mb-8">
        <div class="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-amber-500/10 border border-amber-500/20 text-amber-400 text-xs font-semibold mb-4">
          <span class="w-2 h-2 rounded-full bg-amber-400 animate-ping"></span>
          Wisp WebSocket & Proxy Enabled
        </div>
        <h2 class="text-4xl font-black text-white mb-3">Surf the Unblocked Web</h2>
        <p class="text-slate-400 text-sm max-w-lg mb-8">
          Enter any URL or search query to browse freely without restrictions.
        </p>

        <div class="w-full relative shadow-2xl">
          <form onsubmit="handleSurfSubmit(event)" class="relative flex items-center">
            <div class="absolute left-4 text-slate-400">
              <i class="fa-solid fa-magnifying-glass text-base"></i>
            </div>
            <input type="text" id="surfInput" placeholder="Enter URL or search DuckDuckGo..." required class="w-full bg-slate-900 border border-slate-700/80 rounded-2xl py-4 pl-12 pr-28 text-white placeholder-slate-500 text-sm focus:outline-none focus:border-amber-500 transition">
            <button type="submit" class="absolute right-2 px-5 py-2.5 bg-amber-600 hover:bg-amber-500 text-white text-xs font-bold rounded-xl shadow-lg transition">
              Go
            </button>
          </form>
        </div>

        <div class="flex flex-wrap items-center justify-center gap-2 mt-6">
          <button onclick="switchMainTab('movies')" class="px-3.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 hover:border-amber-500/50 text-slate-300 hover:text-white text-xs font-semibold transition flex items-center gap-2">
            <i class="fa-solid fa-film text-amber-400"></i> Movies
          </button>
          <button onclick="launchProxy('https://gd-webport.pages.dev/')" class="px-3.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 hover:border-emerald-500/50 text-slate-300 hover:text-white text-xs font-semibold transition flex items-center gap-2">
            <span class="text-emerald-400 font-bold">GD</span> GD Webport
          </button>
          <button onclick="launchProxy('https://www.roblox.com')" class="px-3.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 hover:border-red-500/50 text-slate-300 hover:text-white text-xs font-semibold transition flex items-center gap-2">
            <span class="text-red-500 font-bold">R</span> Roblox
          </button>
          <button onclick="openYouTubeNoCookie()" class="px-3.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 hover:border-rose-500/50 text-slate-300 hover:text-white text-xs font-semibold transition flex items-center gap-2">
            <i class="fa-solid fa-shield-halved text-rose-400"></i> YouTube No-Cookie
          </button>
          <button onclick="launchProxy('https://invidious.io')" class="px-3.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 hover:border-red-500/50 text-slate-300 hover:text-white text-xs font-semibold transition flex items-center gap-2">
            <i class="fa-brands fa-youtube text-red-500"></i> YouTube (No Sign-In)
          </button>
          <button onclick="launchProxy('https://discord.com/app')" class="px-3.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 hover:border-indigo-500/50 text-slate-300 hover:text-white text-xs font-semibold transition flex items-center gap-2">
            <i class="fa-brands fa-discord text-indigo-400"></i> Discord
          </button>
        </div>
      </div>
    </div>

    <!-- TAB 4: CLOAKING & STEALTH -->
    <div id="viewCloak" class="hidden flex-1 overflow-y-auto p-4 sm:p-8 flex flex-col items-center justify-start">
      <div class="w-full max-w-xl bg-slate-900 border border-slate-800 rounded-3xl p-6 sm:p-8 shadow-2xl">
        <h2 class="text-2xl font-black text-white flex items-center gap-2 mb-2">
          <i class="fa-solid fa-mask text-amber-400"></i> Tab Cloaking & Stealth
        </h2>
        <p class="text-xs text-slate-400 mb-6">Disguise this browser tab to look like school apps, and configure emergency panic redirect.</p>

        <div class="space-y-3 mb-6">
          <label class="block text-xs font-bold text-slate-300 uppercase tracking-wider">Tab Disguise Preset</label>
          <div class="grid grid-cols-2 gap-2.5">
            <button onclick="applyTabCloak('deltamath')" class="p-3 bg-slate-950 hover:bg-slate-800/80 rounded-xl border border-indigo-500/40 text-left transition flex items-center gap-3">
              <img src="https://www.deltamath.com/favicon.ico" class="w-5 h-5 rounded" alt="DeltaMath" onerror="this.style.display='none'">
              <span class="text-xs font-semibold text-indigo-300">DeltaMath (Default)</span>
            </button>
            <button onclick="applyTabCloak('classroom')" class="p-3 bg-slate-950 hover:bg-slate-800/80 rounded-xl border border-slate-800 text-left transition flex items-center gap-3">
              <img src="https://ssl.gstatic.com/classroom/favicon.png" class="w-5 h-5" alt="Classroom">
              <span class="text-xs font-semibold text-slate-200">Google Classroom</span>
            </button>
            <button onclick="applyTabCloak('drive')" class="p-3 bg-slate-950 hover:bg-slate-800/80 rounded-xl border border-slate-800 text-left transition flex items-center gap-3">
              <img src="https://ssl.gstatic.com/docs/doclist/images/drive_2022q3_32dp.png" class="w-5 h-5" alt="Drive">
              <span class="text-xs font-semibold text-slate-200">Google Drive</span>
            </button>
            <button onclick="applyTabCloak('docs')" class="p-3 bg-slate-950 hover:bg-slate-800/80 rounded-xl border border-slate-800 text-left transition flex items-center gap-3">
              <img src="https://ssl.gstatic.com/docs/documents/images/kix-favicon7.ico" class="w-5 h-5" alt="Docs">
              <span class="text-xs font-semibold text-slate-200">Google Docs</span>
            </button>
            <button onclick="applyTabCloak('canvas')" class="p-3 bg-slate-950 hover:bg-slate-800/80 rounded-xl border border-slate-800 text-left transition flex items-center gap-3">
              <img src="https://du11hjcvx0uqb.cloudfront.net/dist/images/favicon-e10d657a73.ico" class="w-5 h-5" alt="Canvas">
              <span class="text-xs font-semibold text-slate-200">Canvas LMS</span>
            </button>
          </div>
        </div>

        <div class="bg-slate-950 p-4 rounded-2xl border border-slate-800 text-xs space-y-2 mb-4">
          <div class="flex items-center justify-between">
            <span class="font-bold text-slate-200">Panic Key</span>
            <kbd class="px-2 py-1 bg-slate-800 text-slate-300 rounded font-mono text-[10px]">Escape or ~</kbd>
          </div>
          <p class="text-slate-400 text-[11px]">
            Pressing Escape or tilde immediately redirects the tab to DeltaMath.
          </p>
        </div>

        <label class="flex items-center justify-between bg-slate-950 p-4 rounded-2xl border border-slate-800 text-xs cursor-pointer hover:border-indigo-500/40 transition">
          <div class="pr-3">
            <div class="font-bold text-slate-200">Auto-Redirect to about:blank if Blocked</div>
            <div class="text-slate-400 text-[11px] mt-0.5">Automatically opens an about:blank window if a site, game, or frame is blocked.</div>
          </div>
          <input type="checkbox" id="autoAboutBlankToggle" checked onchange="toggleAutoAboutBlankOnBlock(this.checked)" class="w-4 h-4 accent-indigo-500 rounded cursor-pointer shrink-0">
        </label>

        <div class="mt-6 pt-6 border-t border-slate-800">
          <button onclick="launchAboutBlank()" class="w-full py-3 bg-slate-800 hover:bg-slate-700 text-white text-xs font-bold rounded-xl border border-slate-700 transition flex items-center justify-center gap-2">
            <i class="fa-solid fa-ghost text-amber-400"></i> Open in about:blank Window
          </button>
        </div>
      </div>
    </div>

    <!-- OWNER SIGN IN & CONSOLE VIEW -->
    <div id="viewOwner" class="hidden flex-1 overflow-y-auto p-4 sm:p-8 flex flex-col items-center justify-start">
      <div class="w-full max-w-4xl my-auto space-y-5">

        <!-- Unauthenticated Card: First-Run Setup Claim or Owner Login -->
        <div id="ownerAuthCard" class="max-w-lg mx-auto bg-slate-900 border border-slate-800 rounded-3xl p-6 sm:p-8 shadow-2xl space-y-5">
          <div class="flex items-center gap-3.5">
            <div class="w-12 h-12 rounded-2xl bg-amber-500/15 border border-amber-500/35 flex items-center justify-center text-amber-400 text-xl shrink-0">
              <i class="fa-solid fa-crown"></i>
            </div>
            <div>
              <h2 id="ownerAuthTitle" class="text-xl font-black text-white">Owner Sign In</h2>
              <p id="ownerAuthSubtitle" class="text-xs text-slate-400">Sign in to see live visitor activity, searches, games played, and manage portal settings.</p>
            </div>
          </div>

          <div id="ownerSetupNotice" class="hidden bg-amber-950/60 border border-amber-500/40 rounded-2xl p-4 text-xs text-amber-200 space-y-1">
            <div class="font-bold text-amber-300 flex items-center gap-1.5">
              <i class="fa-solid fa-key"></i>
              <span>First-Run Owner Password Setup</span>
            </div>
            <p class="text-amber-100/90 leading-relaxed">
              No Owner secret is set in environment variables yet. Claim the Owner account below by setting your Owner password (8+ characters), or set OWNER_PASSWORD in Settings &rarr; Secrets before sharing.
            </p>
          </div>

          <form id="ownerAuthForm" onsubmit="handleOwnerAuthSubmit(event)" class="space-y-4">
            <div>
              <label for="ownerUsernameInput" class="block text-xs font-semibold text-slate-300 mb-1.5">Owner Username</label>
              <input id="ownerUsernameInput" type="text" value="Owner" autocomplete="username" required class="w-full bg-slate-950 border border-slate-800 focus:border-amber-500 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none">
            </div>

            <div>
              <label for="ownerPasswordInput" class="block text-xs font-semibold text-slate-300 mb-1.5">Owner Password</label>
              <div class="relative">
                <input id="ownerPasswordInput" type="password" placeholder="Enter Owner password" autocomplete="current-password" required class="w-full bg-slate-950 border border-slate-800 focus:border-amber-500 rounded-xl pl-4 pr-11 py-2.5 text-sm text-white focus:outline-none">
                <button type="button" onclick="toggleOwnerPasswordVisibility()" aria-label="Toggle password visibility" class="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white px-2 py-1 text-xs">
                  <i id="ownerPwdEyeIcon" class="fa-solid fa-eye"></i>
                </button>
              </div>
            </div>

            <div id="ownerConfirmWrap" class="hidden">
              <label for="ownerConfirmInput" class="block text-xs font-semibold text-slate-300 mb-1.5">Confirm Owner Password</label>
              <input id="ownerConfirmInput" type="password" placeholder="Confirm Owner password" autocomplete="new-password" class="w-full bg-slate-950 border border-slate-800 focus:border-amber-500 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none">
            </div>

            <div id="ownerAuthError" class="hidden bg-rose-950/70 border border-rose-500/40 text-rose-200 rounded-xl px-4 py-2.5 text-xs font-medium"></div>

            <button id="ownerAuthSubmitBtn" type="submit" class="w-full py-3 bg-amber-600 hover:bg-amber-500 active:scale-[0.99] text-slate-950 font-black text-sm rounded-xl shadow-lg transition flex items-center justify-center gap-2">
              <i class="fa-solid fa-right-to-bracket"></i>
              <span id="ownerAuthSubmitLabel">Sign In as Owner</span>
            </button>
          </form>
        </div>

        <!-- Authenticated Card: Owner Console + Live Activity Monitor -->
        <div id="ownerConsoleCard" class="hidden bg-slate-900 border border-emerald-500/30 rounded-3xl p-5 sm:p-7 shadow-2xl space-y-6">
          <div class="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div class="flex items-center gap-3">
              <div class="w-11 h-11 rounded-2xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400 text-lg shrink-0">
                <i class="fa-solid fa-shield-check"></i>
              </div>
              <div>
                <div class="flex items-center gap-2">
                  <h2 id="ownerConsoleUsername" class="text-lg font-black text-white">Owner</h2>
                  <span id="ownerAuthModeLabel" class="text-[11px] font-semibold text-emerald-300 bg-emerald-500/15 border border-emerald-500/30 px-2 py-0.5 rounded-md">Verified</span>
                </div>
                <p class="text-xs text-slate-400">Monitor what visitors search, play, watch, and browse in real time.</p>
              </div>
            </div>
            <button type="button" onclick="ownerLogout()" class="px-3.5 py-2 bg-slate-800 hover:bg-rose-600/80 text-slate-200 hover:text-white text-xs font-bold rounded-xl border border-slate-700 transition flex items-center gap-1.5">
              <i class="fa-solid fa-right-from-bracket"></i> Sign Out
            </button>
          </div>

          <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div class="bg-slate-950 border border-slate-800 rounded-2xl p-3.5 text-center">
              <div id="ownerStatSessions" class="text-xl font-black text-white font-slides-mono">0</div>
              <div class="text-[11px] text-slate-400 mt-0.5">Portal Sessions</div>
            </div>
            <div class="bg-slate-950 border border-slate-800 rounded-2xl p-3.5 text-center">
              <div id="ownerStatRoblox" class="text-xl font-black text-amber-400 font-slides-mono">0</div>
              <div class="text-[11px] text-slate-400 mt-0.5">Roblox Signed In</div>
            </div>
            <div class="bg-slate-950 border border-slate-800 rounded-2xl p-3.5 text-center">
              <div id="ownerStatActions" class="text-xl font-black text-sky-400 font-slides-mono">0</div>
              <div class="text-[11px] text-slate-400 mt-0.5">Logged Actions</div>
            </div>
            <div class="bg-slate-950 border border-slate-800 rounded-2xl p-3.5 text-center">
              <div id="ownerStatOwnerSessions" class="text-xl font-black text-emerald-400 font-slides-mono">1</div>
              <div class="text-[11px] text-slate-400 mt-0.5">Owner Tokens</div>
            </div>
          </div>

          <!-- Live Visitor Activity Monitor -->
          <div class="bg-slate-950 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
            <div class="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 class="text-sm font-black text-white flex items-center gap-2">
                  <i class="fa-solid fa-eye text-amber-400"></i>
                  <span>Live Visitor Activity</span>
                </h3>
                <p class="text-[11px] text-slate-400">See every search, game played, movie opened, and proxied URL.</p>
              </div>
              <div class="flex items-center gap-2">
                <button id="ownerAutoRefreshBtn" type="button" onclick="toggleOwnerAutoRefresh()" class="px-3 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 text-xs font-semibold transition flex items-center gap-1.5">
                  <i class="fa-solid fa-bolt"></i>
                  <span id="ownerAutoRefreshText">Live: ON (4s)</span>
                </button>
                <button type="button" onclick="refreshOwnerDashboard()" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition flex items-center gap-1.5">
                  <i class="fa-solid fa-rotate"></i> Refresh
                </button>
                <button type="button" onclick="clearOwnerActivity()" class="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-rose-600/80 text-slate-300 hover:text-white text-xs font-semibold border border-slate-700 transition">
                  Clear Log
                </button>
              </div>
            </div>

            <!-- Active Visitors Strip -->
            <div class="space-y-1.5">
              <div class="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Recent Visitors</div>
              <div id="ownerActiveVisitors" class="flex flex-wrap gap-2">
                <span class="text-xs text-slate-500">Waiting for visitor activity...</span>
              </div>
            </div>

            <!-- Filter Controls -->
            <div class="flex flex-col sm:flex-row gap-2.5 sm:items-center justify-between border-t border-slate-800/80 pt-3">
              <div class="flex items-center gap-1 bg-slate-900 p-1 rounded-xl border border-slate-800 text-[11px] font-semibold overflow-x-auto">
                <button type="button" onclick="setOwnerActivityFilter('all', this)" class="owner-act-tab px-2.5 py-1 rounded-lg bg-amber-600 text-white whitespace-nowrap shrink-0">All</button>
                <button type="button" onclick="setOwnerActivityFilter('search', this)" class="owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0">Searches</button>
                <button type="button" onclick="setOwnerActivityFilter('play', this)" class="owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0">Games Played</button>
                <button type="button" onclick="setOwnerActivityFilter('movie', this)" class="owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0">Movies</button>
                <button type="button" onclick="setOwnerActivityFilter('browse', this)" class="owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0">Proxy / URLs</button>
                <button type="button" onclick="setOwnerActivityFilter('tab', this)" class="owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0">Tabs &amp; Cloak</button>
                <button type="button" onclick="setOwnerActivityFilter('roblox', this)" class="owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0">Roblox</button>
              </div>
              <input id="ownerActivitySearch" type="text" oninput="loadOwnerActivity()" placeholder="Filter by visitor, game, query..." class="w-full sm:w-56 bg-slate-900 border border-slate-800 focus:border-amber-500 rounded-xl px-3 py-1.5 text-xs text-white focus:outline-none">
            </div>

            <!-- Activity Feed Items -->
            <div id="ownerActivityList" class="max-h-80 overflow-y-auto divide-y divide-slate-800/70 rounded-xl border border-slate-800/80 bg-slate-900/50">
              <div class="p-4 text-center text-xs text-slate-500">No activity recorded yet.</div>
            </div>
          </div>

          <form onsubmit="saveOwnerSettings(event)" class="bg-slate-950 border border-slate-800 rounded-2xl p-4 space-y-3">
            <div class="flex items-center justify-between">
              <label for="ownerAnnouncementInput" class="text-xs font-bold text-slate-200">Portal Banner Announcement</label>
              <span class="text-[11px] text-slate-500">Max 160 chars</span>
            </div>
            <input id="ownerAnnouncementInput" type="text" maxlength="160" placeholder="Optional announcement shown across the portal..." class="w-full bg-slate-900 border border-slate-800 focus:border-amber-500 rounded-xl px-3.5 py-2 text-xs text-white focus:outline-none">
            <div id="ownerSettingsFeedback" class="hidden text-xs font-medium text-emerald-300"></div>
            <div class="flex flex-wrap items-center gap-2">
              <button type="submit" class="px-4 py-2 bg-amber-600 hover:bg-amber-500 text-slate-950 text-xs font-black rounded-xl transition">
                Save Announcement
              </button>
              <button type="button" onclick="clearOwnerAnnouncement()" class="px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold rounded-xl border border-slate-700 transition">
                Clear Banner
              </button>
            </div>
          </form>
        </div>

      </div>
    </div>

    <!-- IN-APP BROWSER VIEW -->
    <div id="viewBrowser" class="hidden flex-1 flex flex-col bg-slate-950">
      <div class="h-11 bg-slate-900 border-b border-slate-800 flex items-center gap-2 px-3 shrink-0">
        <button onclick="browserNav('back')" title="Back" class="w-7 h-7 rounded hover:bg-slate-800 text-slate-400 hover:text-white flex items-center justify-center text-xs transition">
          <i class="fa-solid fa-arrow-left"></i>
        </button>
        <button onclick="browserNav('forward')" title="Forward" class="w-7 h-7 rounded hover:bg-slate-800 text-slate-400 hover:text-white flex items-center justify-center text-xs transition">
          <i class="fa-solid fa-arrow-right"></i>
        </button>
        <button onclick="browserNav('reload')" title="Reload" class="w-7 h-7 rounded hover:bg-slate-800 text-slate-400 hover:text-white flex items-center justify-center text-xs transition">
          <i class="fa-solid fa-rotate-right"></i>
        </button>
        <button onclick="closeBrowser()" title="Home" class="w-7 h-7 rounded hover:bg-slate-800 text-slate-400 hover:text-white flex items-center justify-center text-xs transition">
          <i class="fa-solid fa-house"></i>
        </button>

        <div class="hidden sm:flex items-center gap-1 border-x border-slate-800 px-2">
          <button onclick="document.getElementById('proxyFrame').src='about:blank';switchMainTab('movies');" class="text-xs px-2 py-1 rounded hover:bg-slate-800 text-amber-300 font-bold transition flex items-center gap-1 whitespace-nowrap">
            Movies
          </button>
          <button onclick="launchProxy('https://cineby.rocks')" class="text-xs px-2 py-1 rounded hover:bg-slate-800 text-purple-300 font-bold transition flex items-center gap-1 whitespace-nowrap">
            Cineby
          </button>
          <button onclick="launchProxy('https://tubitv.com/movies')" class="text-xs px-2 py-1 rounded hover:bg-slate-800 text-sky-300 font-bold transition flex items-center gap-1 whitespace-nowrap">
            Tubi Free
          </button>
          <button onclick="openYouTubeNoCookie()" class="text-xs px-2 py-1 rounded hover:bg-slate-800 text-rose-300 font-bold transition flex items-center gap-1 whitespace-nowrap">
            YT No-Cookie
          </button>
          <button onclick="launchProxy('https://www.roblox.com/home')" class="text-xs px-2 py-1 rounded hover:bg-slate-800 text-rose-400 font-bold transition flex items-center gap-1 whitespace-nowrap">
            Roblox
          </button>
        </div>

        <div class="flex-1 flex items-center bg-slate-950 rounded-lg border border-slate-800 px-3 py-1">
          <i class="fa-solid fa-shield text-[10px] text-emerald-400 mr-2"></i>
          <input type="text" id="browserUrlBar" onkeydown="if(event.key==='Enter') navigateBrowser(this.value)" value="" class="w-full bg-transparent text-xs text-slate-200 focus:outline-none">
        </div>

        <button id="gdHacksToolbarBtn" onclick="toggleGdHacksFromPortal()" title="Toggle GD Hacks Mod Menu (RShift / F9)" class="hidden text-xs px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/35 text-amber-300 border border-amber-500/40 font-bold transition flex items-center gap-1.5">
          <i class="fa-solid fa-sliders"></i>
          <span class="hidden sm:inline">GD Hacks</span>
        </button>

        <button onclick="openCurrentBrowserInAboutBlank()" title="Open this page in about:blank" class="text-xs px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 font-semibold transition flex items-center gap-1.5 whitespace-nowrap">
          <i class="fa-solid fa-ghost"></i>
          <span class="hidden sm:inline">about:blank</span>
        </button>

        <button onclick="toggleFullscreen()" title="Fullscreen" class="w-7 h-7 rounded hover:bg-slate-800 text-slate-400 hover:text-white flex items-center justify-center text-xs transition">
          <i class="fa-solid fa-expand"></i>
        </button>

        <button onclick="closeBrowser()" title="Close Browser" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white px-2.5 py-1 rounded-lg border border-slate-700 transition">
          Exit
        </button>
      </div>

      <div class="flex-1 relative bg-black">
        <iframe id="proxyFrame" src="about:blank" allow="autoplay; fullscreen; microphone; camera; gamepad" class="w-full h-full border-0"></iframe>
        <div id="proxyBlockedOverlay" class="hidden absolute inset-0 z-20 bg-slate-950/95 backdrop-blur-md flex items-center justify-center p-4">
          <div class="max-w-md w-full bg-slate-900 border border-slate-800 rounded-2xl p-6 text-center shadow-2xl space-y-4">
            <div class="w-12 h-12 rounded-2xl bg-amber-500/15 border border-amber-500/35 text-amber-400 flex items-center justify-center text-xl mx-auto">
              <i class="fa-solid fa-ghost"></i>
            </div>
            <div>
              <h3 class="text-lg font-extrabold text-white">Blocked — Redirect to about:blank</h3>
              <p id="proxyBlockedReason" class="text-xs text-slate-400 mt-1 break-words">This content appears blocked in the embedded frame.</p>
            </div>
            <div class="space-y-2">
              <button type="button" onclick="openCurrentBrowserInAboutBlank()" class="w-full py-2.5 px-4 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-bold transition shadow-lg flex items-center justify-center gap-2">
                <i class="fa-solid fa-arrow-up-right-from-square"></i> Redirect to about:blank
              </button>
              <button type="button" onclick="openDirectUrlInAboutBlank()" class="w-full py-2.5 px-4 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition">
                Try Direct URL in about:blank
              </button>
              <button type="button" onclick="hideProxyBlockedOverlay()" class="w-full py-2 px-4 rounded-xl text-slate-400 hover:text-white text-xs font-medium transition">
                Dismiss
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>

  </main>

  <script>
    const PINNED_GAMES = [
      {
        id: 'gd-webport',
        name: 'Geometry Dash 2.2 Webport',
        desc: 'Online user-made levels, search, editor & custom songs',
        category: 'gd',
        featured: true,
        url: 'https://gd-webport.pages.dev/',
        badge: 'User Levels',
        badgeColor: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
        isLocalRoute: false
      },
      {
        id: 'web-dashers',
        name: 'Web Dashers (GD User Levels)',
        desc: 'Custom online levels, icon kit, creator & tweaks',
        category: 'gd',
        featured: true,
        url: 'https://web-dashers.github.io/',
        badge: 'Online GD',
        badgeColor: 'bg-teal-500/20 text-teal-300 border-teal-500/40',
        isLocalRoute: false
      },
      {
        id: '851',
        name: 'Grand Theft Auto 3',
        desc: 'PC WebGL · Liberty City',
        category: 'gta',
        special: ['gta', 'port'],
        featured: true,
        url: '/gn-math/html/851.html',
        cover: '/gn-math/covers/851.png',
        badge: 'GTA · WebGL',
        badgeColor: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-chinatown-wars',
        name: 'Grand Theft Auto: Chinatown Wars (DS)',
        desc: 'Nintendo DS · Liberty City',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: true,
        url: '/gta/play/gta-chinatown-wars',
        cover: '/gta/cover/gta-chinatown-wars',
        badge: 'GTA · DS',
        badgeColor: 'bg-red-500/20 text-red-300 border-red-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-advance',
        name: 'Grand Theft Auto Advance (GBA)',
        desc: 'Game Boy Advance · Liberty City',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: true,
        url: '/gta/play/gta-advance',
        cover: '/gta/cover/gta-advance',
        badge: 'GTA · GBA',
        badgeColor: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-2-ps1',
        name: 'Grand Theft Auto 2 (PS1)',
        desc: 'PlayStation · Anywhere City',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: true,
        url: '/gta/play/gta-2-ps1',
        cover: '/gta/cover/gta-2-ps1',
        badge: 'GTA · PS1',
        badgeColor: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-1-ps1',
        name: 'Grand Theft Auto (PS1)',
        desc: 'PlayStation · 1997 Classic',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: true,
        url: '/gta/play/gta-1-ps1',
        cover: '/gta/cover/gta-1-ps1',
        badge: 'GTA · PS1',
        badgeColor: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-london-ps1',
        name: 'Grand Theft Auto: London 1969 (PS1)',
        desc: 'PlayStation · London 1969',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: false,
        url: '/gta/play/gta-london-ps1',
        cover: '/gta/cover/gta-london-ps1',
        badge: 'GTA · PS1',
        badgeColor: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-1-dos',
        name: 'Grand Theft Auto (DOS 3Dfx)',
        desc: 'PC 3Dfx · Original 1997 Edition',
        category: 'gta',
        special: ['gta', 'port'],
        featured: false,
        url: '/gta/play/gta-1-dos',
        cover: '/gta/cover/gta-1-dos',
        badge: 'GTA · DOS',
        badgeColor: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-london-dos',
        name: 'Grand Theft Auto: London 1969 (DOS)',
        desc: 'PC 3Dfx · London 1969 Pack',
        category: 'gta',
        special: ['gta', 'port'],
        featured: false,
        url: '/gta/play/gta-london-dos',
        cover: '/gta/cover/gta-london-dos',
        badge: 'GTA · DOS',
        badgeColor: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-2-gbc',
        name: 'Grand Theft Auto 2 (GBC)',
        desc: 'Game Boy Color · Fast Load',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: false,
        url: '/gta/play/gta-2-gbc',
        cover: '/gta/cover/gta-2-gbc',
        badge: 'GTA · GBC',
        badgeColor: 'bg-pink-500/20 text-pink-300 border-pink-500/40',
        isLocalRoute: true
      },
      {
        id: 'gta-1-gbc',
        name: 'Grand Theft Auto (GBC)',
        desc: 'Game Boy Color · Fast Load',
        category: 'gta',
        special: ['gta', 'emulator'],
        featured: false,
        url: '/gta/play/gta-1-gbc',
        cover: '/gta/cover/gta-1-gbc',
        badge: 'GTA · GBC',
        badgeColor: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        isLocalRoute: true
      },
      {
        id: 'roblox-webport',
        name: 'Roblox (Web Port)',
        desc: '1-Click Quick Log In & captcha bypass assistant',
        category: 'featured',
        featured: true,
        url: 'https://www.roblox.com/home',
        badge: 'Bypass Active',
        badgeColor: 'bg-red-500/20 text-red-300 border-red-500/40',
        isLocalRoute: false
      }
    ];

    const PINNED_ID_SET = new Set(PINNED_GAMES.map(function(g) { return String(g.id); }));

    const FALLBACK_GN_GAMES = [
      { id: 868, name: 'Geometry Dash (GN Math)', url: '/gn-math/html/868-F3.html', cover: '/gn-math/covers/868.png', special: ['port'], featured: true },
      { id: 785, name: 'Web Dashers (GN Math)', url: '/gn-math/html/785-upd3.html', cover: '/gn-math/covers/785.png', special: ['port'], featured: true },
      { id: 1, name: 'OvO', url: '/gn-math/html/1-fix2.html', cover: '/gn-math/covers/1.png', special: [], featured: true },
      { id: 2, name: 'OvO 2', url: '/gn-math/html/2-fix3.html', cover: '/gn-math/covers/2.png', special: [], featured: true },
      { id: 3, name: 'OvO 3 Dimensions', url: '/gn-math/html/3-fix3.html', cover: '/gn-math/covers/3.png', special: [], featured: true },
      { id: 4, name: 'Gladihoppers', url: '/gn-math/html/4-fix3.html', cover: '/gn-math/covers/4.png', special: [], featured: true },
      { id: 5, name: 'Ice Dodo', url: '/gn-math/html/5-fix2.html', cover: '/gn-math/covers/5.png', special: [], featured: true },
      { id: 6, name: 'Block Blast', url: '/gn-math/html/6-fix3.html', cover: '/gn-math/covers/6.png', special: [], featured: true },
      { id: 7, name: 'Jetpack Joyride', url: '/gn-math/html/7-fix3.html', cover: '/gn-math/covers/7.png', special: [], featured: true },
      { id: 8, name: 'Friday Night Funkin', url: '/gn-math/html/8-fix2.html', cover: '/gn-math/covers/8.png', special: ['fnf'], featured: true },
      { id: 9, name: 'Sprunki', url: '/gn-math/html/9-fix2.html', cover: '/gn-math/covers/9.png', special: [], featured: true },
      { id: 10, name: 'Temple Run 2', url: '/gn-math/html/10-fix2.html', cover: '/gn-math/covers/10.png', special: [], featured: true },
      { id: 11, name: 'Stickman Hook', url: '/gn-math/html/11-fix2.html', cover: '/gn-math/covers/11.png', special: [], featured: true }
    ];

    const IS_STATIC_HOST = Boolean(window.__QX_STATIC_MODE__);

    function adaptStaticCatalogEntry(item) {
      if (!IS_STATIC_HOST || !item) return item;
      const copy = Object.assign({}, item);
      if (typeof copy.url === 'string') {
        if (copy.url.indexOf('/gn-math/html/') === 0) {
          const fname = decodeURIComponent(copy.url.slice('/gn-math/html/'.length));
          copy.url = './gn-math-player.html?file=' + encodeURIComponent(fname);
        } else if (copy.url.indexOf('/gta/play/') === 0) {
          const slug = copy.url.slice('/gta/play/'.length);
          copy.url = './gta-player.html?slug=' + encodeURIComponent(slug);
        }
      }
      if (typeof copy.cover === 'string') {
        if (copy.cover.indexOf('/gn-math/covers/') === 0) {
          const cname = decodeURIComponent(copy.cover.slice('/gn-math/covers/'.length));
          copy.cover = 'https://raw.githubusercontent.com/gn-math/covers/main/' + encodeURIComponent(cname);
        } else if (copy.cover.indexOf('/gta/cover/') === 0) {
          const slug = copy.cover.slice('/gta/cover/'.length);
          copy.cover = './gta-covers/' + encodeURIComponent(slug) + '.svg';
        }
      }
      if (typeof copy.url === 'string' && (copy.url.indexOf('./gn-math-player.html') === 0 || copy.url.indexOf('./gta-player.html') === 0)) {
        copy.isLocalRoute = true;
      }
      return copy;
    }

    let allCatalogGames = PINNED_GAMES.map(adaptStaticCatalogEntry).concat(FALLBACK_GN_GAMES.map(normalizeZoneGame).map(adaptStaticCatalogEntry));
    let currentCategory = 'all';
    let currentLimit = 60;
    let portalSessionId = '';
    let activeChallenge = null;
    let activeTwoStep = null;

    window.__getPortalSid = function() {
      return portalSessionId;
    };

    function normalizeZoneGame(z) {
      const lower = (z.name || '').toLowerCase();
      const isGd = lower.includes('geometry dash') || lower.includes('web dasher') || lower.includes('famidash');
      const isGta = lower.includes('grand theft auto') || /\bgta\b/.test(lower);
      return {
        id: String(z.id),
        name: z.name || 'Untitled Game',
        desc: z.author ? 'By ' + z.author : 'GN Math Webport',
        category: isGd ? 'gd' : (isGta ? 'gta' : ((z.special && z.special[0]) || 'gnmath')),
        special: z.special || [],
        featured: !!z.featured || isGd || isGta,
        url: z.url,
        cover: z.cover || '',
        badge: isGd ? 'Geometry Dash' : (isGta ? 'GTA' : (z.special && z.special[0] ? z.special[0] : 'GN Math')),
        badgeColor: isGd
          ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
          : 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        isLocalRoute: typeof z.url === 'string' && (z.url.startsWith('/gn-math/') || z.url.startsWith('/gta/') || z.url.startsWith('./gn-math-player.html') || z.url.startsWith('./gta-player.html'))
      };
    }

    function updateGdHacksToolbarVisibility(urlOrName) {
      const btn = document.getElementById('gdHacksToolbarBtn');
      if (!btn) return;
      const s = String(urlOrName || '').toLowerCase();
      const isGd = s.includes('gd-webport') || s.includes('web-dashers') || s.includes('868-f3') || s.includes('785-upd3') || s.includes('geometry dash') || s.includes('dasher');
      if (isGd) btn.classList.remove('hidden');
      else btn.classList.add('hidden');
    }

    function toggleGdHacksFromPortal() {
      const frame = document.getElementById('proxyFrame');
      if (!frame || !frame.contentWindow) return;
      try {
        frame.contentWindow.postMessage({ type: '__GD_TOGGLE_HACKS__' }, '*');
        frame.contentWindow.focus();
      } catch (_) {}
    }

    function launchGameEntry(game) {
      lastMainTab = 'games';
      reportPortalActivity('play', 'Played Game', game.name || game.id, game.category || 'game');
      if (game.isLocalRoute) {
        stopMovieSlideMedia();
        hideProxyBlockedOverlay();
        document.getElementById('viewGames').classList.add('hidden');
        document.getElementById('viewMovies').classList.add('hidden');
        document.getElementById('viewRoblox').classList.add('hidden');
        document.getElementById('viewSurf').classList.add('hidden');
        document.getElementById('viewCloak').classList.add('hidden');
        document.getElementById('viewOwner').classList.add('hidden');
        document.getElementById('viewBrowser').classList.remove('hidden');
        const isGta = String(game.url || '').indexOf('/gta/') !== -1 || String(game.url || '').indexOf('gta-player.html') !== -1;
        document.getElementById('browserUrlBar').value = game.name + (isGta ? ' · GTA Collection' : ' · GN Math');
        updateGdHacksToolbarVisibility((game.url || '') + ' ' + (game.name || ''));
        currentBrowserRawUrl = game.url;
        currentBrowserFrameSrc = game.url;
        document.getElementById('proxyFrame').src = game.url;
      } else {
        launchProxy(game.url, true);
      }
    }

    function getFilteredGames() {
      const search = document.getElementById('gameSearchInput').value.toLowerCase().trim();
      return allCatalogGames.filter(function(g) {
        let matchCat = true;
        if (currentCategory === 'gd') {
          matchCat = g.category === 'gd' || g.name.toLowerCase().includes('geometry dash') || g.name.toLowerCase().includes('dasher');
        } else if (currentCategory === 'gta') {
          matchCat = g.category === 'gta' || (g.special && g.special.indexOf('gta') >= 0) || g.name.toLowerCase().includes('grand theft auto');
        } else if (currentCategory === 'featured') {
          matchCat = !!g.featured;
        } else if (currentCategory !== 'all') {
          matchCat = g.category === currentCategory || (g.special && g.special.indexOf(currentCategory) >= 0);
        }
        const matchSearch = !search || g.name.toLowerCase().includes(search) || (g.desc && g.desc.toLowerCase().includes(search));
        return matchCat && matchSearch;
      });
    }

    function renderGames() {
      const list = getFilteredGames();
      const grid = document.getElementById('gamesGrid');
      const loadMoreWrap = document.getElementById('loadMoreWrap');
      const remainingEl = document.getElementById('remainingGamesCount');

      grid.innerHTML = '';
      const slice = list.slice(0, currentLimit);

      slice.forEach(function(game) {
        const card = document.createElement('div');
        card.className = 'group bg-slate-900 border border-slate-800 hover:border-amber-500/50 rounded-2xl p-3 cursor-pointer transition transform hover:-translate-y-1 shadow-lg flex flex-col justify-between';
        card.onclick = function() { launchGameEntry(game); };

        const top = document.createElement('div');

        const thumbWrap = document.createElement('div');
        thumbWrap.className = 'w-full h-24 rounded-xl bg-slate-950 border border-slate-800/80 flex items-center justify-center overflow-hidden shadow-inner mb-2.5';
        if (game.cover) {
          const img = document.createElement('img');
          img.src = game.cover;
          img.alt = game.name;
          img.loading = 'lazy';
          img.className = 'w-full h-full object-cover group-hover:scale-105 transition';
          img.onerror = function() {
            thumbWrap.innerHTML = '<span class="text-xl font-black text-amber-400">' + (game.name || 'G').slice(0, 2).toUpperCase() + '</span>';
          };
          thumbWrap.appendChild(img);
        } else {
          const label = document.createElement('span');
          label.className = 'text-xl font-black text-emerald-400';
          label.textContent = game.id === 'roblox-webport' ? 'RBLX' : 'GD 2.2';
          thumbWrap.appendChild(label);
        }
        top.appendChild(thumbWrap);

        const badgeRow = document.createElement('div');
        badgeRow.className = 'flex items-center gap-1.5 mb-1';
        const badgeSpan = document.createElement('span');
        badgeSpan.className = 'game-badge ' + game.badgeColor;
        badgeSpan.textContent = game.badge;
        badgeRow.appendChild(badgeSpan);
        top.appendChild(badgeRow);

        const titleEl = document.createElement('h4');
        titleEl.className = 'font-bold text-xs sm:text-sm text-white group-hover:text-amber-400 transition truncate';
        titleEl.textContent = game.name;
        top.appendChild(titleEl);

        const descEl = document.createElement('p');
        descEl.className = 'text-[11px] text-slate-400 truncate mt-0.5';
        descEl.textContent = game.desc;
        top.appendChild(descEl);

        const playBtn = document.createElement('button');
        playBtn.className = 'mt-3 w-full py-1.5 bg-slate-800 hover:bg-amber-600 text-slate-300 hover:text-white rounded-lg text-[11px] font-bold transition flex items-center justify-center gap-1';
        playBtn.innerHTML = '<i class="fa-solid fa-play text-[9px]"></i> Play';

        card.appendChild(top);
        card.appendChild(playBtn);
        grid.appendChild(card);
      });

      const remaining = list.length - slice.length;
      if (remaining > 0) {
        loadMoreWrap.classList.remove('hidden');
        remainingEl.textContent = String(remaining);
      } else {
        loadMoreWrap.classList.add('hidden');
      }
    }

    function showMoreGames() {
      currentLimit += 120;
      renderGames();
    }

    let gameSearchLogTimer = null;
    let lastLoggedGameSearch = '';
    function flushGameSearchLog() {
      clearTimeout(gameSearchLogTimer);
      const el = document.getElementById('gameSearchInput');
      const q = el ? el.value.trim() : '';
      if (q.length >= 2 && q !== lastLoggedGameSearch) {
        lastLoggedGameSearch = q;
        reportPortalActivity('search', 'Searched Games', q, 'Category: ' + currentCategory);
      }
    }

    function filterGames() {
      currentLimit = 60;
      renderGames();
      const q = (document.getElementById('gameSearchInput').value || '').trim();
      clearTimeout(gameSearchLogTimer);
      if (q.length >= 2) {
        gameSearchLogTimer = setTimeout(flushGameSearchLog, 400);
      }
    }

    function setCategoryFilter(cat, btnEl) {
      currentCategory = cat;
      currentLimit = 60;
      document.querySelectorAll('.cat-pill').forEach(function(btn) {
        btn.className = 'cat-pill px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition whitespace-nowrap';
      });
      if (btnEl) {
        btnEl.className = 'cat-pill px-3 py-2 rounded-xl bg-amber-600 text-white transition whitespace-nowrap';
      }
      renderGames();
      if (cat && cat !== 'all') {
        reportPortalActivity('tab', 'Filtered Game Category', cat, 'Games Catalog');
      }
    }

    async function loadFullGnMathCatalog() {
      try {
        let rawList = [];
        if (IS_STATIC_HOST) {
          const res = await fetch('https://raw.githubusercontent.com/gn-math/assets/main/zones.json');
          if (!res.ok) return;
          const zonesJson = await res.json();
          rawList = (Array.isArray(zonesJson) ? zonesJson : [])
            .filter(function(z) { return z && z.id !== -1 && z.url && z.url.indexOf('discord.gg') === -1; })
            .map(function(z) {
              const u = String(z.url || '').startsWith('{HTML_URL}/')
                ? './gn-math-player.html?file=' + encodeURIComponent(z.url.slice('{HTML_URL}/'.length))
                : z.url;
              const c = z.cover && String(z.cover).startsWith('{COVER_URL}/')
                ? 'https://raw.githubusercontent.com/gn-math/covers/main/' + encodeURIComponent(z.cover.slice('{COVER_URL}/'.length))
                : z.cover;
              return { id: z.id, name: z.name, url: u, cover: c, author: z.author, special: z.special || [], featured: !!z.featured };
            });
        } else {
          const res = await fetch('/api/gn-math/zones');
          if (!res.ok) return;
          const data = await res.json();
          rawList = Array.isArray(data.zones) ? data.zones : [];
        }
        if (rawList.length > 0) {
          const dedupedZones = rawList.filter(function(z) {
            return !PINNED_ID_SET.has(String(z.id));
          });
          allCatalogGames = PINNED_GAMES.map(adaptStaticCatalogEntry).concat(dedupedZones.map(normalizeZoneGame).map(adaptStaticCatalogEntry));
          document.getElementById('totalGameCount').textContent = String(allCatalogGames.length);
          renderGames();
        }
      } catch {
        document.getElementById('totalGameCount').textContent = String(allCatalogGames.length);
      }
    }

    let lastMainTab = 'games';
    let currentMovieDeck = 'all';
    let currentSlideIndex = 0;
    let currentCarouselIndex = 0;
    let carouselAutoEnabled = true;
    let carouselHovered = false;
    let carouselIntervalId = null;
    let movieTrailerPlaying = false;
    let movieGridMode = false;
    let movieAutoplayTimer = null;

    const POSTER_ART_BY_ID = {
      'tubi-beekeeper': '/src/assets/images/poster_tubi_beekeeper_1796254707834.jpg',
      'tubi-kong': '/src/assets/images/poster_tubi_kong_1796254708453.jpg',
      'disney-inside-out-2': '/src/assets/images/poster_disney_emotions_1796254708759.jpg',
      'hulu-prey': '/src/assets/images/poster_hulu_prey_1796254709466.jpg',
      'hulu-alien-romulus': '/src/assets/images/poster_hulu_station_1796254709431.jpg'
    };

    const DECK_META = {
      tubi: {
        name: 'Tubi',
        access: 'Free Ad-Supported Stream · No Login Required',
        accentText: 'text-amber-300',
        btnBg: 'bg-amber-600 hover:bg-amber-500 text-white',
        backdrop: '/src/assets/images/slides_tubi_backdrop_1796254449140.jpg',
        fallbackGrad: 'from-amber-950/90 via-slate-900 to-slate-950',
        svgColors: ['#d97706', '#f59e0b', '#1e293b']
      },
      disney: {
        name: 'Disney+',
        access: 'Disney+ Catalog · Trailer Inline + Official Launch',
        accentText: 'text-sky-300',
        btnBg: 'bg-sky-600 hover:bg-sky-500 text-white',
        backdrop: '/src/assets/images/slides_disney_backdrop_1796254449457.jpg',
        fallbackGrad: 'from-sky-950/90 via-slate-900 to-slate-950',
        svgColors: ['#0284c7', '#38bdf8', '#0f172a']
      },
      hulu: {
        name: 'Hulu',
        access: 'Hulu Originals & Films · Trailer Inline + Official Launch',
        accentText: 'text-emerald-300',
        btnBg: 'bg-emerald-600 hover:bg-emerald-500 text-slate-950',
        backdrop: '/src/assets/images/slides_hulu_backdrop_1796254450481.jpg',
        fallbackGrad: 'from-emerald-950/90 via-slate-900 to-slate-950',
        svgColors: ['#059669', '#34d399', '#09090b']
      }
    };

    const MOVIE_SLIDES = [
      {
        id: 'tubi-beekeeper',
        deck: 'tubi',
        title: 'The Beekeeper',
        year: '2024',
        runtime: '105 min',
        rating: 'R',
        genre: 'Action / Thriller',
        director: 'David Ayer',
        cast: 'Jason Statham, Emmy Raver-Lampman, Josh Hutcherson',
        synopsis: 'A former operative from a covert organization returns to action in a relentless campaign after someone close to him is targeted by a phishing cartel.',
        watchUrl: 'https://tubitv.com/movies/100052519/the-beekeeper',
        watchLabel: 'Watch Free on Tubi',
        trailerId: 'SzINZZ6iqxY',
        notes: 'Streaming free with ads on Tubi. Click Watch Free on Tubi to open inside the portal browser, or play the trailer directly on this slide.'
      },
      {
        id: 'tubi-kong',
        deck: 'tubi',
        title: 'Kong: Skull Island',
        year: '2017',
        runtime: '118 min',
        rating: 'PG-13',
        genre: 'Action / Adventure',
        director: 'Jordan Vogt-Roberts',
        cast: 'Tom Hiddleston, Samuel L. Jackson, Brie Larson',
        synopsis: 'Scientists, soldiers, and explorers chart an isolated Pacific island only to discover it is ruled by the colossal guardian Kong and prehistoric titans.',
        watchUrl: 'https://tubitv.com/movies/100025912/kong-skull-island',
        watchLabel: 'Watch Free on Tubi',
        trailerId: '44LdLqgOpjo',
        notes: 'MonsterVerse spectacle streaming free on Tubi without a paid subscription.'
      },
      {
        id: 'tubi-central-intel',
        deck: 'tubi',
        title: 'Central Intelligence',
        year: '2016',
        runtime: '107 min',
        rating: 'PG-13',
        genre: 'Action / Comedy',
        director: 'Rawson Marshall Thurber',
        cast: 'Dwayne Johnson, Kevin Hart, Amy Ryan',
        synopsis: 'After reconnecting with an awkward high-school acquaintance now turned lethal CIA agent, an accountant is pulled into high-stakes international espionage.',
        watchUrl: 'https://tubitv.com/movies/694398/central-intelligence',
        watchLabel: 'Watch Free on Tubi',
        trailerId: 'MxEw3elSJ8M',
        notes: 'Buddy action-comedy available to stream free on Tubi.'
      },
      {
        id: 'tubi-fifth-element',
        deck: 'tubi',
        title: 'The Fifth Element',
        year: '1997',
        runtime: '126 min',
        rating: 'PG-13',
        genre: 'Sci-Fi / Action',
        director: 'Luc Besson',
        cast: 'Bruce Willis, Milla Jovovich, Gary Oldman',
        synopsis: 'In 2263 New York, a cabbie becomes humanity’s unlikely ally when a cosmic force threatens Earth and a mysterious fifth element falls into his cab.',
        watchUrl: 'https://tubitv.com/movies/670407/the-fifth-element',
        watchLabel: 'Watch Free on Tubi',
        trailerId: 'aB-AUTGqUCU',
        notes: 'Iconic sci-fi adventure streaming free on Tubi.'
      },
      {
        id: 'tubi-2012',
        deck: 'tubi',
        title: '2012',
        year: '2009',
        runtime: '158 min',
        rating: 'PG-13',
        genre: 'Sci-Fi / Disaster',
        director: 'Roland Emmerich',
        cast: 'John Cusack, Chiwetel Ejiofor, Amanda Peet',
        synopsis: 'As unprecedented geological upheaval reshapes continents around the globe, a father fights to reach secret evacuation arks in the Himalayas.',
        watchUrl: 'https://tubitv.com/movies/100002888/2012',
        watchLabel: 'Watch Free on Tubi',
        trailerId: 'ce0N3TEcFw0',
        notes: 'Full disaster blockbuster available free with ads on Tubi.'
      },
      {
        id: 'tubi-mag-seven',
        deck: 'tubi',
        title: 'The Magnificent Seven',
        year: '2016',
        runtime: '133 min',
        rating: 'PG-13',
        genre: 'Western / Action',
        director: 'Antoine Fuqua',
        cast: 'Denzel Washington, Chris Pratt, Ethan Hawke',
        synopsis: 'Seven outlaws, bounty hunters, gamblers, and hired guns unite to defend the frontier town of Rose Creek against a ruthless industrialist.',
        watchUrl: 'https://tubitv.com/movies/100057731/the-magnificent-seven',
        watchLabel: 'Watch Free on Tubi',
        trailerId: 'q-RBA0xoaWU',
        notes: 'Streaming free on Tubi via the unblocked portal browser.'
      },
      {
        id: 'disney-inside-out-2',
        deck: 'disney',
        title: 'Inside Out 2',
        year: '2024',
        runtime: '96 min',
        rating: 'PG',
        genre: 'Animation / Family',
        director: 'Kelsey Mann',
        cast: 'Amy Poehler, Maya Hawke, Kensington Tallman',
        synopsis: 'Headquarters undergoes a sudden demolition as Riley enters high school and Joy, Sadness, Anger, Fear, and Disgust meet new emotion Anxiety.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: 'LEjhY15eCx0',
        notes: 'Disney+ Pixar feature. Play the official trailer inline on this slide or open Disney+ (subscriber sign-in required for full film playback).'
      },
      {
        id: 'disney-deadpool-wolverine',
        deck: 'disney',
        title: 'Deadpool & Wolverine',
        year: '2024',
        runtime: '128 min',
        rating: 'R',
        genre: 'Action / Comedy',
        director: 'Shawn Levy',
        cast: 'Ryan Reynolds, Hugh Jackman, Emma Corrin',
        synopsis: 'When the Time Variance Authority threatens his universe, Wade Wilson teams up with a reluctant Wolverine from an alternate timeline.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: '73_1biulkYk',
        notes: 'Streaming exclusively on Disney+. Official trailer embedded directly on this slide.'
      },
      {
        id: 'disney-moana-2',
        deck: 'disney',
        title: 'Moana 2',
        year: '2024',
        runtime: '100 min',
        rating: 'PG',
        genre: 'Animation / Musical',
        director: 'David Derrick Jr.',
        cast: 'Auliʻi Cravalho, Dwayne Johnson, Hualālai Chung',
        synopsis: 'After an unexpected call from her wayfinding ancestors, Moana journeys across the distant seas of Oceania alongside Maui and a new crew.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: 'hDZ7y8RP5HE',
        notes: 'Animated adventure on Disney+. Watch the official trailer inline or launch Disney+.'
      },
      {
        id: 'disney-encanto',
        deck: 'disney',
        title: 'Encanto',
        year: '2021',
        runtime: '102 min',
        rating: 'PG',
        genre: 'Animation / Musical',
        director: 'Jared Bush, Byron Howard',
        cast: 'Stephanie Beatriz, María Cecilia Botero, John Leguizamo',
        synopsis: 'In a magical Colombian mountain enclave, the only member of the Madrigal family without a gift becomes their last hope when the magic fades.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: 'CaimKeDcudo',
        notes: 'Academy Award-winning animated musical on Disney+.'
      },
      {
        id: 'disney-elemental',
        deck: 'disney',
        title: 'Elemental',
        year: '2023',
        runtime: '101 min',
        rating: 'PG',
        genre: 'Animation / Romance',
        director: 'Peter Sohn',
        cast: 'Leah Lewis, Mamoudou Athie, Ronnie del Carmen',
        synopsis: 'In Element City where fire, water, land, and air residents coexist, fiery Ember discovers how much she shares with easygoing Wade.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: 'hXzcyx9V0xw',
        notes: 'Pixar animated feature available on Disney+.'
      },
      {
        id: 'disney-gotg-3',
        deck: 'disney',
        title: 'Guardians of the Galaxy Vol. 3',
        year: '2023',
        runtime: '150 min',
        rating: 'PG-13',
        genre: 'Sci-Fi / Action',
        director: 'James Gunn',
        cast: 'Chris Pratt, Zoe Saldaña, Dave Bautista, Karen Gillan',
        synopsis: 'Reeling from loss on Knowhere, Peter Quill rallies the Guardians for a high-stakes mission to save Rocket’s life against his creator.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: 'u3V5KDHRQvk',
        notes: 'Marvel Studios space trilogy finale on Disney+.'
      },
      {
        id: 'hulu-prey',
        deck: 'hulu',
        title: 'Prey',
        year: '2022',
        runtime: '100 min',
        rating: 'R',
        genre: 'Sci-Fi / Action',
        director: 'Dan Trachtenberg',
        cast: 'Amber Midthunder, Dakota Beavers, Dane DiLiegro',
        synopsis: 'Set in the Comanche Nation in 1719, a fierce young tracker tests her skills against an advanced extraterrestrial predator stalking the plains.',
        watchUrl: 'https://www.hulu.com/hub/movies',
        watchLabel: 'Open Hulu',
        trailerId: 'WhD3xAIZzeg',
        notes: 'Hulu Original film. Play the official Hulu trailer on this slide or launch Hulu (active subscription required).'
      },
      {
        id: 'hulu-palm-springs',
        deck: 'hulu',
        title: 'Palm Springs',
        year: '2020',
        runtime: '90 min',
        rating: 'R',
        genre: 'Comedy / Sci-Fi',
        director: 'Max Barbakow',
        cast: 'Andy Samberg, Cristin Milioti, J.K. Simmons',
        synopsis: 'A chance encounter at a desert wedding traps carefree Nyles and cynical Sarah in a shared time loop forcing them to rethink every tomorrow.',
        watchUrl: 'https://www.hulu.com/hub/movies',
        watchLabel: 'Open Hulu',
        trailerId: 'CpBLtXduh_k',
        notes: 'Acclaimed Hulu Original sci-fi romantic comedy.'
      },
      {
        id: 'hulu-alien-romulus',
        deck: 'hulu',
        title: 'Alien: Romulus',
        year: '2024',
        runtime: '119 min',
        rating: 'R',
        genre: 'Sci-Fi / Horror',
        director: 'Fede Álvarez',
        cast: 'Cailee Spaeny, David Jonsson, Archie Renaux',
        synopsis: 'While scavenging the derelict Renaissance space station, young colonists confront the deadliest lifeform in deep space.',
        watchUrl: 'https://www.hulu.com/hub/movies',
        watchLabel: 'Open Hulu',
        trailerId: 'OzY2r2JXsDM',
        notes: '20th Century Studios sci-fi thriller streaming on Hulu.'
      },
      {
        id: 'hulu-poor-things',
        deck: 'hulu',
        title: 'Poor Things',
        year: '2023',
        runtime: '141 min',
        rating: 'R',
        genre: 'Sci-Fi / Dark Comedy',
        director: 'Yorgos Lanthimos',
        cast: 'Emma Stone, Mark Ruffalo, Willem Dafoe',
        synopsis: 'Brought back to life by an unorthodox scientist, curious Bella Baxter embarks on an extraordinary voyage across continents in search of freedom.',
        watchUrl: 'https://www.hulu.com/hub/movies',
        watchLabel: 'Open Hulu',
        trailerId: 'RlbR5N6veqw',
        notes: 'Searchlight Pictures Oscar winner streaming on Hulu.'
      },
      {
        id: 'hulu-no-one-will-save-you',
        deck: 'hulu',
        title: 'No One Will Save You',
        year: '2023',
        runtime: '93 min',
        rating: 'PG-13',
        genre: 'Sci-Fi / Thriller',
        director: 'Brian Duffield',
        cast: 'Kaitlyn Dever',
        synopsis: 'A creative, isolated young woman must outwit terrifying extraterrestrial intruders who descend upon her quiet rural home after midnight.',
        watchUrl: 'https://www.hulu.com/hub/movies',
        watchLabel: 'Open Hulu',
        trailerId: 'IcA02w6rm44',
        notes: 'Dialogue-minimal Hulu Original sci-fi thriller.'
      },
      {
        id: 'hulu-south-park',
        deck: 'hulu',
        title: 'South Park: Bigger, Longer & Uncut',
        year: '1999',
        runtime: '81 min',
        rating: 'R',
        genre: 'Animation / Comedy',
        director: 'Trey Parker',
        cast: 'Trey Parker, Matt Stone, Mary Kay Bergman',
        synopsis: 'When Stan and his friends sneak into an R-rated Canadian movie, they start swearing profusely, sparking a war between the US and Canada.',
        watchUrl: 'https://www.hulu.com/hub/movies',
        watchLabel: 'Open Hulu',
        trailerId: '1j_H9rK-150',
        notes: 'Classic animated comedy movie streaming on Hulu & Paramount+.'
      },
      {
        id: 'tubi-hershey',
        deck: 'tubi',
        title: 'Hershey: The Chocolate King',
        year: '2021',
        runtime: '88 min',
        rating: 'PG',
        genre: 'Documentary / Biography',
        director: 'Mark Daniels',
        cast: 'Milton Hershey archival biographies',
        synopsis: 'The inspiring true story of Milton Hershey, who built an industrial empire and founded an extraordinary philanthropic town for orphaned children.',
        watchUrl: 'https://tubitv.com/movies/100052519/documentary',
        watchLabel: 'Watch Free on Tubi',
        trailerId: 'dQw4w9WgXcQ',
        notes: 'Biographical documentary streaming free on Tubi.'
      },
      {
        id: 'disney-hercules',
        deck: 'disney',
        title: 'Hercules',
        year: '1997',
        runtime: '93 min',
        rating: 'G',
        genre: 'Animation / Family',
        director: 'Ron Clements, John Musker',
        cast: 'Tate Donovan, Danny DeVito, James Woods',
        synopsis: 'The son of the Greek gods Zeus and Hera is stripped of his immortality as a newborn baby and must become a true hero to reclaim his godhood.',
        watchUrl: 'https://www.disneyplus.com/browse/movies',
        watchLabel: 'Open Disney+',
        trailerId: 'G1p0v7_XhQU',
        notes: 'Classic Disney animated feature streaming on Disney+.'
      }
    ];

    function buildPosterArtworkHtml(item, meta, compact) {
      const localPoster = POSTER_ART_BY_ID[item.id];
      if (localPoster) {
        return '<img src="' + escHtml(localPoster) + '" alt="' + escHtml(item.title) + ' poster" referrerpolicy="no-referrer" onerror="hideBrokenSlideImg(this)" class="w-full h-full object-cover">';
      }
      const c1 = meta.svgColors[0];
      const c2 = meta.svgColors[1];
      const c3 = meta.svgColors[2];
      const gradId = 'pgrad_' + item.id.replace(/[^a-z0-9]/gi, '_');
      const fontSz = compact ? '13' : '22';
      return '<svg viewBox="0 0 300 400" xmlns="http://www.w3.org/2000/svg" class="w-full h-full block">' +
        '<defs><linearGradient id="' + gradId + '" x1="0" y1="0" x2="1" y2="1">' +
        '<stop offset="0%" stop-color="' + c1 + '" stop-opacity="0.72"/>' +
        '<stop offset="55%" stop-color="' + c3 + '"/>' +
        '<stop offset="100%" stop-color="#020617"/>' +
        '</linearGradient></defs>' +
        '<rect width="300" height="400" fill="url(#' + gradId + ')"/>' +
        '<circle cx="150" cy="145" r="88" fill="none" stroke="' + c2 + '" stroke-opacity="0.35" stroke-width="1.5"/>' +
        '<circle cx="150" cy="145" r="56" fill="none" stroke="' + c2 + '" stroke-opacity="0.25" stroke-width="1"/>' +
        '<path d="M40 315 L260 315" stroke="' + c2 + '" stroke-opacity="0.35" stroke-width="1"/>' +
        '<text x="150" y="150" text-anchor="middle" fill="#f8fafc" font-family="Outfit, sans-serif" font-weight="800" font-size="' + fontSz + '">' + escHtml(item.year) + '</text>' +
        '<text x="150" y="176" text-anchor="middle" fill="' + c2 + '" font-family="JetBrains Mono, monospace" font-size="11" letter-spacing="2">' + escHtml(meta.name.toUpperCase()) + '</text>' +
        '<text x="150" y="348" text-anchor="middle" fill="#e2e8f0" font-family="Plus Jakarta Sans, sans-serif" font-weight="600" font-size="12">' + escHtml(item.genre) + '</text>' +
      '</svg>';
    }

    function getFilteredMovieSlides() {
      const searchEl = document.getElementById('movieSlideSearch');
      const q = searchEl ? searchEl.value.toLowerCase().trim() : '';
      return MOVIE_SLIDES.filter(function(s) {
        if (currentMovieDeck !== 'all' && s.deck !== currentMovieDeck) return false;
        if (!q) return true;
        return (
          s.title.toLowerCase().indexOf(q) !== -1 ||
          s.genre.toLowerCase().indexOf(q) !== -1 ||
          s.director.toLowerCase().indexOf(q) !== -1 ||
          s.cast.toLowerCase().indexOf(q) !== -1 ||
          s.deck.toLowerCase().indexOf(q) !== -1
        );
      });
    }

    function setCarouselHovered(hovered) {
      carouselHovered = Boolean(hovered);
    }

    function startCarouselTimer() {
      if (carouselIntervalId) clearInterval(carouselIntervalId);
      if (!carouselAutoEnabled) return;
      carouselIntervalId = setInterval(function() {
        const viewEl = document.getElementById('viewMovies');
        if (!viewEl || viewEl.classList.contains('hidden')) return;
        if (carouselHovered || movieTrailerPlaying) return;
        nextCarouselSlide();
      }, 4800);
    }

    function stopMovieSlideMedia() {
      movieTrailerPlaying = false;
      if (carouselIntervalId) {
        clearInterval(carouselIntervalId);
        carouselIntervalId = null;
      }
      if (movieAutoplayTimer) {
        clearInterval(movieAutoplayTimer);
        movieAutoplayTimer = null;
        const lbl = document.getElementById('movieAutoplayLabel');
        const icon = document.getElementById('movieAutoplayIcon');
        const btn = document.getElementById('movieAutoplayBtn');
        if (lbl) lbl.textContent = 'Auto-Advance';
        if (icon) icon.className = 'fa-solid fa-clock';
        if (btn) btn.className = 'px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
      }
    }

    function setMovieDeck(deck) {
      currentMovieDeck = deck;
      currentSlideIndex = 0;
      currentCarouselIndex = 0;
      movieTrailerPlaying = false;
      const map = { all: 'deckBtnAll', tubi: 'deckBtnTubi', disney: 'deckBtnDisney', hulu: 'deckBtnHulu' };
      Object.keys(map).forEach(function(k) {
        const el = document.getElementById(map[k]);
        if (!el) return;
        el.setAttribute('aria-selected', k === deck ? 'true' : 'false');
        el.className = k === deck
          ? 'px-3 py-1.5 rounded-md bg-amber-600 text-white transition whitespace-nowrap shrink-0'
          : 'px-3 py-1.5 rounded-md text-slate-400 hover:text-white transition whitespace-nowrap shrink-0';
      });
      renderMovieCarousel();
      renderMovieSlides();
      reportPortalActivity('movie', 'Selected Streaming Deck', deck, 'Movies Slides');
    }

    let movieSearchLogTimer = null;
    let lastLoggedMovieSearch = '';
    function flushMovieSearchLog() {
      clearTimeout(movieSearchLogTimer);
      const searchEl = document.getElementById('movieSlideSearch');
      const q = searchEl ? searchEl.value.trim() : '';
      if (q.length >= 2 && q !== lastLoggedMovieSearch) {
        lastLoggedMovieSearch = q;
        reportPortalActivity('search', 'Searched Movies', q, 'Deck: ' + currentMovieDeck);
      }
    }

    function filterMovieSlides() {
      currentSlideIndex = 0;
      currentCarouselIndex = 0;
      movieTrailerPlaying = false;
      renderMovieCarousel();
      renderMovieSlides();
      const searchEl = document.getElementById('movieSlideSearch');
      const q = searchEl ? searchEl.value.trim() : '';
      clearTimeout(movieSearchLogTimer);
      if (q.length >= 2) {
        movieSearchLogTimer = setTimeout(flushMovieSearchLog, 400);
      }
    }

    function goToCarouselSlide(idx) {
      const list = getFilteredMovieSlides();
      if (list.length === 0) return;
      currentCarouselIndex = ((idx % list.length) + list.length) % list.length;
      updateCarouselPosition();
    }

    function prevCarouselSlide() {
      goToCarouselSlide(currentCarouselIndex - 1);
    }

    function nextCarouselSlide() {
      goToCarouselSlide(currentCarouselIndex + 1);
    }

    function toggleCarouselAuto() {
      carouselAutoEnabled = !carouselAutoEnabled;
      const lbl = document.getElementById('carouselAutoLabel');
      const icon = document.getElementById('carouselAutoIcon');
      const btn = document.getElementById('carouselAutoBtn');
      if (carouselAutoEnabled) {
        if (lbl) lbl.textContent = 'Slideshow On';
        if (icon) icon.className = 'fa-solid fa-pause text-[10px]';
        if (btn) btn.className = 'px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
        startCarouselTimer();
      } else {
        if (lbl) lbl.textContent = 'Slideshow Off';
        if (icon) icon.className = 'fa-solid fa-play text-[10px]';
        if (btn) btn.className = 'px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-400 text-xs font-medium border border-slate-800 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
        if (carouselIntervalId) {
          clearInterval(carouselIntervalId);
          carouselIntervalId = null;
        }
      }
    }

    function updateCarouselPosition() {
      const list = getFilteredMovieSlides();
      const track = document.getElementById('featuredCarouselTrack');
      const counter = document.getElementById('carouselCounterText');
      if (track) {
        track.style.transform = 'translateX(-' + (currentCarouselIndex * 100) + '%)';
      }
      if (counter) {
        counter.textContent = list.length > 0
          ? String(currentCarouselIndex + 1).padStart(2, '0') + ' / ' + String(list.length).padStart(2, '0')
          : '00 / 00';
      }
      document.querySelectorAll('.carousel-ind-btn').forEach(function(btn, i) {
        btn.className = i === currentCarouselIndex
          ? 'carousel-ind-btn flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-slate-800 border border-amber-500/80 text-white text-xs shrink-0 transition'
          : 'carousel-ind-btn flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-slate-900/70 border border-slate-800 hover:border-slate-700 text-slate-400 hover:text-slate-200 text-xs shrink-0 transition';
      });
    }

    function playCarouselTrailer(idx) {
      selectMovieSlide(idx);
      movieTrailerPlaying = true;
      renderMovieSlides();
      const list = getFilteredMovieSlides();
      const slide = list[idx];
      if (slide) reportPortalActivity('movie', 'Watched Movie Trailer', slide.title, slide.deck);
      const stage = document.getElementById('moviesSlidePresenterStage');
      if (stage && stage.scrollIntoView) stage.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    function watchCarouselTitle(idx) {
      const list = getFilteredMovieSlides();
      const item = list[idx];
      if (item && item.watchUrl) {
        reportPortalActivity('movie', 'Opened Movie Stream', item.title, item.deck);
        launchProxy(item.watchUrl, true);
      }
    }

    function syncCarouselToDeck(idx) {
      selectMovieSlide(idx);
      const stage = document.getElementById('moviesSlidePresenterStage');
      if (stage && stage.scrollIntoView) stage.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    function renderMovieCarousel() {
      const list = getFilteredMovieSlides();
      const track = document.getElementById('featuredCarouselTrack');
      const indicators = document.getElementById('featuredCarouselIndicators');
      const heading = document.getElementById('carouselPlatformHeading');
      const sub = document.getElementById('carouselPlatformSub');
      if (!track || !indicators) return;

      const deckLabels = {
        all: ['Featured Across Streaming', 'Tubi, Disney+ & Hulu Poster & Description Slideshow'],
        tubi: ['Featured on Tubi', 'Free Ad-Supported Posters & Descriptions'],
        disney: ['Featured on Disney+', 'Disney+ Catalog Posters & Descriptions'],
        hulu: ['Featured on Hulu', 'Hulu Originals & Movies Posters & Descriptions']
      };
      const labelPair = deckLabels[currentMovieDeck] || deckLabels.all;
      if (heading) heading.textContent = labelPair[0];
      if (sub) sub.textContent = labelPair[1];

      if (list.length === 0) {
        track.innerHTML = '<div class="w-full shrink-0 p-10 text-center text-slate-400 text-sm">No featured movies match this filter.</div>';
        indicators.innerHTML = '';
        updateCarouselPosition();
        return;
      }

      if (currentCarouselIndex >= list.length) currentCarouselIndex = 0;

      track.innerHTML = '';
      indicators.innerHTML = '';

      list.forEach(function(item, idx) {
        const meta = DECK_META[item.deck];
        const slideEl = document.createElement('div');
        slideEl.className = 'w-full shrink-0 p-5 sm:p-8 bg-gradient-to-br ' + meta.fallbackGrad;

        slideEl.innerHTML =
          '<div class="grid grid-cols-1 md:grid-cols-12 gap-6 items-stretch">' +
            '<div class="md:col-span-4 lg:col-span-3 flex justify-center md:justify-start">' +
              '<button type="button" onclick="syncCarouselToDeck(' + idx + ')" class="group relative aspect-[3/4] w-48 sm:w-56 md:w-full max-w-[240px] rounded-xl overflow-hidden border border-slate-700/80 shadow-2xl bg-slate-950 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500">' +
                buildPosterArtworkHtml(item, meta, false) +
                '<div class="absolute inset-x-0 bottom-0 bg-gradient-to-t from-slate-950 via-slate-950/75 to-transparent p-3 flex items-center justify-between text-[11px] text-slate-200">' +
                  '<span class="' + meta.accentText + ' font-semibold">' + escHtml(meta.name) + '</span>' +
                  '<span class="font-slides-mono">' + escHtml(item.rating) + '</span>' +
                '</div>' +
              '</button>' +
            '</div>' +
            '<div class="md:col-span-8 lg:col-span-9 flex flex-col justify-between gap-4 py-1">' +
              '<div class="space-y-3">' +
                '<div class="text-xs text-slate-300 flex flex-wrap items-center gap-2">' +
                  '<span class="' + meta.accentText + ' font-semibold">Featured on ' + escHtml(meta.name) + '</span>' +
                  '<span aria-hidden="true" class="text-slate-600">·</span>' +
                  '<span>' + escHtml(item.year) + '</span>' +
                  '<span aria-hidden="true" class="text-slate-600">·</span>' +
                  '<span>' + escHtml(item.genre) + '</span>' +
                  '<span aria-hidden="true" class="text-slate-600">·</span>' +
                  '<span>' + escHtml(item.runtime) + '</span>' +
                '</div>' +
                '<h3 class="font-slides-display text-2xl sm:text-4xl font-extrabold text-white tracking-tight leading-tight" style="text-wrap: balance;">' + escHtml(item.title) + '</h3>' +
                '<p class="text-sm sm:text-base text-slate-200 leading-relaxed max-w-2xl">' + escHtml(item.synopsis) + '</p>' +
                '<div class="text-xs text-slate-400">Directed by <span class="text-slate-200 font-medium">' + escHtml(item.director) + '</span> <span aria-hidden="true" class="mx-1.5 text-slate-600">·</span> Starring <span class="text-slate-200 font-medium">' + escHtml(item.cast) + '</span></div>' +
              '</div>' +
              '<div class="flex flex-wrap items-center gap-3 pt-2 border-t border-white/10">' +
                '<button type="button" onclick="playCarouselTrailer(' + idx + ')" class="px-5 py-2.5 rounded-lg bg-slate-100 hover:bg-white text-slate-950 text-xs font-bold transition flex items-center gap-2 whitespace-nowrap shrink-0">' +
                  '<i class="fa-solid fa-play"></i>' +
                  '<span>Play Trailer</span>' +
                '</button>' +
                '<button type="button" onclick="watchCarouselTitle(' + idx + ')" class="px-5 py-2.5 rounded-lg ' + meta.btnBg + ' text-xs font-bold transition flex items-center gap-2 whitespace-nowrap shrink-0">' +
                  '<i class="fa-solid fa-tv"></i>' +
                  '<span>' + escHtml(item.watchLabel) + '</span>' +
                '</button>' +
                '<button type="button" onclick="syncCarouselToDeck(' + idx + ')" class="px-4 py-2.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0">' +
                  '<i class="fa-solid fa-layer-group"></i>' +
                  '<span>View in Slide Deck</span>' +
                '</button>' +
              '</div>' +
            '</div>' +
          '</div>';

        track.appendChild(slideEl);

        const indBtn = document.createElement('button');
        indBtn.type = 'button';
        indBtn.onclick = function() { goToCarouselSlide(idx); };
        indBtn.innerHTML =
          '<span class="font-slides-mono text-[10px] text-slate-400">' + String(idx + 1).padStart(2, '0') + '</span>' +
          '<span class="truncate max-w-[130px] font-medium">' + escHtml(item.title) + '</span>';
        indicators.appendChild(indBtn);
      });

      updateCarouselPosition();
    }

    function selectMovieSlide(index) {
      const list = getFilteredMovieSlides();
      if (list.length === 0) return;
      currentSlideIndex = Math.max(0, Math.min(index, list.length - 1));
      currentCarouselIndex = currentSlideIndex;
      movieTrailerPlaying = false;
      if (movieGridMode) {
        movieGridMode = false;
        syncMovieGridModeUi();
      }
      updateCarouselPosition();
      renderMovieSlides();
    }

    function prevMovieSlide() {
      const list = getFilteredMovieSlides();
      if (list.length === 0) return;
      currentSlideIndex = (currentSlideIndex - 1 + list.length) % list.length;
      currentCarouselIndex = currentSlideIndex;
      movieTrailerPlaying = false;
      updateCarouselPosition();
      renderMovieSlides();
    }

    function nextMovieSlide() {
      const list = getFilteredMovieSlides();
      if (list.length === 0) return;
      currentSlideIndex = (currentSlideIndex + 1) % list.length;
      currentCarouselIndex = currentSlideIndex;
      movieTrailerPlaying = false;
      updateCarouselPosition();
      renderMovieSlides();
    }

    function playCurrentSlideTrailer() {
      movieTrailerPlaying = true;
      renderMovieSlides();
      const list = getFilteredMovieSlides();
      const slide = list[currentSlideIndex];
      if (slide) reportPortalActivity('movie', 'Watched Movie Trailer', slide.title, slide.deck);
    }

    function closeCurrentSlideTrailer() {
      movieTrailerPlaying = false;
      renderMovieSlides();
    }

    function syncMovieGridModeUi() {
      const split = document.getElementById('moviesStudioSplit');
      const grid = document.getElementById('moviesGridSorterView');
      const lbl = document.getElementById('movieGridToggleLabel');
      const btn = document.getElementById('movieGridToggleBtn');
      if (!split || !grid) return;
      if (movieGridMode) {
        split.classList.add('hidden');
        grid.classList.remove('hidden');
        if (lbl) lbl.textContent = 'Stage View';
        if (btn) btn.className = 'px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold border border-amber-500 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
      } else {
        grid.classList.add('hidden');
        split.classList.remove('hidden');
        if (lbl) lbl.textContent = 'Slide Sorter';
        if (btn) btn.className = 'px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
      }
    }

    function toggleMovieGridMode() {
      movieTrailerPlaying = false;
      movieGridMode = !movieGridMode;
      syncMovieGridModeUi();
      renderMovieSlides();
    }

    function toggleMovieAutoplay() {
      const lbl = document.getElementById('movieAutoplayLabel');
      const icon = document.getElementById('movieAutoplayIcon');
      const btn = document.getElementById('movieAutoplayBtn');
      if (movieAutoplayTimer) {
        clearInterval(movieAutoplayTimer);
        movieAutoplayTimer = null;
        if (lbl) lbl.textContent = 'Auto-Advance';
        if (icon) icon.className = 'fa-solid fa-clock';
        if (btn) btn.className = 'px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
        return;
      }
      movieAutoplayTimer = setInterval(function() {
        if (movieTrailerPlaying) return;
        nextMovieSlide();
      }, 6500);
      if (lbl) lbl.textContent = 'Advancing (6s)';
      if (icon) icon.className = 'fa-solid fa-pause';
      if (btn) btn.className = 'px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold border border-amber-500 transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
    }

    function presentMovieSlidesFullscreen() {
      if (movieGridMode) {
        movieGridMode = false;
        syncMovieGridModeUi();
      }
      const stage = document.getElementById('moviesSlidePresenterStage');
      if (!stage) return;
      if (!document.fullscreenElement) {
        if (stage.requestFullscreen) stage.requestFullscreen();
      } else {
        if (document.exitFullscreen) document.exitFullscreen();
      }
    }

    function resetMovieSlideSearch() {
      const el = document.getElementById('movieSlideSearch');
      if (el) el.value = '';
      filterMovieSlides();
    }

    function hideBrokenSlideImg(el) {
      if (el) el.style.display = 'none';
    }

    function openCurrentSlideWatchUrl() {
      const list = getFilteredMovieSlides();
      const slide = list[currentSlideIndex];
      if (slide && slide.watchUrl) {
        reportPortalActivity('movie', 'Opened Movie Stream', slide.title, slide.deck);
        launchProxy(slide.watchUrl, true);
      }
    }

    function renderMovieSlides() {
      const list = getFilteredMovieSlides();
      const counter = document.getElementById('movieSlideCounter');
      const filmstrip = document.getElementById('moviesFilmstrip');
      const canvas = document.getElementById('moviesActiveSlideCanvas');
      const notesEl = document.getElementById('moviesSpeakerNotesText');
      const gridWrap = document.getElementById('moviesGridSorterContainer');
      if (!filmstrip || !canvas) return;

      if (list.length === 0) {
        if (counter) counter.textContent = 'Slide 0 / 0';
        filmstrip.innerHTML = '<div class="text-xs text-slate-500 p-3">No matching slides in this deck.</div>';
        canvas.innerHTML = '<div class="aspect-video w-full rounded-2xl border border-slate-800 bg-slate-900 flex flex-col items-center justify-center text-center p-8 gap-3"><div class="font-slides-display text-xl font-bold text-slate-200">No slides match your filter</div><button type="button" onclick="resetMovieSlideSearch()" class="px-4 py-2 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold transition">Reset Filter</button></div>';
        if (gridWrap) gridWrap.innerHTML = '';
        if (notesEl) notesEl.textContent = 'Clear the filter or pick another streaming deck above.';
        return;
      }

      if (currentSlideIndex >= list.length) currentSlideIndex = 0;
      const slide = list[currentSlideIndex];
      const meta = DECK_META[slide.deck];
      if (counter) counter.textContent = 'Slide ' + (currentSlideIndex + 1) + ' / ' + list.length;
      if (notesEl) notesEl.textContent = 'Speaker Notes · ' + slide.notes + ' · Tip: Use Left / Right arrow keys to advance slides.';

      // Render Filmstrip Sidebar Thumbnails
      filmstrip.innerHTML = '';
      list.forEach(function(item, idx) {
        const itemMeta = DECK_META[item.deck];
        const isActive = idx === currentSlideIndex;
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.onclick = function() { selectMovieSlide(idx); };
        btn.className = 'text-left flex items-start gap-2.5 p-2 rounded-xl border transition shrink-0 w-56 lg:w-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500 ' +
          (isActive
            ? 'bg-slate-800/90 border-amber-500/80'
            : 'bg-slate-900/70 border-slate-800/90 hover:border-slate-700 hover:bg-slate-900');

        const numSpan = document.createElement('span');
        numSpan.className = 'font-slides-mono text-[11px] pt-0.5 w-5 shrink-0 ' + (isActive ? 'text-amber-300 font-bold' : 'text-slate-500');
        numSpan.textContent = String(idx + 1).padStart(2, '0');
        btn.appendChild(numSpan);

        const bodyWrap = document.createElement('div');
        bodyWrap.className = 'flex-1 min-w-0';

        const miniThumb = document.createElement('div');
        miniThumb.className = 'relative aspect-video w-full rounded-lg overflow-hidden border border-slate-800 bg-gradient-to-br ' + itemMeta.fallbackGrad + ' mb-1.5';
        const thumbImg = document.createElement('img');
        thumbImg.src = itemMeta.backdrop;
        thumbImg.alt = item.title + ' slide preview';
        thumbImg.referrerPolicy = 'no-referrer';
        thumbImg.loading = 'lazy';
        thumbImg.className = 'w-full h-full object-cover opacity-55';
        thumbImg.onerror = function() { this.style.display = 'none'; };
        miniThumb.appendChild(thumbImg);

        const miniScrim = document.createElement('div');
        miniScrim.className = 'absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/35 to-transparent p-2 flex flex-col justify-end';
        const miniTitle = document.createElement('div');
        miniTitle.className = 'font-slides-display text-[11px] font-bold text-white truncate';
        miniTitle.textContent = item.title;
        miniScrim.appendChild(miniTitle);
        miniThumb.appendChild(miniScrim);
        bodyWrap.appendChild(miniThumb);

        const metaLine = document.createElement('div');
        metaLine.className = 'text-[11px] text-slate-400 truncate flex items-center gap-1.5';
        metaLine.innerHTML = '<span class="' + itemMeta.accentText + ' font-medium">' + escHtml(itemMeta.name) + '</span><span aria-hidden="true">·</span><span>' + escHtml(item.year) + '</span>';
        bodyWrap.appendChild(metaLine);

        btn.appendChild(bodyWrap);
        filmstrip.appendChild(btn);
      });

      // Render Grid Sorter Mode
      if (gridWrap) {
        gridWrap.innerHTML = '';
        list.forEach(function(item, idx) {
          const itemMeta = DECK_META[item.deck];
          const isActive = idx === currentSlideIndex;
          const tile = document.createElement('button');
          tile.type = 'button';
          tile.onclick = function() { selectMovieSlide(idx); };
          tile.className = 'text-left rounded-2xl border overflow-hidden bg-slate-900 transition flex flex-col focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-500 ' +
            (isActive ? 'border-amber-500' : 'border-slate-800 hover:border-slate-600');

          const preview = document.createElement('div');
          preview.className = 'relative aspect-video w-full bg-gradient-to-br ' + itemMeta.fallbackGrad + ' overflow-hidden';
          const pImg = document.createElement('img');
          pImg.src = itemMeta.backdrop;
          pImg.alt = item.title;
          pImg.referrerPolicy = 'no-referrer';
          pImg.loading = 'lazy';
          pImg.className = 'w-full h-full object-cover opacity-65';
          pImg.onerror = function() { this.style.display = 'none'; };
          preview.appendChild(pImg);

          const overlay = document.createElement('div');
          overlay.className = 'absolute inset-0 bg-gradient-to-t from-slate-950 via-slate-950/50 to-transparent p-4 flex flex-col justify-between';
          overlay.innerHTML =
            '<div class="flex items-center justify-between text-xs"><span class="font-slides-mono text-slate-300">Slide ' + String(idx + 1).padStart(2, '0') + '</span><span class="' + itemMeta.accentText + ' font-semibold">' + escHtml(itemMeta.name) + '</span></div>' +
            '<div><h4 class="font-slides-display text-lg font-bold text-white leading-tight">' + escHtml(item.title) + '</h4><div class="text-xs text-slate-300 mt-1">' + escHtml(item.year) + ' · ' + escHtml(item.genre) + ' · ' + escHtml(item.runtime) + '</div></div>';
          preview.appendChild(overlay);
          tile.appendChild(preview);

          gridWrap.appendChild(tile);
        });
      }

      // Render Active 16:9 Presentation Slide
      const mediaHtml = movieTrailerPlaying
        ? '<div class="relative w-full aspect-video rounded-xl overflow-hidden border border-slate-700 bg-black">' +
            '<iframe src="https://www.youtube-nocookie.com/embed/' + encodeURIComponent(slide.trailerId) + '?autoplay=1&rel=0" title="' + escHtml(slide.title) + ' Trailer" referrerpolicy="strict-origin-when-cross-origin" allow="autoplay; encrypted-media; picture-in-picture; fullscreen" allowfullscreen class="w-full h-full border-0"></iframe>' +
            '<button type="button" onclick="closeCurrentSlideTrailer()" class="absolute top-2.5 right-2.5 px-2.5 py-1 rounded-md bg-slate-950/85 hover:bg-slate-900 text-slate-200 text-xs border border-slate-700 transition">Back to Slide</button>' +
          '</div>'
        : '<div class="relative w-full aspect-video rounded-xl overflow-hidden border border-slate-700/80 bg-slate-950/90 flex flex-col justify-between p-5">' +
            '<div class="flex items-center justify-between text-xs text-slate-400">' +
              '<span class="' + meta.accentText + ' font-semibold">' + escHtml(meta.name) + ' Presentation</span>' +
              '<span class="font-slides-mono">' + escHtml(slide.rating) + ' · ' + escHtml(slide.runtime) + '</span>' +
            '</div>' +
            '<div class="flex flex-col items-center justify-center text-center my-auto gap-3">' +
              '<button type="button" onclick="playCurrentSlideTrailer()" class="w-16 h-16 rounded-full bg-amber-600 hover:bg-amber-500 text-white flex items-center justify-center text-xl shadow-xl transition transform hover:scale-105 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400" title="Play Official Trailer on Slide">' +
                '<i class="fa-solid fa-play ml-0.5"></i>' +
              '</button>' +
              '<div class="text-sm font-semibold text-white">Play Official Trailer on Slide</div>' +
              '<div class="text-xs text-slate-400">Embedded inside this slide deck</div>' +
            '</div>' +
            '<div class="text-[11px] text-slate-400 truncate text-center">Cast: ' + escHtml(slide.cast) + '</div>' +
          '</div>';

      canvas.innerHTML =
        '<div class="relative aspect-video w-full rounded-2xl overflow-hidden border border-slate-800 bg-gradient-to-br ' + meta.fallbackGrad + ' shadow-2xl flex flex-col justify-between">' +
          '<img src="' + escHtml(meta.backdrop) + '" alt="' + escHtml(meta.name) + ' cinema backdrop" referrerpolicy="no-referrer" onerror="hideBrokenSlideImg(this)" class="absolute inset-0 w-full h-full object-cover opacity-55 pointer-events-none">' +
          '<div class="absolute inset-0 bg-gradient-to-r from-slate-950/95 via-slate-950/80 to-slate-950/65 pointer-events-none"></div>' +
          '<div class="relative z-10 h-full flex flex-col justify-between p-6 sm:p-10 gap-5">' +
            '<div class="flex items-center justify-between gap-4 border-b border-white/10 pb-3 text-xs text-slate-300">' +
              '<div class="flex items-center gap-2 truncate">' +
                '<span class="' + meta.accentText + ' font-semibold">' + escHtml(meta.name) + '</span>' +
                '<span aria-hidden="true" class="text-slate-600">·</span>' +
                '<span class="truncate">' + escHtml(meta.access) + '</span>' +
              '</div>' +
              '<div class="font-slides-mono text-slate-400 shrink-0">SLIDE ' + String(currentSlideIndex + 1).padStart(2, '0') + ' / ' + String(list.length).padStart(2, '0') + '</div>' +
            '</div>' +
            '<div class="grid grid-cols-1 md:grid-cols-12 gap-6 items-center my-auto">' +
              '<div class="md:col-span-6 space-y-4">' +
                '<div class="text-xs text-slate-300 flex flex-wrap items-center gap-2">' +
                  '<span>' + escHtml(slide.year) + '</span>' +
                  '<span aria-hidden="true" class="text-slate-600">·</span>' +
                  '<span>' + escHtml(slide.genre) + '</span>' +
                  '<span aria-hidden="true" class="text-slate-600">·</span>' +
                  '<span>' + escHtml(slide.runtime) + '</span>' +
                  '<span aria-hidden="true" class="text-slate-600">·</span>' +
                  '<span>Dir. ' + escHtml(slide.director) + '</span>' +
                '</div>' +
                '<h2 class="font-slides-display text-2xl sm:text-4xl font-extrabold text-white tracking-tight leading-tight" style="text-wrap: balance;">' + escHtml(slide.title) + '</h2>' +
                '<p class="text-sm text-slate-200 leading-relaxed max-w-xl">' + escHtml(slide.synopsis) + '</p>' +
                '<div class="flex flex-wrap items-center gap-3 pt-1">' +
                  '<button type="button" onclick="playCurrentSlideTrailer()" class="px-5 py-2.5 rounded-lg bg-slate-100 hover:bg-white text-slate-950 text-xs font-bold transition flex items-center gap-2 whitespace-nowrap shrink-0">' +
                    '<i class="fa-solid fa-clapperboard"></i>' +
                    '<span>' + (movieTrailerPlaying ? 'Restart Trailer' : 'Play Trailer') + '</span>' +
                  '</button>' +
                  '<button type="button" onclick="openCurrentSlideWatchUrl()" class="px-5 py-2.5 rounded-lg ' + meta.btnBg + ' text-xs font-bold transition flex items-center gap-2 whitespace-nowrap shrink-0">' +
                    '<i class="fa-solid fa-tv"></i>' +
                    '<span>' + escHtml(slide.watchLabel) + '</span>' +
                  '</button>' +
                '</div>' +
              '</div>' +
              '<div class="md:col-span-6">' + mediaHtml + '</div>' +
            '</div>' +
            '<div class="flex items-center justify-between pt-3 border-t border-white/10 text-xs text-slate-400">' +
              '<button type="button" onclick="prevMovieSlide()" class="hover:text-white transition flex items-center gap-1.5 whitespace-nowrap"><i class="fa-solid fa-arrow-left"></i> Previous Slide</button>' +
              '<span class="hidden sm:inline truncate max-w-md">' + escHtml(slide.title) + ' · ' + escHtml(meta.name) + ' Deck</span>' +
              '<button type="button" onclick="nextMovieSlide()" class="hover:text-white transition flex items-center gap-1.5 whitespace-nowrap">Next Slide <i class="fa-solid fa-arrow-right"></i></button>' +
            '</div>' +
          '</div>' +
        '</div>';
    }

    function switchMainTab(tab) {
      if (tab !== 'movies') stopMovieSlideMedia();
      if (tab !== 'owner') stopOwnerAutoRefresh();
      lastMainTab = tab;
      document.getElementById('viewGames').classList.add('hidden');
      document.getElementById('viewMovies').classList.add('hidden');
      document.getElementById('viewRoblox').classList.add('hidden');
      document.getElementById('viewSurf').classList.add('hidden');
      document.getElementById('viewCloak').classList.add('hidden');
      document.getElementById('viewOwner').classList.add('hidden');
      document.getElementById('viewBrowser').classList.add('hidden');

      ['Games', 'Movies', 'Roblox', 'Surf', 'Cloak'].forEach(function(t) {
        const btn = document.getElementById('nav' + t + 'Btn');
        if (btn) btn.className = 'px-3 py-1.5 rounded-lg text-slate-400 hover:text-white transition flex items-center gap-1.5 whitespace-nowrap shrink-0';
      });

      const activeBtn = document.getElementById('nav' + tab.charAt(0).toUpperCase() + tab.slice(1) + 'Btn');
      if (activeBtn) activeBtn.className = 'px-3 py-1.5 rounded-lg bg-amber-600 text-white transition flex items-center gap-1.5 whitespace-nowrap shrink-0';

      if (tab === 'games') document.getElementById('viewGames').classList.remove('hidden');
      else if (tab === 'movies') {
        document.getElementById('viewMovies').classList.remove('hidden');
        renderMovieCarousel();
        renderMovieSlides();
        startCarouselTimer();
      } else if (tab === 'roblox') {
        document.getElementById('viewRoblox').classList.remove('hidden');
        if (!mainQuickCode) refreshMainQuickCode();
      } else if (tab === 'surf') document.getElementById('viewSurf').classList.remove('hidden');
      else if (tab === 'cloak') document.getElementById('viewCloak').classList.remove('hidden');
      else if (tab === 'owner') {
        document.getElementById('viewOwner').classList.remove('hidden');
        refreshOwnerStatus();
      }

      if (tab !== 'owner') {
        reportPortalActivity('tab', 'Switched Tab', tab);
      }
    }

    function switchRblxTab(subtab) {
      document.getElementById('rblxTabQuick').classList.add('hidden');
      document.getElementById('rblxTabDirect').classList.add('hidden');
      document.getElementById('rblxTabCookie').classList.add('hidden');

      document.getElementById('rblxTabQuickBtn').className = 'flex-1 py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition flex items-center justify-center gap-1.5';
      document.getElementById('rblxTabDirectBtn').className = 'flex-1 py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition flex items-center justify-center gap-1.5';
      document.getElementById('rblxTabCookieBtn').className = 'flex-1 py-2 text-xs font-semibold rounded-lg text-slate-400 hover:text-white transition flex items-center justify-center gap-1.5';

      if (subtab === 'quick') {
        document.getElementById('rblxTabQuick').classList.remove('hidden');
        document.getElementById('rblxTabQuickBtn').className = 'flex-1 py-2 text-xs font-semibold rounded-lg bg-red-600 text-white shadow transition flex items-center justify-center gap-1.5';
        if (!mainQuickCode) refreshMainQuickCode();
      } else if (subtab === 'direct') {
        document.getElementById('rblxTabDirect').classList.remove('hidden');
        document.getElementById('rblxTabDirectBtn').className = 'flex-1 py-2 text-xs font-semibold rounded-lg bg-red-600 text-white shadow transition flex items-center justify-center gap-1.5';
      } else if (subtab === 'cookie') {
        document.getElementById('rblxTabCookie').classList.remove('hidden');
        document.getElementById('rblxTabCookieBtn').className = 'flex-1 py-2 text-xs font-semibold rounded-lg bg-red-600 text-white shadow transition flex items-center justify-center gap-1.5';
      }
    }

    function extractYoutubeVideoIdClient(rawUrl) {
      const s = String(rawUrl || '').trim();
      if (!s) return null;
      try {
        const u = new URL(s.indexOf('http') === 0 ? s : 'https://' + s);
        const h = u.hostname.toLowerCase().replace(/^www[.]/, '');
        if (h === 'youtu.be') {
          const seg = u.pathname.split('/').filter(Boolean)[0] || '';
          if (/^[A-Za-z0-9_-]{11}$/.test(seg)) return seg;
        }
        if (h === 'youtube.com' || h === 'm.youtube.com' || h === 'music.youtube.com' || h === 'youtube-nocookie.com') {
          const v = u.searchParams.get('v') || '';
          if (/^[A-Za-z0-9_-]{11}$/.test(v)) return v;
          const segs = u.pathname.split('/').filter(Boolean);
          if (segs.length >= 2 && (segs[0] === 'embed' || segs[0] === 'shorts' || segs[0] === 'live' || segs[0] === 'v') && /^[A-Za-z0-9_-]{11}$/.test(segs[1])) {
            return segs[1];
          }
        }
      } catch (_) {}
      return null;
    }

    function openYouTubeNoCookie(videoIdOrQuery) {
      stopMovieSlideMedia();
      stopOwnerAutoRefresh();
      hideProxyBlockedOverlay();
      document.getElementById('viewGames').classList.add('hidden');
      document.getElementById('viewMovies').classList.add('hidden');
      document.getElementById('viewRoblox').classList.add('hidden');
      document.getElementById('viewSurf').classList.add('hidden');
      document.getElementById('viewCloak').classList.add('hidden');
      document.getElementById('viewOwner').classList.add('hidden');
      document.getElementById('viewBrowser').classList.remove('hidden');

      let route = IS_STATIC_HOST ? './yt-nocookie.html' : '/yt-nocookie';
      let barUrl = 'https://www.youtube-nocookie.com';
      const arg = String(videoIdOrQuery || '').trim();
      const vid = extractYoutubeVideoIdClient(arg) || (/^[A-Za-z0-9_-]{11}$/.test(arg) ? arg : '');
      if (vid) {
        route += '?v=' + encodeURIComponent(vid);
        barUrl = 'https://www.youtube-nocookie.com/embed/' + encodeURIComponent(vid);
        reportPortalActivity('movie', 'Opened YouTube No-Cookie', barUrl, 'youtube-nocookie.com');
      } else if (arg) {
        route += '?q=' + encodeURIComponent(arg);
        barUrl = 'https://www.youtube-nocookie.com/?q=' + encodeURIComponent(arg);
        reportPortalActivity('search', 'YouTube No-Cookie Search', arg, 'youtube-nocookie.com');
      } else {
        reportPortalActivity('browse', 'Opened YouTube No-Cookie', barUrl, 'Privacy Player');
      }

      document.getElementById('browserUrlBar').value = barUrl;
      updateGdHacksToolbarVisibility('');
      currentBrowserRawUrl = barUrl;
      currentBrowserFrameSrc = route;
      document.getElementById('proxyFrame').src = route;
    }

    function maybeRouteYoutubeNoCookie(url) {
      const s = String(url || '').trim();
      if (!s) return false;
      const ytVid = extractYoutubeVideoIdClient(s);
      if (ytVid) {
        openYouTubeNoCookie(ytVid);
        return true;
      }
      try {
        const parsed = new URL(s.indexOf('http') === 0 ? s : 'https://' + s);
        const h = parsed.hostname.toLowerCase().replace(/^www[.]/, '');
        if (h === 'youtube-nocookie.com') {
          openYouTubeNoCookie('');
          return true;
        }
        if ((h === 'youtube.com' || h === 'm.youtube.com') && parsed.pathname.indexOf('/results') === 0) {
          const q = parsed.searchParams.get('search_query') || '';
          openYouTubeNoCookie(q);
          return true;
        }
      } catch (_) {}
      return false;
    }

    function handleSurfSubmit(e) {
      e.preventDefault();
      const rawQuery = document.getElementById('surfInput').value.trim();
      let query = rawQuery;
      if (!query) return;

      if (!query.startsWith('http://') && !query.startsWith('https://')) {
        if (query.includes('.') && !query.includes(' ')) {
          query = 'https://' + query;
          if (maybeRouteYoutubeNoCookie(query)) return;
          reportPortalActivity('browse', 'Visited URL in Surf Proxy', query);
        } else {
          query = 'https://duckduckgo.com/?q=' + encodeURIComponent(query);
          reportPortalActivity('search', 'Surf Proxy Search', rawQuery, 'DuckDuckGo');
        }
      } else {
        if (maybeRouteYoutubeNoCookie(query)) return;
        reportPortalActivity('browse', 'Visited URL in Surf Proxy', query);
      }
      launchProxy(query, true);
    }

    async function launchProxy(url, skipActivityLog) {
      if (maybeRouteYoutubeNoCookie(url)) return;
      stopMovieSlideMedia();
      stopOwnerAutoRefresh();
      hideProxyBlockedOverlay();
      document.getElementById('viewGames').classList.add('hidden');
      document.getElementById('viewMovies').classList.add('hidden');
      document.getElementById('viewRoblox').classList.add('hidden');
      document.getElementById('viewSurf').classList.add('hidden');
      document.getElementById('viewCloak').classList.add('hidden');
      document.getElementById('viewOwner').classList.add('hidden');
      document.getElementById('viewBrowser').classList.remove('hidden');

      if (!skipActivityLog) {
        reportPortalActivity('browse', 'Visited in Proxy', url);
      }

      document.getElementById('browserUrlBar').value = url;
      updateGdHacksToolbarVisibility(url);
      let targetSrc = IS_STATIC_HOST ? url : ('/proxy?url=' + encodeURIComponent(url));
      if (!IS_STATIC_HOST && portalSessionId && url.indexOf('roblox.com') !== -1) {
        try {
          const hRes = await fetch('/api/roblox/session/handoff', {
            method: 'POST',
            headers: apiHeaders()
          });
          const hData = await hRes.json();
          if (hData && hData.handoff) {
            targetSrc += '&__h=' + encodeURIComponent(hData.handoff);
          }
        } catch {}
      }
      currentBrowserRawUrl = url;
      currentBrowserFrameSrc = targetSrc;
      document.getElementById('proxyFrame').src = targetSrc;
    }

    function navigateBrowser(url) {
      let target = url.trim();
      if (!target) return;
      if (!target.startsWith('http://') && !target.startsWith('https://')) {
        target = 'https://' + target;
      }
      launchProxy(target);
    }

    function browserNav(action) {
      const frame = document.getElementById('proxyFrame');
      try {
        if (action === 'back') frame.contentWindow.history.back();
        else if (action === 'forward') frame.contentWindow.history.forward();
        else if (action === 'reload') frame.contentWindow.location.reload();
      } catch {
        frame.src = frame.src;
      }
    }

    function toggleFullscreen() {
      const frame = document.getElementById('proxyFrame');
      if (!document.fullscreenElement) {
        if (frame.requestFullscreen) frame.requestFullscreen();
      } else {
        if (document.exitFullscreen) document.exitFullscreen();
      }
    }

    function closeBrowser() {
      hideProxyBlockedOverlay();
      currentBrowserRawUrl = '';
      currentBrowserFrameSrc = '';
      document.getElementById('viewBrowser').classList.add('hidden');
      document.getElementById('proxyFrame').src = 'about:blank';
      switchMainTab(lastMainTab || 'games');
    }

    let currentProxyRegion = 'us-east1';
    function changeProxyRegion(region) {
      currentProxyRegion = region;
      const selectEl = document.getElementById('proxyRegionSelect');
      if (selectEl) selectEl.value = region;
      try {
        localStorage.setItem('rblx_proxy_region', region);
      } catch(_) {}
    }
    try {
      const saved = localStorage.getItem('rblx_proxy_region');
      if (saved) changeProxyRegion(saved);
    } catch(_) {}

    function apiHeaders(extra) {
      const h = Object.assign({}, extra || {});
      if (portalSessionId) h['X-Session-Id'] = portalSessionId;
      if (currentProxyRegion) h['X-Proxy-Region'] = currentProxyRegion;
      return h;
    }

    // Quick Login handling
    let activeQuickPoll = null;
    let mainQuickCode = '';
    let mainPrivateKey = '';
    let mainQuickCreating = false;

    function closeMainChallengeRunner() {
      const wrap = document.getElementById('mainQuickChallengeWrap');
      const frame = document.getElementById('mainQuickChallengeFrame');
      if (wrap) wrap.classList.add('hidden');
      if (frame) frame.src = 'about:blank';
    }

    function escHtml(s) {
      return String(s || '').replace(/[&<>"']/g, function(c) {
        return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
      });
    }

    async function openMainChallengeRunner(challenge) {
      activeChallenge = challenge;
      activeTwoStep = null;
      document.getElementById('quickChallengeForm').classList.add('hidden');
      const statusBox = document.getElementById('mainQuickStatus');
      if (statusBox) {
        statusBox.innerHTML = '<span class="text-amber-300 font-semibold">Running Roblox verification (' + escHtml(challenge.type || 'check') + ')...</span>';
      }
      let runnerUrl = '/roblox-challenge?t=' + Date.now();
      if (portalSessionId) {
        try {
          const hRes = await fetch('/api/roblox/session/handoff', { method: 'POST', headers: apiHeaders() });
          const hData = await hRes.json();
          if (hData && hData.handoff) runnerUrl += '&__h=' + encodeURIComponent(hData.handoff);
        } catch {}
      }
      const wrap = document.getElementById('mainQuickChallengeWrap');
      const frame = document.getElementById('mainQuickChallengeFrame');
      if (wrap) wrap.classList.remove('hidden');
      if (frame) {
        frame.src = 'about:blank';
        setTimeout(function() { frame.src = runnerUrl; }, 50);
      }
      if (wrap && wrap.scrollIntoView) {
        wrap.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    }

    window.addEventListener('message', function(ev) {
      if (ev.origin !== window.location.origin) return;
      const d = ev.data;
      if (!d || d.type !== '__PORTAL_CHALLENGE_RESULT__') return;
      const payload = d.payload || {};
      const statusBox = document.getElementById('mainQuickStatus');
      const errBox = document.getElementById('directErrBox');
      if (payload.sessionId) portalSessionId = payload.sessionId;
      if (payload.success && payload.user) {
        closeMainChallengeRunner();
        statusBox.innerHTML = '<span class="text-emerald-400 font-bold">Verified & Logged In! Loading Roblox...</span>';
        if (errBox) {
          errBox.classList.add('hidden');
        }
        updateUserState(payload.user, payload.sessionId);
        setTimeout(function() { launchProxy('https://www.roblox.com/home'); }, 700);
      } else if (payload.twoStep && payload.twoStep.ticket) {
        closeMainChallengeRunner();
        const twoMsg = '2-Step Verification required (' + (payload.twoStep.mediaType || 'Code') + '). Enter code above.';
        statusBox.innerHTML = '<span class="text-amber-300 font-semibold">' + escHtml(twoMsg) + '</span>';
        if (errBox) {
          errBox.classList.remove('hidden');
          errBox.innerText = twoMsg;
        }
        showMainTwoStepForm(payload.twoStep);
      } else if (payload.challenge && payload.challenge.id) {
        openMainChallengeRunner(payload.challenge);
      } else {
        closeMainChallengeRunner();
        const msg = (payload.errors && payload.errors[0] && payload.errors[0].message) || 'Verification failed. Try again.';
        statusBox.innerHTML = '<span class="text-rose-400 font-semibold">' + escHtml(msg) + '</span>';
        if (errBox) {
          errBox.classList.remove('hidden');
          errBox.innerText = msg;
        }
      }
    });

    async function refreshMainQuickCode(forceRefresh) {
      if (IS_STATIC_HOST) {
        const codeBox = document.getElementById('mainQuickCodeDisplay');
        const statusBox = document.getElementById('mainQuickStatus');
        if (codeBox) codeBox.innerText = 'SERVER';
        if (statusBox) {
          statusBox.innerHTML = '<span class="text-amber-300">Roblox 1-Click server proxy requires Node hosting. Games, Movies, YouTube No-Cookie, Surf, and Tab Cloak work directly on GitHub Pages.</span>';
        }
        return;
      }
      if (mainQuickCreating) return;
      mainQuickCreating = true;
      if (activeQuickPoll) clearInterval(activeQuickPoll);
      activeChallenge = null;
      activeTwoStep = null;
      document.getElementById('quickChallengeForm').classList.add('hidden');
      closeMainChallengeRunner();

      const codeBox = document.getElementById('mainQuickCodeDisplay');
      const statusBox = document.getElementById('mainQuickStatus');
      const qrImg = document.getElementById('mainQrImage');

      codeBox.innerText = '......';
      statusBox.innerText = 'Requesting code from Roblox...';

      try {
        const res = await fetch('/api/roblox/quick-login/create', {
          method: 'POST',
          headers: apiHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ force: Boolean(forceRefresh) })
        });
        const data = await res.json();
        if (data.sessionId) portalSessionId = data.sessionId;
        if (data.code) {
          mainQuickCode = data.code;
          mainPrivateKey = data.privateKey;
          codeBox.innerText = data.code;
          statusBox.innerText = 'Waiting for approval on your phone or tablet...';
          if (data.qrUrl) {
            qrImg.src = data.qrUrl;
            qrImg.classList.remove('hidden');
          }
          activeQuickPoll = setInterval(pollMainQuickStatus, 2500);
        } else if (data.rateLimited) {
          statusBox.innerHTML = '<span class="text-amber-300">' + escHtml(data.error || 'Roblox temporarily rate-limited Quick Log In. Try Password Sign-In or Cookie Login.') + '</span>';
        } else {
          statusBox.innerText = data.error || 'Could not fetch code. Click Refresh Code.';
        }
      } catch {
        statusBox.innerText = 'Network error fetching code.';
      } finally {
        mainQuickCreating = false;
      }
    }

    function copyMainQuickCode() {
      if (!mainQuickCode || !navigator.clipboard) return;
      navigator.clipboard.writeText(mainQuickCode);
      const statusBox = document.getElementById('mainQuickStatus');
      const orig = statusBox.innerText;
      statusBox.innerText = 'Copied code ' + mainQuickCode + '!';
      setTimeout(function() { statusBox.innerText = orig; }, 2000);
    }

    function showMainTwoStepForm(twoStep) {
      activeTwoStep = twoStep;
      activeChallenge = null;
      closeMainChallengeRunner();
      const form = document.getElementById('quickChallengeForm');
      const label = form ? form.querySelector('label') : null;
      if (label) {
        label.innerText = 'Enter your ' + (twoStep.mediaType || '2-Step') + ' Verification code:';
      }
      document.getElementById('quickChallengeCode').value = '';
      form.classList.remove('hidden');
    }

    async function pollMainQuickStatus() {
      if (!mainQuickCode || !mainPrivateKey) return;
      const statusBox = document.getElementById('mainQuickStatus');
      try {
        const res = await fetch('/api/roblox/quick-login/status', {
          method: 'POST',
          headers: apiHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ code: mainQuickCode, privateKey: mainPrivateKey })
        });
        const data = await res.json();
        if (data.sessionId) portalSessionId = data.sessionId;

        if (!res.ok) {
          clearInterval(activeQuickPoll);
          const errMsg = (data.errors && data.errors[0] && data.errors[0].message) || data.error || 'Quick Log In status check failed.';
          statusBox.innerHTML = '<span class="text-amber-400 font-semibold">' + escHtml(errMsg) + '</span>';
          return;
        }

        if (data.status === 'UserLinked') {
          statusBox.innerHTML = '<span class="text-cyan-400 font-semibold">Linked to ' + escHtml(data.accountName || 'account') + '! Tap Confirm on your device.</span>';
        } else if (data.status === 'Validated' && data.success) {
          clearInterval(activeQuickPoll);
          statusBox.innerHTML = '<span class="text-emerald-400 font-bold">Logged In! Loading Roblox...</span>';
          updateUserState(data.user, data.sessionId);
          setTimeout(function() {
            launchProxy('https://www.roblox.com/home');
          }, 700);
        } else if (data.status === 'Validated' && data.twoStep && data.twoStep.ticket) {
          clearInterval(activeQuickPoll);
          statusBox.innerHTML = '<span class="text-amber-300 font-semibold">2-Step Verification required (' + escHtml(data.twoStep.mediaType || 'Code') + '). Enter code below.</span>';
          showMainTwoStepForm(data.twoStep);
        } else if (data.status === 'Validated' && data.challenge && data.challenge.id) {
          clearInterval(activeQuickPoll);
          openMainChallengeRunner(data.challenge);
        } else if (data.status === 'Validated' && data.success === false) {
          clearInterval(activeQuickPoll);
          const errMsg = (data.errors && data.errors[0] && data.errors[0].message) || data.error || 'Session exchange failed.';
          statusBox.innerHTML = '<span class="text-rose-400 font-semibold">' + escHtml(errMsg) + '</span>';
        } else if (data.status === 'Cancelled' || data.status === 'Expired' || data.status === 'Invalid' || data.status === 'CodeInvalid') {
          clearInterval(activeQuickPoll);
          statusBox.innerText = data.error || 'Code expired. Click Refresh Code.';
        }
      } catch (err) {
        console.error(err);
      }
    }

    async function submitQuickChallenge(e) {
      e.preventDefault();
      const code = document.getElementById('quickChallengeCode').value.trim();
      const statusBox = document.getElementById('mainQuickStatus');
      if (!code) return;

      statusBox.innerText = 'Verifying 2-step code...';
      try {
        if (activeTwoStep && activeTwoStep.ticket) {
          const res = await fetch('/api/roblox/two-step/verify', {
            method: 'POST',
            headers: apiHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({
              userId: activeTwoStep.userId,
              mediaType: activeTwoStep.mediaType,
              ticket: activeTwoStep.ticket,
              code: code
            })
          });
          const data = await res.json();
          if (data.sessionId) portalSessionId = data.sessionId;
          if (data.success && data.user) {
            activeTwoStep = null;
            document.getElementById('quickChallengeForm').classList.add('hidden');
            statusBox.innerHTML = '<span class="text-emerald-400 font-bold">Logged In! Loading Roblox...</span>';
            updateUserState(data.user, data.sessionId);
            setTimeout(function() { launchProxy('https://www.roblox.com/home'); }, 700);
          } else {
            const msg = (data.errors && data.errors[0] && data.errors[0].message) || 'Verification failed.';
            statusBox.innerHTML = '<span class="text-rose-400 font-semibold">' + escHtml(msg) + '</span>';
            const errBox = document.getElementById('directErrBox');
            if (errBox) {
              errBox.classList.remove('hidden');
              errBox.innerText = msg;
            }
          }
          return;
        }

        if (!activeChallenge || !mainQuickCode || !mainPrivateKey) return;
        const res = await fetch('/api/roblox/quick-login/status', {
          method: 'POST',
          headers: apiHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            code: mainQuickCode,
            privateKey: mainPrivateKey,
            challengeId: activeChallenge.id,
            challengeType: activeChallenge.type,
            verificationCode: code
          })
        });
        const data = await res.json();
        if (data.success && data.user) {
          document.getElementById('quickChallengeForm').classList.add('hidden');
          statusBox.innerHTML = '<span class="text-emerald-400 font-bold">Logged In! Loading Roblox...</span>';
          updateUserState(data.user, data.sessionId);
          setTimeout(function() { launchProxy('https://www.roblox.com/home'); }, 700);
        } else {
          const msg = (data.errors && data.errors[0] && data.errors[0].message) || 'Verification failed. Click Refresh Code.';
          statusBox.innerHTML = '<span class="text-rose-400 font-semibold">' + escHtml(msg) + '</span>';
        }
      } catch {
        statusBox.innerText = 'Network error during verification.';
      }
    }

    async function handleDirectLogin(e) {
      e.preventDefault();
      const user = document.getElementById('directUserField').value;
      const pass = document.getElementById('directPassField').value;
      const errBox = document.getElementById('directErrBox');
      const submitBtn = document.getElementById('directLoginSubmitBtn');

      errBox.classList.add('hidden');
      submitBtn.disabled = true;
      submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Logging in...';

      try {
        const res = await fetch('/api/roblox/login', {
          method: 'POST',
          headers: apiHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ username: user, password: pass })
        });
        const data = await res.json();
        if (data.sessionId) portalSessionId = data.sessionId;
        if (data.success && data.user) {
          updateUserState(data.user, data.sessionId);
          launchProxy('https://www.roblox.com/home');
        } else if (data.twoStep && data.twoStep.ticket) {
          showMainTwoStepForm(data.twoStep);
          errBox.classList.remove('hidden');
          errBox.innerText = '2-Step Verification required (' + (data.twoStep.mediaType || 'Code') + '). Enter your code above.';
        } else if (data.challenge && data.challenge.id) {
          errBox.classList.remove('hidden');
          errBox.innerText = 'Complete the Roblox verification (' + (data.challenge.type || 'check') + ') above to finish signing in.';
          openMainChallengeRunner(data.challenge);
        } else {
          errBox.classList.remove('hidden');
          errBox.innerText = (data.errors && data.errors[0] && data.errors[0].message) || 'Login failed. Check your credentials or try Cookie Login.';
        }
      } catch {
        errBox.classList.remove('hidden');
        errBox.innerText = 'Connection error. Please try again.';
      } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket"></i> Log In with Password';
      }
    }

    async function handleCookieLogin(e) {
      e.preventDefault();
      const cookie = document.getElementById('cookieInputField').value;
      const errBox = document.getElementById('cookieErrBox');
      const submitBtn = document.getElementById('cookieLoginSubmitBtn');

      errBox.classList.add('hidden');
      submitBtn.disabled = true;
      submitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...';

      try {
        const res = await fetch('/api/roblox/cookie-login', {
          method: 'POST',
          headers: apiHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ cookie })
        });
        const data = await res.json();
        if (data.sessionId) portalSessionId = data.sessionId;
        if (data.success && data.user) {
          updateUserState(data.user, data.sessionId);
          launchProxy('https://www.roblox.com/home');
        } else {
          errBox.classList.remove('hidden');
          errBox.innerText = data.error || 'Invalid session cookie.';
        }
      } catch {
        errBox.classList.remove('hidden');
        errBox.innerText = 'Network error verifying cookie.';
      } finally {
        submitBtn.disabled = false;
        submitBtn.innerHTML = '<i class="fa-solid fa-cookie-bite"></i> Sign In with Cookie';
      }
    }

    function updateUserState(user, sid) {
      if (sid) portalSessionId = sid;
      if (!user) return;
      document.getElementById('userBar').classList.remove('hidden');
      document.getElementById('userBar').classList.add('flex');
      document.getElementById('userName').innerText = user.displayName || user.username || 'Robloxian';
      if (user.thumbnailUrl) document.getElementById('userAvatar').src = user.thumbnailUrl;
      if (user.robux !== undefined) document.getElementById('userRobux').innerText = user.robux.toLocaleString();
    }

    async function logout() {
      await fetch('/api/roblox/logout', { method: 'POST', headers: apiHeaders() });
      document.getElementById('userBar').classList.add('hidden');
      document.getElementById('userBar').classList.remove('flex');
      closeBrowser();
      switchMainTab('roblox');
    }

    function applyTabCloak(preset) {
      const fav = document.getElementById('dynamicFavicon');
      if (preset === 'deltamath' || preset === 'default') {
        document.title = 'DeltaMath';
        if (fav) fav.href = 'https://www.deltamath.com/favicon.ico';
      } else if (preset === 'quantumx') {
        document.title = 'QuantumX';
        if (fav) fav.href = 'data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><rect width=%22100%22 height=%22100%22 rx=%2224%22 fill=%22%23020617%22/><text x=%2250%22 y=%2262%22 font-size=%2240%22 font-family=%22system-ui,sans-serif%22 font-weight=%22900%22 fill=%22%2338bdf8%22 text-anchor=%22middle%22>QX</text></svg>';
      } else if (preset === 'classroom') {
        document.title = 'Classes';
        if (fav) fav.href = 'https://ssl.gstatic.com/classroom/favicon.png';
      } else if (preset === 'drive') {
        document.title = 'My Drive - Google Drive';
        if (fav) fav.href = 'https://ssl.gstatic.com/docs/doclist/images/drive_2022q3_32dp.png';
      } else if (preset === 'docs') {
        document.title = 'Untitled document - Google Docs';
        if (fav) fav.href = 'https://ssl.gstatic.com/docs/documents/images/kix-favicon7.ico';
      } else if (preset === 'canvas') {
        document.title = 'Dashboard';
        if (fav) fav.href = 'https://du11hjcvx0uqb.cloudfront.net/dist/images/favicon-e10d657a73.ico';
      }
      reportPortalActivity('tab', 'Applied Tab Cloak', preset);
    }

    function panicRedirect() {
      window.location.replace('https://www.deltamath.com');
    }

    window.addEventListener('keydown', function(e) {
      const tag = document.activeElement && document.activeElement.tagName;
      if (e.key === 'Escape' || ((e.keyCode === 192 || e.key === '~') && tag !== 'INPUT' && tag !== 'TEXTAREA')) {
        panicRedirect();
        return;
      }
      const moviesView = document.getElementById('viewMovies');
      if (moviesView && !moviesView.classList.contains('hidden') && tag !== 'INPUT' && tag !== 'TEXTAREA') {
        if (e.key === 'ArrowRight') {
          e.preventDefault();
          nextMovieSlide();
        } else if (e.key === 'ArrowLeft') {
          e.preventDefault();
          prevMovieSlide();
        }
      }
    });

    let currentBrowserRawUrl = '';
    let currentBrowserFrameSrc = '';
    let autoAboutBlankOnBlock = true;
    try {
      if (localStorage.getItem('qx_auto_aboutblank_blocked') === 'false') {
        autoAboutBlankOnBlock = false;
      }
    } catch (_) {}
    const autoBlankCheckbox = document.getElementById('autoAboutBlankToggle');
    if (autoBlankCheckbox) autoBlankCheckbox.checked = autoAboutBlankOnBlock;

    function toggleAutoAboutBlankOnBlock(enabled) {
      autoAboutBlankOnBlock = !!enabled;
      try {
        localStorage.setItem('qx_auto_aboutblank_blocked', autoAboutBlankOnBlock ? 'true' : 'false');
      } catch (_) {}
    }

    function openUrlInAboutBlank(targetUrl, customTitle) {
      const srcUrl = targetUrl || window.location.href;
      const win = window.open('about:blank', '_blank');
      if (!win) return false;
      try {
        const title = customTitle || document.title || 'DeltaMath';
        const fav = document.getElementById('dynamicFavicon');
        const favHref = (fav && fav.href) ? fav.href : 'https://www.deltamath.com/favicon.ico';
        const safeSrc = String(srcUrl).replace(/"/g, '&quot;');
        const safeFav = String(favHref).replace(/"/g, '&quot;');
        const safeTitle = String(title).replace(/</g, '&lt;').replace(/>/g, '&gt;');
        win.document.open();
        win.document.write(
          '<!doctype html><html><head><meta charset="utf-8"><title>' + safeTitle + '</title>' +
          '<link rel="icon" href="' + safeFav + '">' +
          '<style>html,body{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:#020617;}' +
          'iframe{position:fixed;inset:0;width:100%;height:100%;border:0;}</style></head>' +
          '<body><iframe src="' + safeSrc + '" allow="autoplay; fullscreen; microphone; camera; gamepad"></iframe></body></html>'
        );
        win.document.close();
        return true;
      } catch (_) {
        return false;
      }
    }

    function launchAboutBlank() {
      openUrlInAboutBlank(window.location.href, document.title || 'DeltaMath');
    }

    function openCurrentBrowserInAboutBlank() {
      const target = currentBrowserFrameSrc || currentBrowserRawUrl || window.location.href;
      openUrlInAboutBlank(target, document.title || 'DeltaMath');
    }

    function openDirectUrlInAboutBlank() {
      const target = currentBrowserRawUrl || currentBrowserFrameSrc || window.location.href;
      openUrlInAboutBlank(target, document.title || 'DeltaMath');
    }

    function hideProxyBlockedOverlay() {
      const ov = document.getElementById('proxyBlockedOverlay');
      if (ov) ov.classList.add('hidden');
    }

    function triggerBlockedAboutBlankRedirect(reason, blockedUrl) {
      const ov = document.getElementById('proxyBlockedOverlay');
      const reasonEl = document.getElementById('proxyBlockedReason');
      let opened = false;
      if (autoAboutBlankOnBlock) {
        const target = blockedUrl && /^https?:\/\//i.test(blockedUrl)
          ? blockedUrl
          : (currentBrowserFrameSrc || currentBrowserRawUrl || window.location.href);
        opened = openUrlInAboutBlank(target, document.title || 'DeltaMath');
      }
      if (reasonEl) {
        reasonEl.textContent = opened
          ? (reason ? reason + ' — Redirected to an about:blank window.' : 'Blocked content was redirected to an about:blank window.')
          : (reason ? reason + ' — Click below to open in an about:blank window.' : 'Content was blocked. Click below to redirect to about:blank.');
      }
      if (ov) ov.classList.remove('hidden');
    }

    window.addEventListener('message', function(ev) {
      if (ev && ev.data && ev.data.type === '__PORTAL_PAGE_BLOCKED__') {
        triggerBlockedAboutBlankRedirect(ev.data.reason || 'Site blocked by network or upstream', ev.data.url || currentBrowserRawUrl);
      }
    });

    (function attachProxyFrameMonitor() {
      const frame = document.getElementById('proxyFrame');
      if (!frame) return;
      frame.addEventListener('error', function() {
        const curSrc = frame.getAttribute('src') || '';
        if (curSrc && curSrc !== 'about:blank') {
          triggerBlockedAboutBlankRedirect('Frame failed to load (blocked)', currentBrowserRawUrl || curSrc);
        }
      });
      frame.addEventListener('load', function() {
        const curSrc = frame.getAttribute('src') || '';
        if (!curSrc || curSrc === 'about:blank') return;
        const browserView = document.getElementById('viewBrowser');
        if (!browserView || browserView.classList.contains('hidden')) return;
        try {
          const doc = frame.contentDocument || (frame.contentWindow && frame.contentWindow.document);
          if (!doc) {
            triggerBlockedAboutBlankRedirect('Frame blocked by browser policy or extension', currentBrowserRawUrl || curSrc);
            return;
          }
          if (doc.documentElement && doc.documentElement.getAttribute('data-portal-blocked') === '1') {
            return;
          }
          const bodyText = doc.body ? String(doc.body.innerText || '').trim() : '';
          if (bodyText && (/^Proxy Error:/i.test(bodyText) || /^GN Math (?:asset error|fetch failed)/i.test(bodyText))) {
            triggerBlockedAboutBlankRedirect(bodyText.slice(0, 140), currentBrowserRawUrl || curSrc);
          }
        } catch (_) {
          triggerBlockedAboutBlankRedirect('Embedded page was blocked by filter or frame policy', currentBrowserRawUrl || curSrc);
        }
      });
    })();

    // Owner Sign-In & Protected Console State (Bearer token held strictly in JS memory)
    let ownerBearerToken = '';
    let ownerNeedsInitialClaim = false;
    let ownerExpectedUsername = 'Owner';

    function ownerHeaders(includeJson) {
      const headers = {};
      if (includeJson) headers['Content-Type'] = 'application/json';
      if (ownerBearerToken) headers['Authorization'] = 'Bearer ' + ownerBearerToken;
      return headers;
    }

    function applyPortalAnnouncement(text) {
      const bar = document.getElementById('portalAnnouncementBar');
      const label = document.getElementById('portalAnnouncementText');
      if (!bar || !label) return;
      const clean = typeof text === 'string' ? text.trim() : '';
      if (clean) {
        label.textContent = clean;
        bar.classList.remove('hidden');
      } else {
        label.textContent = '';
        bar.classList.add('hidden');
      }
    }

    async function refreshPortalAnnouncement() {
      if (IS_STATIC_HOST) return;
      try {
        const res = await fetch('/api/portal/announcement');
        const data = await res.json();
        if (data && typeof data.announcement === 'string') {
          applyPortalAnnouncement(data.announcement);
        }
      } catch {}
    }

    function setOwnerAuthError(msg) {
      const errBox = document.getElementById('ownerAuthError');
      if (!errBox) return;
      if (msg) {
        errBox.textContent = msg;
        errBox.classList.remove('hidden');
      } else {
        errBox.textContent = '';
        errBox.classList.add('hidden');
      }
    }

    function toggleOwnerPasswordVisibility() {
      const pwd = document.getElementById('ownerPasswordInput');
      const confirm = document.getElementById('ownerConfirmInput');
      const icon = document.getElementById('ownerPwdEyeIcon');
      if (!pwd || !icon) return;
      const show = pwd.type === 'password';
      pwd.type = show ? 'text' : 'password';
      if (confirm) confirm.type = show ? 'text' : 'password';
      icon.className = show ? 'fa-solid fa-eye-slash' : 'fa-solid fa-eye';
    }

    function updateOwnerHeaderUI(authenticated, username) {
      const btn = document.getElementById('ownerHeaderBtn');
      const icon = document.getElementById('ownerHeaderIcon');
      const text = document.getElementById('ownerHeaderText');
      if (!btn || !icon || !text) return;
      if (authenticated) {
        btn.className = 'text-xs bg-emerald-600/20 hover:bg-emerald-600/35 text-emerald-300 hover:text-white px-2.5 py-1.5 rounded-lg border border-emerald-500/40 transition flex items-center gap-1.5 font-bold whitespace-nowrap shrink-0';
        icon.className = 'fa-solid fa-crown text-emerald-400';
        text.textContent = username || 'Owner';
      } else {
        btn.className = 'text-xs bg-slate-800/90 hover:bg-slate-700 text-amber-300 hover:text-white px-2.5 py-1.5 rounded-lg border border-amber-500/40 transition flex items-center gap-1.5 font-semibold whitespace-nowrap shrink-0';
        icon.className = 'fa-solid fa-lock text-amber-400';
        text.textContent = 'Owner Sign In';
      }
    }

    function renderOwnerAuthMode() {
      const authTitle = document.getElementById('ownerAuthTitle');
      const authSub = document.getElementById('ownerAuthSubtitle');
      const setupNotice = document.getElementById('ownerSetupNotice');
      const confirmWrap = document.getElementById('ownerConfirmWrap');
      const confirmInput = document.getElementById('ownerConfirmInput');
      const submitLabel = document.getElementById('ownerAuthSubmitLabel');
      const userInput = document.getElementById('ownerUsernameInput');
      const pwdInput = document.getElementById('ownerPasswordInput');

      if (userInput && !userInput.value) userInput.value = ownerExpectedUsername || 'Owner';

      if (ownerNeedsInitialClaim) {
        if (authTitle) authTitle.textContent = 'Set Up Owner Password';
        if (authSub) authSub.textContent = 'Claim the Owner console for this server instance.';
        if (setupNotice) setupNotice.classList.remove('hidden');
        if (confirmWrap) confirmWrap.classList.remove('hidden');
        if (confirmInput) confirmInput.required = true;
        if (pwdInput) pwdInput.autocomplete = 'new-password';
        if (submitLabel) submitLabel.textContent = 'Claim Owner Password & Sign In';
      } else {
        if (authTitle) authTitle.textContent = 'Owner Sign In';
        if (authSub) authSub.textContent = 'Sign in to manage portal announcements and view live session metrics.';
        if (setupNotice) setupNotice.classList.add('hidden');
        if (confirmWrap) confirmWrap.classList.add('hidden');
        if (confirmInput) confirmInput.required = false;
        if (pwdInput) pwdInput.autocomplete = 'current-password';
        if (submitLabel) submitLabel.textContent = 'Sign In as Owner';
      }
    }

    let ownerActivityFilter = 'all';
    let ownerAutoRefreshEnabled = true;
    let ownerAutoRefreshTimer = null;

    function reportPortalActivity(kind, action, target, detail) {
      if (IS_STATIC_HOST) return;
      try {
        if (!kind || !action || !target) return;
        fetch('/api/activity', {
          method: 'POST',
          headers: apiHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            kind: String(kind),
            action: String(action),
            target: String(target),
            detail: detail ? String(detail) : ''
          })
        })
          .then(function(r) { return r.ok ? r.json() : null; })
          .then(function(d) {
            if (d && d.sessionId && !portalSessionId) {
              portalSessionId = d.sessionId;
            }
          })
          .catch(function() {});
      } catch {}
    }

    function startOwnerAutoRefresh() {
      stopOwnerAutoRefresh();
      if (!ownerAutoRefreshEnabled || !ownerBearerToken) return;
      ownerAutoRefreshTimer = setInterval(function() {
        const ownerView = document.getElementById('viewOwner');
        if (ownerBearerToken && ownerView && !ownerView.classList.contains('hidden')) {
          refreshOwnerDashboard();
        }
      }, 4000);
    }

    function stopOwnerAutoRefresh() {
      if (ownerAutoRefreshTimer) {
        clearInterval(ownerAutoRefreshTimer);
        ownerAutoRefreshTimer = null;
      }
    }

    function toggleOwnerAutoRefresh() {
      ownerAutoRefreshEnabled = !ownerAutoRefreshEnabled;
      const btn = document.getElementById('ownerAutoRefreshBtn');
      const txt = document.getElementById('ownerAutoRefreshText');
      if (ownerAutoRefreshEnabled) {
        if (btn) btn.className = 'px-3 py-1.5 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 text-xs font-semibold transition flex items-center gap-1.5';
        if (txt) txt.textContent = 'Live: ON (4s)';
        startOwnerAutoRefresh();
      } else {
        if (btn) btn.className = 'px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-slate-400 text-xs font-semibold transition flex items-center gap-1.5';
        if (txt) txt.textContent = 'Live: Paused';
        stopOwnerAutoRefresh();
      }
    }

    function setOwnerActivityFilter(kind, btnEl) {
      ownerActivityFilter = kind || 'all';
      document.querySelectorAll('.owner-act-tab').forEach(function(el) {
        el.className = 'owner-act-tab px-2.5 py-1 rounded-lg text-slate-400 hover:text-white whitespace-nowrap shrink-0';
      });
      if (btnEl) {
        btnEl.className = 'owner-act-tab px-2.5 py-1 rounded-lg bg-amber-600 text-white whitespace-nowrap shrink-0';
      }
      loadOwnerActivity();
    }

    function refreshOwnerDashboard() {
      loadOwnerOverview();
      loadOwnerActivity();
    }

    async function refreshOwnerStatus() {
      if (IS_STATIC_HOST) {
        const sub = document.getElementById('ownerAuthSubtitle');
        if (sub) {
          sub.textContent = 'Owner backend console requires running the Node server (npm start).';
        }
        return;
      }
      try {
        const res = await fetch('/api/owner/status', { headers: ownerHeaders(false) });
        const data = await res.json();
        ownerNeedsInitialClaim = Boolean(data.needsInitialClaim);
        if (data.expectedUsername) ownerExpectedUsername = data.expectedUsername;

        const authCard = document.getElementById('ownerAuthCard');
        const consoleCard = document.getElementById('ownerConsoleCard');

        if (data.authenticated && ownerBearerToken) {
          updateOwnerHeaderUI(true, data.username || 'Owner');
          if (authCard) authCard.classList.add('hidden');
          if (consoleCard) consoleCard.classList.remove('hidden');
          const nameEl = document.getElementById('ownerConsoleUsername');
          const modeEl = document.getElementById('ownerAuthModeLabel');
          if (nameEl) nameEl.textContent = data.username || 'Owner';
          if (modeEl) modeEl.textContent = data.authMode === 'env' ? 'Environment Secret' : 'Claimed Session';
          refreshOwnerDashboard();
          startOwnerAutoRefresh();
        } else {
          if (!data.authenticated) ownerBearerToken = '';
          stopOwnerAutoRefresh();
          updateOwnerHeaderUI(false, '');
          if (consoleCard) consoleCard.classList.add('hidden');
          if (authCard) authCard.classList.remove('hidden');
          renderOwnerAuthMode();
        }
      } catch {}
    }

    async function handleOwnerAuthSubmit(e) {
      e.preventDefault();
      setOwnerAuthError('');
      const username = (document.getElementById('ownerUsernameInput').value || '').trim();
      const password = document.getElementById('ownerPasswordInput').value || '';
      const confirmPwd = document.getElementById('ownerConfirmInput').value || '';

      if (ownerNeedsInitialClaim) {
        if (password.length < 8) {
          setOwnerAuthError('Choose a password with at least 8 characters.');
          return;
        }
        if (password !== confirmPwd) {
          setOwnerAuthError('Password confirmation does not match.');
          return;
        }
      }

      const btn = document.getElementById('ownerAuthSubmitBtn');
      if (btn) btn.disabled = true;

      try {
        const endpoint = ownerNeedsInitialClaim ? '/api/owner/claim' : '/api/owner/login';
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username, password })
        });
        const data = await res.json();
        if (!res.ok || !data.token) {
          if (data && data.needsInitialClaim) {
            ownerNeedsInitialClaim = true;
            renderOwnerAuthMode();
          }
          setOwnerAuthError((data && data.error) || 'Owner sign-in failed.');
          return;
        }

        ownerBearerToken = data.token;
        ownerNeedsInitialClaim = false;
        document.getElementById('ownerPasswordInput').value = '';
        document.getElementById('ownerConfirmInput').value = '';
        setOwnerAuthError('');
        await refreshOwnerStatus();
      } catch {
        setOwnerAuthError('Network error communicating with server.');
      } finally {
        if (btn) btn.disabled = false;
      }
    }

    async function loadOwnerOverview() {
      if (!ownerBearerToken) return;
      try {
        const res = await fetch('/api/owner/overview', { headers: ownerHeaders(false) });
        if (res.status === 401) {
          ownerBearerToken = '';
          await refreshOwnerStatus();
          return;
        }
        const data = await res.json();
        const s1 = document.getElementById('ownerStatSessions');
        const s2 = document.getElementById('ownerStatRoblox');
        const s3 = document.getElementById('ownerStatOwnerSessions');
        const s4 = document.getElementById('ownerStatActions');
        const annInput = document.getElementById('ownerAnnouncementInput');
        if (s1) s1.textContent = String(data.portalSessions || 0);
        if (s2) s2.textContent = String(data.robloxSignedInCount || 0);
        if (s3) s3.textContent = String(data.activeOwnerSessions || 0);
        if (s4) s4.textContent = String(data.activityCount || 0);
        if (annInput && data.config && typeof data.config.announcement === 'string') {
          annInput.value = data.config.announcement;
        }
      } catch {}
    }

    function getKindBadgeStyle(kind) {
      if (kind === 'search') return 'bg-sky-500/15 text-sky-300 border-sky-500/30';
      if (kind === 'play') return 'bg-amber-500/15 text-amber-300 border-amber-500/30';
      if (kind === 'movie') return 'bg-purple-500/15 text-purple-300 border-purple-500/30';
      if (kind === 'browse') return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30';
      if (kind === 'roblox') return 'bg-rose-500/15 text-rose-300 border-rose-500/30';
      return 'bg-slate-700/60 text-slate-300 border-slate-600/50';
    }

    function renderOwnerActivityFeed(data) {
      const visitorsWrap = document.getElementById('ownerActiveVisitors');
      const listWrap = document.getElementById('ownerActivityList');
      if (visitorsWrap) {
        visitorsWrap.innerHTML = '';
        const visitors = Array.isArray(data.activeVisitors) ? data.activeVisitors : [];
        if (visitors.length === 0) {
          const empty = document.createElement('span');
          empty.className = 'text-xs text-slate-500';
          empty.textContent = 'No active visitor sessions yet.';
          visitorsWrap.appendChild(empty);
        } else {
          visitors.forEach(function(v) {
            const chip = document.createElement('div');
            chip.className = 'px-2.5 py-1.5 rounded-xl bg-slate-900 border border-slate-800 text-[11px] flex items-center gap-2 max-w-full';
            const dot = document.createElement('span');
            dot.className = 'w-1.5 h-1.5 rounded-full shrink-0 ' + (v.isRobloxSignedIn ? 'bg-rose-400' : 'bg-emerald-400');
            const name = document.createElement('span');
            name.className = 'font-bold text-slate-200 truncate';
            name.textContent = v.actor || 'Visitor';
            const summary = document.createElement('span');
            summary.className = 'text-slate-400 truncate max-w-[200px]';
            summary.textContent = v.lastTarget ? (v.lastAction + ': ' + v.lastTarget) : v.lastAction;
            chip.appendChild(dot);
            chip.appendChild(name);
            chip.appendChild(summary);
            visitorsWrap.appendChild(chip);
          });
        }
      }

      if (listWrap) {
        listWrap.innerHTML = '';
        const events = Array.isArray(data.events) ? data.events : [];
        if (events.length === 0) {
          const emptyRow = document.createElement('div');
          emptyRow.className = 'p-5 text-center text-xs text-slate-500';
          emptyRow.textContent = 'No matching visitor activity recorded yet.';
          listWrap.appendChild(emptyRow);
          return;
        }

        events.forEach(function(ev) {
          const row = document.createElement('div');
          row.className = 'px-3.5 py-2.5 flex flex-wrap sm:flex-nowrap items-center justify-between gap-2.5 hover:bg-slate-900/90 transition';

          const left = document.createElement('div');
          left.className = 'flex items-center gap-2.5 min-w-0 flex-1';

          const badge = document.createElement('span');
          badge.className = 'px-2 py-0.5 rounded-md border text-[10px] font-bold uppercase tracking-wide shrink-0 ' + getKindBadgeStyle(ev.kind);
          badge.textContent = ev.kind || 'tab';

          const textCol = document.createElement('div');
          textCol.className = 'min-w-0 flex-1';

          const topLine = document.createElement('div');
          topLine.className = 'text-xs text-white font-semibold truncate';
          topLine.textContent = (ev.action || 'Action') + ': ' + (ev.target || '');

          const subLine = document.createElement('div');
          subLine.className = 'text-[11px] text-slate-400 truncate';
          subLine.textContent = ev.detail ? (ev.actor + ' · ' + ev.detail) : ev.actor;

          textCol.appendChild(topLine);
          textCol.appendChild(subLine);
          left.appendChild(badge);
          left.appendChild(textCol);

          const timeEl = document.createElement('span');
          timeEl.className = 'font-slides-mono text-[11px] text-slate-500 shrink-0';
          try {
            timeEl.textContent = new Date(ev.ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
          } catch {
            timeEl.textContent = ev.ts || '';
          }

          row.appendChild(left);
          row.appendChild(timeEl);
          listWrap.appendChild(row);
        });
      }
    }

    async function loadOwnerActivity() {
      if (!ownerBearerToken) return;
      try {
        const searchEl = document.getElementById('ownerActivitySearch');
        const q = searchEl ? searchEl.value.trim() : '';
        const url = '/api/owner/activity?kind=' + encodeURIComponent(ownerActivityFilter) + '&q=' + encodeURIComponent(q);
        const res = await fetch(url, { headers: ownerHeaders(false) });
        if (res.status === 401) {
          ownerBearerToken = '';
          await refreshOwnerStatus();
          return;
        }
        const data = await res.json();
        renderOwnerActivityFeed(data);
        const s4 = document.getElementById('ownerStatActions');
        if (s4 && typeof data.totalAll === 'number') s4.textContent = String(data.totalAll);
      } catch {}
    }

    async function clearOwnerActivity() {
      if (!ownerBearerToken) return;
      try {
        const res = await fetch('/api/owner/activity/clear', {
          method: 'POST',
          headers: ownerHeaders(false)
        });
        if (res.status === 401) {
          ownerBearerToken = '';
          await refreshOwnerStatus();
          return;
        }
        refreshOwnerDashboard();
      } catch {}
    }

    async function saveOwnerSettings(e) {
      e.preventDefault();
      if (!ownerBearerToken) return;
      const annInput = document.getElementById('ownerAnnouncementInput');
      const fb = document.getElementById('ownerSettingsFeedback');
      const announcement = annInput ? annInput.value.trim() : '';
      try {
        const res = await fetch('/api/owner/settings', {
          method: 'POST',
          headers: ownerHeaders(true),
          body: JSON.stringify({ announcement })
        });
        const data = await res.json();
        if (res.status === 401) {
          ownerBearerToken = '';
          await refreshOwnerStatus();
          return;
        }
        if (!res.ok) {
          if (fb) {
            fb.className = 'text-xs font-medium text-rose-300';
            fb.textContent = (data && data.error) || 'Failed to save announcement.';
            fb.classList.remove('hidden');
          }
          return;
        }
        applyPortalAnnouncement(data.config ? data.config.announcement : '');
        if (fb) {
          fb.className = 'text-xs font-medium text-emerald-300';
          fb.textContent = announcement ? 'Announcement updated for all portal visitors.' : 'Announcement banner cleared.';
          fb.classList.remove('hidden');
        }
      } catch {}
    }

    function clearOwnerAnnouncement() {
      const annInput = document.getElementById('ownerAnnouncementInput');
      if (annInput) annInput.value = '';
      saveOwnerSettings({ preventDefault: function() {} });
    }

    async function ownerLogout() {
      try {
        if (ownerBearerToken) {
          await fetch('/api/owner/logout', {
            method: 'POST',
            headers: ownerHeaders(false)
          });
        }
      } catch {}
      stopOwnerAutoRefresh();
      ownerBearerToken = '';
      await refreshOwnerStatus();
    }

    // Initialize
    document.getElementById('totalGameCount').textContent = String(allCatalogGames.length);
    renderGames();
    loadFullGnMathCatalog();

    async function initSession() {
      if (!IS_STATIC_HOST) {
        try {
          const res = await fetch('/api/roblox/session', { headers: apiHeaders() });
          const data = await res.json();
          if (data.sessionId) portalSessionId = data.sessionId;
          if (data.isLoggedIn && data.user) {
            updateUserState(data.user, data.sessionId);
          }
        } catch {}
        refreshOwnerStatus();
        refreshPortalAnnouncement();
      }

      const params = new URLSearchParams(window.location.search);
      if (IS_STATIC_HOST || params.get('mode') === 'student_games') {
        switchMainTab('games');
      }
    }

    initSession();
  </script>
</body>
</html>`;
  if (staticMode) {
    html = html.replace(/\/src\/assets\/images\//g, './assets/images/');
  }
  return html;
}

// Main Web Application UI
app.use((req: Request, res: Response) => {
  if (req.path === '/' || req.path === '/index.html') {
    const mode = req.query.mode;
    if (mode === 'student_games' || mode === 'portal' || mode === 'app') {
      res.type('html').send(renderPortalAppHtml({ staticMode: false }));
    } else {
      renderDeltaMathLandingPage(req, res);
    }
  } else {
    let fallbackBase = 'https://www.roblox.com';
    const ref = req.headers.referer;
    if (ref) {
      try {
        const refUrl = new URL(ref);
        const proxiedTarget = refUrl.searchParams.get('url');
        if (proxiedTarget) {
          const parsedTarget = isSafePublicUrl(proxiedTarget);
          if (parsedTarget) fallbackBase = parsedTarget.origin;
        }
      } catch {
        // default to roblox
      }
    }
    proxyRequestHandler(`${fallbackBase}${req.originalUrl}`, req, res);
  }
});

// Create HTTP server and mount Wisp WebSocket route
const server = http.createServer(app);

server.on('upgrade', (req, socket, head) => {
  if (req.url && req.url.startsWith('/wisp')) {
    wispServer.routeRequest(req, socket, head);
  }
});

if (process.env.QX_EXPORT_ONLY !== '1') {
  server.listen(PORT, '0.0.0.0', () => {
    console.log(`QuantumX Portal Server listening on http://0.0.0.0:${PORT}`);
  });
}
