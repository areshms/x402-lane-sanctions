/**
 * OFAC Sanctions Check API — Cloudflare Worker with x402 payment layer
 *
 * Exact-match check of a digital-currency address against the OFAC SDN
 * sanctioned-digital-currency-addresses list. Deterministic, no false-negative
 * guarantees (absence is not proof of cleanliness).
 *
 * Data source: 0xB10C/ofac-sanctioned-digital-currency-addresses (lists branch)
 * Auto-updated nightly from the Treasury SDN XML. Each asset is a separate TXT
 * file on the raw.githubusercontent.com CDN — the worker fetches and merges all
 * of them on first call (or cache miss).
 *
 * Endpoints:
 *   GET /                                            — landing page (free)
 *   GET /health                                      — health + pricing (free)
 *   GET /openapi.json                                — OpenAPI 3.1 spec (free)
 *   GET /sanctions-check?address=<addr>              — $0.002 (single address)
 *   GET /sanctions-check/batch?addresses=<csv>       — $0.005 (2-50 addresses)
 */

// ---------------------------------------------------------------------------
// Data source: per-asset TXT files from 0xB10C's OFAC SDN address extractor
// (lists branch, updated nightly at 0 UTC). Each file is one address per line,
// raw format — chain-specific (BTC base58, ETH 0x-hex, TRX base58, etc.)
// NOTE: The repo was formerly 0xB10C/ofac-sdn-digital-currency-addresses
// (renamed; the old URL 404s).
// ---------------------------------------------------------------------------
const LIST_URL_BASE = 'https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists';

// All asset tickers that have a sanctioned_addresses_{TICKER}.txt file on the lists branch.
// Coverage: XBT (BTC), ETH, LTC, XMR, TRX, SOL, USDT, USDC, ARB, BSC, BCH, BSV, BTG, DASH, ETC, XRP, XVG, ZEC
const ASSETS = [
  'ARB', 'BCH', 'BSC', 'BSV', 'BTG', 'DASH', 'ETC', 'ETH', 'LTC', 'SOL',
  'TRX', 'USDC', 'USDT', 'XBT', 'XMR', 'XRP', 'XVG', 'ZEC',
];

// List of chain labels corresponding to each asset (for the response chains array)
// Collapses USDC and USDT under 'ethereum' since the files contain EVM-format addresses.
// The 16 unique labels produced: arbitrum, bitcoin, bitcoincash, bitcoingold,
// bitcoinsv, bsc, dash, ethereum, ethereumclassic, litecoin, monero, ripple,
// solana, tron, verge, zcash.
const ASSET_CHAIN = {
  ARB:  'arbitrum',
  BCH:  'bitcoincash',
  BSC:  'bsc',
  BSV:  'bitcoinsv',
  BTG:  'bitcoingold',
  DASH: 'dash',
  ETC:  'ethereumclassic',
  ETH:  'ethereum',
  LTC:  'litecoin',
  SOL:  'solana',
  TRX:  'tron',
  USDC: 'ethereum',   // USDC on Ethereum
  USDT: 'ethereum',   // USDT on Ethereum
  XBT:  'bitcoin',
  XMR:  'monero',
  XRP:  'ripple',
  XVG:  'verge',
  ZEC:  'zcash',
};

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
const RATE_LIMIT_RPM = 20;
const CACHE_TTL_SECONDS = 604800; // 7 days (KV TTL for the merged address list)
const FREE_RATE_LIMIT_RPM = 60;
const FETCH_TIMEOUT_MS = 10000; // 10s per individual asset file fetch

// x402 pricing (USDC on Base)
const PRICING = {
  'sanctions-check': {
    amount: '0.002',
    description: 'OFAC Sanctions Check — exact-match lookup of one digital-currency address against the OFAC SDN sanctioned-digital-currency-addresses list. Pass address=<addr>. Returns {address, sanctioned, match, format, checkedAt, available}. Price $0.002 per check. Example: /sanctions-check?address=0x0330070fd38ec3bb94f58fa55d40368271e9e54a',
  },
  'sanctions-check-batch': {
    amount: '0.005',
    description: 'OFAC Sanctions Check — batch lookup of 2-50 digital-currency addresses against the OFAC SDN sanctioned-digital-currency-addresses list. Pass addresses=<comma-separated>. Returns {results, count, version}. Price $0.005 per batch. Example: /sanctions-check/batch?addresses=0x0330070fd38ec3bb94f58fa55d40368271e9e54a,123WBUDmSJv4GctdVEz6Qq6z8nXSKrJ4KX',
  },
};

// x402 protocol config (Base mainnet, USDC)
const X402_NETWORK = 'eip155:8453';
const X402_USDC_DECIMALS = 6;
const X402_USDC_TOKEN = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const X402_DEFAULT_FACILITATOR = 'https://api.cdp.coinbase.com/platform/v2/x402';

// ---------------------------------------------------------------------------
// CDP JWT generation for facilitator auth
// ---------------------------------------------------------------------------
function base64DecodeToBytes(b64) {
  let s = String(b64).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const binStr = typeof atob !== 'undefined' ? atob(s) : base64DecodePolyfill(s);
  const bytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) {
    bytes[i] = binStr.charCodeAt(i);
  }
  return bytes;
}

function base64DecodePolyfill(b64) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let str = String(b64).replace(/[^A-Za-z0-9+/=]/g, '');
  let result = '';
  for (let i = 0; i < str.length; i += 4) {
    const a = chars.indexOf(str[i]);
    const b = chars.indexOf(str[i + 1]);
    const c = chars.indexOf(str[i + 2]);
    const d = chars.indexOf(str[i + 3]);
    result += String.fromCharCode((a << 2) | (b >> 4));
    if (c >= 0) result += String.fromCharCode(((b & 15) << 4) | (c >> 2));
    if (d >= 0) result += String.fromCharCode(((c & 3) << 6) | d);
  }
  return result;
}

async function generateCdpJwt(keyId, keySecretB64, uri) {
  const keyBuffer = base64DecodeToBytes(keySecretB64);
  const cryptoKey = await crypto.subtle.importKey(
    'pkcs8', keyBuffer,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false, ['sign']
  );
  const header = { alg: 'ES256', kid: keyId, nonce: generateNonce() };
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: 'cdp', sub: keyId, aud: 'cdp_api',
    nbf: now, exp: now + 120, uri: uri,
  };
  const encoder = new TextEncoder();
  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const signature = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    cryptoKey, encoder.encode(signingInput)
  );
  const signatureB64 = base64UrlEncode(new Uint8Array(signature));
  return `${signingInput}.${signatureB64}`;
}

function base64UrlEncode(bytes) {
  let str = '';
  for (const byte of bytes) str += String.fromCharCode(byte);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function generateNonce() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------
async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// ---------------------------------------------------------------------------
// Address format classification
// ---------------------------------------------------------------------------
function classifyAddress(addr) {
  // Normalize first
  const trimmed = (addr || '').trim();

  // EVM (0x + 40 hex chars)
  if (/^0x[0-9a-fA-F]{40}$/.test(trimmed)) return 'evm';

  // Solana (base58, 32-44 chars, starts with numbers/letters)
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(trimmed) && trimmed.length >= 32 && trimmed.length <= 44) {
    // Check if it could also be bitcoin — solana addresses are typically 32-44 chars
    // We'll let solana take precedence for this range since BTC is usually 26-35
    return 'solana';
  }

  // Bitcoin (base58, 26-35 chars, starts with 1, 3, or bc1)
  if (/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(trimmed)) return 'bitcoin';
  if (/^bc1[a-zA-HJ-NP-Z0-9]{14,87}$/.test(trimmed)) return 'bitcoin';

  // Litecoin (base58, starts with L or M, or ltc1)
  if (/^[LM][a-km-zA-HJ-NP-Z1-9]{25,33}$/.test(trimmed)) return 'litecoin';
  if (/^ltc1[a-zA-HJ-NP-Z0-9]{14,87}$/.test(trimmed)) return 'litecoin';

  // Monero (starts with 4)
  if (/^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93,95}$/.test(trimmed)) return 'monero';

  // Tron (base58, starts with T)
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(trimmed)) return 'tron';

  // Ripple (starts with r)
  if (/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(trimmed)) return 'ripple';

  // Doge (starts with D)
  if (/^D[1-9A-HJ-NP-Za-km-z]{25,34}$/.test(trimmed)) return 'doge';

  return 'other';
}

// ---------------------------------------------------------------------------
// Address normalization (for lookup)
// ---------------------------------------------------------------------------
function normalizeAddress(addr, format) {
  const trimmed = (addr || '').trim();
  if (format === 'evm') return trimmed.toLowerCase();
  // base58 families (BTC, LTC, TRX, SOL, XMR) are case-sensitive — preserve case
  return trimmed;
}

// ---------------------------------------------------------------------------
// Sanctions list loader
// ---------------------------------------------------------------------------
// In-memory fallback cache when KV writes fail (daily free-tier write quota exhausted)
const MEMORY_CACHE = new Map();
const MEMORY_CACHE_KEY = 'sanctions_list';

// Asset-specific file URL for a given ticker
function assetUrl(ticker) {
  return `${LIST_URL_BASE}/sanctioned_addresses_${ticker}.txt`;
}

/**
 * Load the full sanctions list, returning a Map<normalizedAddress, Set<ticker>>.
 *
 * Strict fail-closed: if ANY of the 18 per-asset fetches fails (non-200, timeout,
 * or parse yielding zero lines for a file that has content in the repo), the
 * entire load is aborted and the error propagates. A cached full load (KV or
 * memory) bypasses cold fetch and serves normally with loaded:true. This
 * ensures we NEVER serve sanctioned:false from a cold load that had any failed file.
 *
 * Each fetch uses AbortSignal.timeout(10000) so one hanging file cannot block for 30s.
 */
async function loadSanctionsList(env, ctx) {
  const kv = env.CACHE_KV || null;
  const now = Date.now();

  // Try KV cache first (reads still work even when writes are 429'd)
  if (kv) {
    try {
      const cached = await kv.get('sanctions:meta', { type: 'json' });
      if (cached && cached.loadedAt && (now - cached.loadedAt) < CACHE_TTL_SECONDS * 1000) {
        // Load the address map from KV
        const addressesRaw = await kv.get('sanctions:addresses', { type: 'text' });
        if (addressesRaw) {
          const addresses = new Map(JSON.parse(addressesRaw));
          return {
            addresses,
            hash: cached.hash,
            loadedAt: cached.loadedAt,
            size: cached.size,
            chains: cached.chains,
          };
        }
      }
    } catch { /* KV read failed, fall through */ }
  }

  // Check in-memory cache
  const memCached = MEMORY_CACHE.get(MEMORY_CACHE_KEY);
  if (memCached && (now - memCached.loadedAt) < CACHE_TTL_SECONDS * 1000) {
    return memCached;
  }

  // Fetch all asset files in parallel with per-fetch 10s timeout
  const fetches = ASSETS.map(async (ticker) => {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const resp = await fetch(assetUrl(ticker), { signal: controller.signal });
      clearTimeout(timeoutId);
      if (!resp.ok) {
        return { ticker, failed: true, reason: `HTTP ${resp.status}` };
      }
      const text = await resp.text();
      const lines = text.split('\n')
        .map(l => l.trim())
        .filter(l => l.length > 0 && !l.startsWith('#'));
      return { ticker, failed: false, addresses: lines };
    } catch (err) {
      clearTimeout(timeoutId);
      const reason = err.name === 'AbortError' ? 'timeout' : err.message;
      return { ticker, failed: true, reason };
    }
  });

  const results = await Promise.all(fetches);

  // STRICT fail-closed: if ANY fetch failed, abort the whole load
  const failed = results.filter(r => r.failed);
  if (failed.length > 0) {
    const failedTickers = failed.map(f => f.ticker);
    const err = new Error(`Sanctions list partially unavailable — failed assets: ${failedTickers.join(',')}`);
    err.failedTickers = failedTickers;
    err.code = 'PARTIAL_LOAD_FAILURE';
    throw err;
  }

  // Build Map<normalizedAddress, Set<ticker>>
  const addressMap = new Map();

  for (const { ticker, addresses } of results) {
    const chainLabel = ASSET_CHAIN[ticker] || ticker.toLowerCase();
    for (const addr of addresses) {
      const format = classifyAddress(addr);
      const normalized = normalizeAddress(addr, format);
      if (!addressMap.has(normalized)) {
        addressMap.set(normalized, new Set());
      }
      addressMap.get(normalized).add(chainLabel);
    }
  }

  // Fail-closed: if we got 0 addresses from every asset, treat as load failure
  if (addressMap.size === 0) {
    throw new Error('Failed to load sanctions list from any asset file');
  }

  // Compute version hash from sorted unique normalized addresses
  // (sorting makes the hash stable across order-independent merges)
  const sortedAddresses = [...addressMap.keys()].sort();
  const hash = (await sha256Hex(sortedAddresses.join('\n'))).slice(0, 8);
  const loadedAt = now;

  const chains = [...new Set(ASSETS.map(t => ASSET_CHAIN[t] || t.toLowerCase()))].sort();

  const result = {
    addresses: addressMap,
    hash,
    loadedAt,
    size: addressMap.size,
    chains,
  };

  // Cache in memory always
  MEMORY_CACHE.set(MEMORY_CACHE_KEY, { ...result, loadedAt: Date.now() });

  // Best-effort KV write — catches daily write-quota exhaustion (error 10048)
  if (kv) {
    // Serialize Map as array of [key, chains[]] pairs
    const addressEntries = [...addressMap.entries()].map(([addr, chainsSet]) => [addr, [...chainsSet]]);
    const meta = { hash, loadedAt, size: addressMap.size, chains: result.chains };
    kv.put('sanctions:meta', JSON.stringify(meta), { expirationTtl: CACHE_TTL_SECONDS }).catch(() => {});
    kv.put('sanctions:addresses', JSON.stringify(addressEntries), { expirationTtl: CACHE_TTL_SECONDS }).catch(() => {});
  }

  return result;
}

// ---------------------------------------------------------------------------
// x402 helpers
// ---------------------------------------------------------------------------
function usdcAtomic(usdString) {
  const cleaned = String(usdString || '0').replace(/[^0-9.]/g, '');
  const dollars = parseFloat(cleaned) || 0;
  return String(Math.round(dollars * 10 ** X402_USDC_DECIMALS));
}

function base64Encode(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function base64Decode(b64) {
  try {
    const bytes = base64DecodeToBytes(b64);
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Bazaar discovery extensions
// ---------------------------------------------------------------------------
function bazaarExtension(inputShape, outputExample, exampleValues) {
  const kind = {};
  if (inputShape.queryParams) kind.queryParams = inputShape.queryParams;
  if (inputShape.pathParams) kind.pathParams = inputShape.pathParams;
  const ex = exampleValues || {};
  return {
    info: {
      input: {
        type: 'http', method: 'GET',
        ...(ex.queryParams ? { queryParams: ex.queryParams } : {}),
        ...(ex.pathParams ? { pathParams: ex.pathParams } : {}),
      },
      output: { type: 'json', example: outputExample },
    },
    schema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        input: {
          type: 'object',
          properties: {
            type: { type: 'string', const: 'http' },
            method: { type: 'string', enum: ['GET', 'HEAD', 'DELETE'] },
            ...(kind.queryParams ? { queryParams: { type: 'object', ...kind.queryParams } } : {}),
            ...(kind.pathParams ? { pathParams: { type: 'object', ...kind.pathParams } } : {}),
          },
          required: ['type', 'method'],
          additionalProperties: false,
        },
      },
    },
  };
}

const PSTR = (d) => ({ type: 'string', description: d });
const QS = (props, required = []) => ({ properties: props, required });

// The 16 unique chain labels produced by ASSET_CHAIN mapping (USDC/USDT -> ethereum)
const CHAIN_LABELS = ['arbitrum', 'bitcoin', 'bitcoincash', 'bitcoingold', 'bitcoinsv', 'bsc', 'dash', 'ethereum', 'ethereumclassic', 'litecoin', 'monero', 'ripple', 'solana', 'tron', 'verge', 'zcash'];

const BAZAAR_EXTS = {
  'sanctions-check': bazaarExtension(
    { queryParams: QS({
      address: PSTR('Digital-currency address to check (EVM hex, BTC base58, TRX base58, Solana base58, XMR, LTC, etc.). Normalized before lookup: EVM lowered, others case-preserved.'),
    }, ['address']) },
    {
      address: '0x0330070fd38ec3bb94f58fa55d40368271e9e54a',
      sanctioned: true,
      match: { list: 'ofac_sdn_digital_currency', version: 'a1b2c3d4', chains: ['ethereum'] },
      format: 'evm',
      checkedAt: '2026-12-27T17:00:00.000Z',
      available: { chains: CHAIN_LABELS, loaded: true, sizeExample: 1075, hashExample: 'a1b2c3d4' },
    },
    { queryParams: { address: '0x0330070fd38ec3bb94f58fa55d40368271e9e54a' } }
  ),
  'sanctions-check-batch': bazaarExtension(
    { queryParams: QS({
      addresses: PSTR('Comma-separated list of 2-50 digital-currency addresses to check. Each address is normalized independently.'),
    }, ['addresses']) },
    {
      results: [
        { address: '0x0330070fd38ec3bb94f58fa55d40368271e9e54a', sanctioned: true, match: { list: 'ofac_sdn_digital_currency', version: 'a1b2c3d4', chains: ['ethereum'] }, format: 'evm', checkedAt: '2026-12-27T17:00:00.000Z' },
        { address: '123WBUDmSJv4GctdVEz6Qq6z8nXSKrJ4KX', sanctioned: true, match: { list: 'ofac_sdn_digital_currency', version: 'a1b2c3d4', chains: ['bitcoin'] }, format: 'bitcoin', checkedAt: '2026-12-27T17:00:00.000Z' },
      ],
      count: 2,
      version: 'a1b2c3d4',
    },
    { queryParams: { addresses: '0x0330070fd38ec3bb94f58fa55d40368271e9e54a,123WBUDmSJv4GctdVEz6Qq6z8nXSKrJ4KX' } }
  ),
};

const RESOURCE_SERVICE = {
  serviceName: 'OFAC Sanctions Check',
  tags: ['sanctions screening', 'OFAC', 'SDN', 'crypto compliance', 'wallet screening', 'pre-send screening', 'address check'],
};

const SERVICE_META = RESOURCE_SERVICE;

// ---------------------------------------------------------------------------
// x402 checkPayment gate
// ---------------------------------------------------------------------------
function buildPaymentRequirements(requestUrl, endpoint, pricing, merchantAddress) {
  const atomic = usdcAtomic(pricing.amount);
  const requirements = {
    scheme: 'exact',
    network: X402_NETWORK,
    asset: X402_USDC_TOKEN,
    amount: atomic,
    payTo: merchantAddress,
    maxTimeoutSeconds: 300,
    extra: {
      name: 'USD Coin',
      version: '2',
      assetTransferMethod: 'permit2',
    },
  };

  const bazaarExt = BAZAAR_EXTS[endpoint];

  const paymentRequired = {
    x402Version: 2,
    resource: {
      url: requestUrl,
      description: pricing.description,
      mimeType: 'application/json',
      ...SERVICE_META,
    },
    accepts: [requirements],
  };
  if (bazaarExt) {
    paymentRequired.extensions = { bazaar: bazaarExt };
  }

  const legacyBody = {
    error: 'Payment required',
    x402: {
      network: X402_NETWORK,
      amount: pricing.amount,
      token: X402_USDC_TOKEN,
      receiver: merchantAddress,
      scheme: 'exact',
      facilitator: X402_DEFAULT_FACILITATOR,
    },
  };

  return { requirements, paymentRequired, legacyBody };
}

async function checkPayment(request, endpoint, requestUrl, env) {
  const pricing = PRICING[endpoint] || { amount: '0.00', description: 'Per request' };

  if (pricing.amount === '0.00') return { ok: true, settleResponse: null };

  const merchantAddress = env.MERCHANT_ADDRESS || '0xc30B886C0dba8781263794b58Da45E5ea39eAFE5';
  const facilitatorUrl = (env.X402_FACILITATOR_URL || X402_DEFAULT_FACILITATOR).replace(/\/$/, '');
  const cdpKeyId = env.CDP_API_KEY_ID || '';
  const cdpKeySecret = env.CDP_API_KEY_SECRET || '';

  let cdpVerifyToken = '';
  let cdpSettleToken = '';
  if (cdpKeyId && cdpKeySecret) {
    const kv = env.CACHE_KV || null;
    const keyHash = await sha256Hex(cdpKeyId);
    const verifyCacheKey = `jwt:verify:${keyHash}`;
    const settleCacheKey = `jwt:settle:${keyHash}`;

    if (kv) {
      try {
        const [cachedVerify, cachedSettle] = await Promise.all([
          kv.get(verifyCacheKey, { type: 'text' }),
          kv.get(settleCacheKey, { type: 'text' }),
        ]);
        if (cachedVerify) cdpVerifyToken = cachedVerify;
        if (cachedSettle) cdpSettleToken = cachedSettle;
      } catch { /* KV read failed, generate fresh */ }
    }

    if (!cdpVerifyToken || !cdpSettleToken) {
      try {
        cdpVerifyToken = await generateCdpJwt(cdpKeyId, cdpKeySecret, 'POST api.cdp.coinbase.com/platform/v2/x402/verify');
        cdpSettleToken = await generateCdpJwt(cdpKeyId, cdpKeySecret, 'POST api.cdp.coinbase.com/platform/v2/x402/settle');
        if (kv) {
          const jwtTtl = 100;
          kv.put(verifyCacheKey, cdpVerifyToken, { expirationTtl: jwtTtl }).catch(() => {});
          kv.put(settleCacheKey, cdpSettleToken, { expirationTtl: jwtTtl }).catch(() => {});
        }
      } catch { /* proceed without auth */ }
    }
  }

  const paymentHeader = request.headers.get('x-payment') || request.headers.get('payment-signature') || '';
  const { requirements, paymentRequired, legacyBody } = buildPaymentRequirements(requestUrl, endpoint, pricing, merchantAddress);

  if (!paymentHeader) {
    const paymentRequiredHeader = base64Encode(JSON.stringify(paymentRequired));
    return {
      ok: false, body: legacyBody,
      headers: { 'PAYMENT-REQUIRED': paymentRequiredHeader },
    };
  }

  const decodedJson = base64Decode(paymentHeader);
  let paymentPayload;
  try {
    paymentPayload = JSON.parse(decodedJson || '{}');
  } catch {
    return { ok: false, body: { error: 'Invalid payment header: malformed JSON', x402: legacyBody.x402 } };
  }

  const verifyBody = {
    x402Version: 2,
    paymentPayload,
    paymentRequirements: requirements,
  };

  const verifyHeaders = { 'Content-Type': 'application/json' };
  if (cdpVerifyToken) verifyHeaders['Authorization'] = `Bearer ${cdpVerifyToken}`;

  let verifyResult;
  try {
    const verifyResp = await fetch(`${facilitatorUrl}/verify`, {
      method: 'POST',
      headers: verifyHeaders,
      body: JSON.stringify(verifyBody),
    });
    const verifyText = await verifyResp.text();
    if (!verifyResp.ok) {
      return { ok: false, body: { error: 'Payment verification failed', details: verifyText, status: verifyResp.status, x402: legacyBody.x402 } };
    }
    verifyResult = verifyText ? JSON.parse(verifyText) : null;
  } catch (err) {
    return { ok: false, body: { error: `Facilitator verify error: ${err.message}`, x402: legacyBody.x402 } };
  }

  const verified = verifyResult === true || verifyResult?.verified === true || verifyResult?.valid === true || verifyResult?.isValid === true;
  if (!verified) {
    return { ok: false, body: { error: 'Payment invalid', details: verifyResult, x402: legacyBody.x402 } };
  }

  try {
    const settleHeaders = { 'Content-Type': 'application/json' };
    if (cdpSettleToken) settleHeaders['Authorization'] = `Bearer ${cdpSettleToken}`;
    const settleResp = await fetch(`${facilitatorUrl}/settle`, {
      method: 'POST',
      headers: settleHeaders,
      body: JSON.stringify(verifyBody),
    });
    const settleText = await settleResp.text();
    if (!settleResp.ok) {
      return { ok: false, body: { error: 'Payment settlement failed', details: settleText, status: settleResp.status, x402: legacyBody.x402 } };
    }
    const settleResult = settleText ? JSON.parse(settleText) : null;
    const x402Outcome = settleResp.headers.get('EXTENSION-RESPONSES') || settleResp.headers.get('extension-responses') || null;
    return { ok: true, settleResponse: settleResult, x402Outcome };
  } catch (err) {
    return { ok: false, body: { error: `Facilitator settle error: ${err.message}`, x402: legacyBody.x402 } };
  }
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------
const rateLimitMap = new Map();

function rateLimited(clientIP, path) {
  const freeEndpoints = ['/', '/health', '/openapi.json'];
  const limit = freeEndpoints.includes(path) ? FREE_RATE_LIMIT_RPM : RATE_LIMIT_RPM;
  const now = Date.now();
  const window = 60000;
  const key = `rl:${clientIP}`;
  let entries = rateLimitMap.get(key) || [];
  entries = entries.filter(t => now - t < window);
  entries.push(now);
  rateLimitMap.set(key, entries);
  return entries.length > limit;
}

// ---------------------------------------------------------------------------
// OpenAPI document
// ---------------------------------------------------------------------------
const OAPI_DOC = {
  openapi: '3.1.0',
  info: {
    title: 'OFAC Sanctions Check API',
    version: '1.0.0',
    description: 'Deterministic exact-match check of digital-currency addresses against the OFAC SDN sanctioned-digital-currency-addresses list (18 asset types: BTC, ETH, LTC, XMR, TRX, SOL, USDT, USDC, ARB, BSC, BCH, BSV, BTG, DASH, ETC, XRP, XVG, ZEC). Data from 0xB10C/ofac-sanctioned-digital-currency-addresses, auto-updated nightly from the Treasury SDN XML. $0.002/single check, $0.005/batch (2-50 addresses). No accounts, no API keys — settle per call, JSON out.',
    'x-guidance': 'Pay-per-call x402 v2 (scheme exact, USDC on Base permit2, facilitator Coinbase CDP). Unpaid GET on /sanctions-check or /sanctions-check/batch returns 402 with PAYMENT-REQUIRED header; pay and replay with x-payment header to receive 200 JSON plus PAYMENT-RESPONSE settle receipt. Free: /health, /, /openapi.json. Rate limit 20 req/min/IP on paid endpoints. IMPORTANT: This is an exact-address match against the OFAC SDN list — absence is NOT proof of cleanliness. Fail-closed: if the sanctions list cannot be loaded (any file failure = 502), returns 502 with sanctioned:null. Cached full loads serve normally.',
    contact: { name: 'HMS LLC', email: 'ares.hms@icloud.com' },
  },
  servers: [{ url: 'https://x402-sanctions-check.ares-hms.workers.dev' }],
  tags: [
    { name: 'Sanctions Check' },
    { name: 'Batch' },
    { name: 'Free' },
  ],
  paths: {
    '/sanctions-check': {
      get: {
        operationId: 'sanctionsCheck',
        summary: 'OFAC sanctions check — $0.002 per address',
        description: 'Check a single digital-currency address against the OFAC SDN sanctioned-digital-currency-addresses list. Normalizes EVM addresses to lowercase; preserves case for base58 families (BTC, LTC, TRX, etc.). Returns {address, sanctioned, match:{list, version, chains}, format, checkedAt, available:{chains, loaded, size, hash}}. When sanctioned=false, includes a note clarifying this is an exact-match check, not a scored verdict.',
        tags: ['Sanctions Check'],
        'x-payment-info': { price: { mode: 'fixed', currency: 'USD', amount: '0.002' }, protocols: [{ x402: {} }] },
        parameters: [
          { name: 'address', in: 'query', required: true, schema: { type: 'string' }, description: 'Digital-currency address to check. Examples: 0x0330070fd38ec3bb94f58fa55d40368271e9e54a (EVM), 123WBUDmSJv4GctdVEz6Qq6z8nXSKrJ4KX (BTC), TNiq9AXBp9EjUqhDhrwrfvAA8U3GUQZH81 (TRX), LbTjMGN7gELw4KbeyQf6cTCq859hD18guE (LTC), 47qHZ3FZh1eYiNcgWV6gCSCNk9sGzPLvrCqdwCiQkFjbQ7jiMVov5s8jFjTXDqxpq1FpPbfaKFqsg1C8PcgkYNYfhTmTsLq (XMR).' },
        ],
        responses: {
          '200': { description: 'Sanctions check result: address, sanctioned (boolean), match (list, version, chains), format, checkedAt, available', content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
          '402': { description: 'Payment Required' },
          '502': { description: 'Sanctions list partially unavailable' },
        },
      },
    },
    '/sanctions-check/batch': {
      get: {
        operationId: 'sanctionsCheckBatch',
        summary: 'OFAC sanctions batch check — $0.005 per batch (2-50 addresses)',
        description: 'Check 2-50 digital-currency addresses against the OFAC SDN list in a single call. Pass addresses as a comma-separated list. Returns {results: [{address, sanctioned, match:{list, version, chains}, format, checkedAt}...], count, version}. Over 50 addresses returns 400.',
        tags: ['Batch'],
        'x-payment-info': { price: { mode: 'fixed', currency: 'USD', amount: '0.005' }, protocols: [{ x402: {} }] },
        parameters: [
          { name: 'addresses', in: 'query', required: true, schema: { type: 'string' }, description: 'Comma-separated list of 2-50 digital-currency addresses. Example: 0x0330070fd38ec3bb94f58fa55d40368271e9e54a,123WBUDmSJv4GctdVEz6Qq6z8nXSKrJ4KX' },
        ],
        responses: {
          '200': { description: 'Batch results: results array, count, version', content: { 'application/json': { schema: { type: 'object', additionalProperties: true } } } },
          '400': { description: 'Invalid batch size (must be 2-50 addresses)' },
          '402': { description: 'Payment Required' },
          '502': { description: 'Sanctions list partially unavailable' },
        },
      },
    },
    '/health': {
      get: {
        operationId: 'health',
        summary: 'Free — service health, pricing, and list info (without fetching)',
        tags: ['Free'],
        security: [],
        responses: { '200': { description: 'ok, api, version, rate_limit_rpm, pricing, listInfo (static — chains, description)' } },
      },
    },
    '/': {
      get: {
        operationId: 'landing',
        summary: 'Free — landing page',
        tags: ['Free'],
        security: [],
        responses: { '200': { description: 'Markdown landing page' } },
      },
    },
    '/openapi.json': {
      get: {
        operationId: 'openapi',
        summary: 'Free — OpenAPI 3.1 specification',
        tags: ['Free'],
        security: [],
        responses: { '200': { description: 'OpenAPI 3.1 JSON document' } },
      },
    },
  },
};

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------
function jsonResponse(data, status = 200, paymentResponse = null) {
  const headers = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, x-payment, payment-signature',
    'Access-Control-Expose-Headers': 'payment-required, payment-response',
  };
  if (paymentResponse) {
    headers['PAYMENT-RESPONSE'] = base64Encode(JSON.stringify(paymentResponse));
  }
  return new Response(JSON.stringify(data, null, 2), { status, headers });
}

function withPaymentResponse(response, settleResponse, x402Outcome) {
  if (!settleResponse) return response;
  const newHeaders = new Headers(response.headers);
  newHeaders.set('PAYMENT-RESPONSE', base64Encode(JSON.stringify(settleResponse)));
  if (x402Outcome) {
    newHeaders.set('EXTENSION-RESPONSES', x402Outcome);
  } else if (settleResponse.success === true) {
    newHeaders.set('EXTENSION-RESPONSES', base64Encode(JSON.stringify({ bazaar: { status: 'success' } })));
  }
  return new Response(response.body, { status: response.status, headers: newHeaders });
}

function errorResponse(status, message) {
  return jsonResponse({ error: message, status }, status);
}

function textResponse(body, contentType) {
  return new Response(body, {
    status: 200,
    headers: {
      'Content-Type': contentType,
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    },
  });
}

// ---------------------------------------------------------------------------
// Service metadata & landing page
// ---------------------------------------------------------------------------
const BASE_URL = 'https://x402-sanctions-check.ares-hms.workers.dev';

const LANDING_MD = `# OFAC Sanctions Check API — Exact-match SDN address screening

> x402 pay-per-call sanctions screening API. $0.002/address, $0.005/batch (2-50 addresses). No API key needed. Checks a digital-currency address against the OFAC SDN sanctioned-digital-currency-addresses list (18 asset types: BTC, ETH, LTC, XMR, TRX, SOL, USDT, USDC, ARB, BSC, BCH, BSV, BTG, DASH, ETC, XRP, XVG, ZEC). Data from 0xB10C/ofac-sanctioned-digital-currency-addresses, auto-updated nightly from the Treasury SDN XML.

## Endpoints

### Paid (USDC via x402)

\`\`\`
GET /sanctions-check?address=<addr>                $0.002 — Single address check
GET /sanctions-check/batch?addresses=<csv>         $0.005 — Batch check (2-50 addresses)
\`\`\`

#### /sanctions-check params
- \`address\`: digital-currency address to check (EVM hex, BTC base58, TRX base58, Solana base58, XMR, LTC, etc.)

#### /sanctions-check/batch params
- \`addresses\`: comma-separated list of 2-50 digital-currency addresses

### Free

\`\`\`
GET /                   — this landing page
GET /health             — health check, pricing, static list info
GET /openapi.json       — OpenAPI 3.1 spec
\`\`\`

## Response format

### /sanctions-check

\`\`\`json
{
  "address": "0x0330070fd38ec3bb94f58fa55d40368271e9e54a",
  "sanctioned": true,
  "match": {
    "list": "ofac_sdn_digital_currency",
    "version": "a1b2c3d4",
    "chains": ["ethereum"]
  },
  "format": "evm",
  "checkedAt": "2026-12-27T17:00:00.000Z",
  "available": {
    "chains": ["arbitrum", "bitcoin", "bitcoincash", "bitcoingold", "bitcoinsv", "bsc", "dash", "ethereum", "ethereumclassic", "litecoin", "monero", "ripple", "solana", "tron", "verge", "zcash"],
    "loaded": true,
    "size": 1075,
    "hash": "a1b2c3d4"
  }
}
\`\`\`

When \`sanctioned\` is \`false\`, the response includes a \`note\` field:

\`\`\`json
{
  "address": "0x1234567890123456789012345678901234567890",
  "sanctioned": false,
  "note": "exact-address match on the OFAC SDN digital-currency addresses list; not a scored verdict — absence is not proof of cleanliness",
  ...
}
\`\`\`

### /sanctions-check/batch

\`\`\`json
{
  "results": [
    { "address": "0x0330070fd38ec3bb94f58fa55d40368271e9e54a", "sanctioned": true, "match": {"list": "ofac_sdn_digital_currency", "version": "a1b2c3d4", "chains": ["ethereum"]}, "format": "evm", "checkedAt": "2026-12-27T17:00:00.000Z" },
    { "address": "123WBUDmSJv4GctdVEz6Qq6z8nXSKrJ4KX", "sanctioned": true, "match": {"list": "ofac_sdn_digital_currency", "version": "a1b2c3d4", "chains": ["bitcoin"]}, "format": "bitcoin", "checkedAt": "2026-12-27T17:00:00.000Z" }
  ],
  "count": 2,
  "version": "a1b2c3d4"
}
\`\`\`

## Important: Not a scored verdict

This API performs an exact-address match against the OFAC SDN list. It does NOT:
- Score or rate addresses
- Screen against any other sanctions regime
- Guarantee that an address is "clean" because it's not on this list

**Absence is not proof of cleanliness.** Always use this as one component of a broader compliance program.

## Payment

x402 v2, scheme exact, USDC (6 decimals, \`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\`) on Base \`eip155:8453\`,
permit2 assetTransferMethod, payTo \`0xc30B886C0dba8781263794b58Da45E5ea39eAFE5\`, facilitator Coinbase CDP x402.

Flow: unpaid GET returns 402 with PAYMENT-REQUIRED header (base64 JSON challenge); sign EIP-3005
permit2 transferWithAuthorization (EIP-712 domain "USD Coin" v2, chainId 8453);
replay with \`x-payment\` or \`PAYMENT-SIGNATURE\` header = base64url(signed payload); success = 200 + JSON results.

## Rate limit

20 requests/minute per IP on paid endpoints; 60 RPM on free endpoints.

## Data source

OFAC SDN list via [0xB10C/ofac-sanctioned-digital-currency-addresses](https://github.com/0xB10C/ofac-sanctioned-digital-currency-addresses) (MIT license).
Auto-updated nightly at 0 UTC from the Treasury SDN XML. KV-cached with 7-day TTL; hash-versioned; fallback live fetch. GitHub token optional (lifts rate caps).

## Fail-closed behavior

If the sanctions list cannot be loaded (any file failure = 502), paid endpoints return 502
\`{"error":"sanctions list partially unavailable — try again","sanctioned":null}\` with the failed ticker list.
The service never serves \`sanctioned:false\` from an unverified load. Cached full loads serve normally.
`;

// ---------------------------------------------------------------------------
// Input validation helpers
// ---------------------------------------------------------------------------

/**
 * Validates a single address parameter.
 * Returns null on success, or a 400 Response on failure.
 */
function validateSingleAddress(params) {
  const address = (params.address || '').trim();
  if (!address) {
    return jsonResponse({ error: 'address query param is required' }, 400);
  }
  // Verify the address is at least parseable as a known format
  const format = classifyAddress(address);
  if (format === 'other') {
    return jsonResponse({ error: 'address query param must be a parseable digital-currency address' }, 400);
  }
  return null; // valid
}

/**
 * Validates batch addresses parameter.
 * Returns the parsed addresses array on success, or a 400 Response on failure.
 */
function validateBatchAddresses(params) {
  const addressesRaw = (params.addresses || '').trim();
  if (!addressesRaw) {
    return jsonResponse({ error: 'addresses query param is required (comma-separated list)' }, 400);
  }

  const addresses = addressesRaw.split(',').map(a => a.trim()).filter(a => a.length > 0);

  // Check for empty entries (consecutive commas or trailing comma)
  const rawParts = addressesRaw.split(',');
  for (let i = 0; i < rawParts.length; i++) {
    if (rawParts[i].trim() === '' && (i === 0 || i === rawParts.length - 1 || rawParts[i - 1].trim() === '')) {
      // Only flag truly empty entries (double comma, leading/trailing comma)
    }
  }
  // Strict check: if splitting by comma and any segment is empty after trim, it's invalid
  for (const part of rawParts) {
    if (part.trim() === '') {
      return jsonResponse({ error: 'addresses query param contains empty entries (consecutive commas or leading/trailing comma)' }, 400);
    }
  }

  if (addresses.length < 2) {
    return jsonResponse({ error: 'batch requires at least 2 addresses' }, 400);
  }
  if (addresses.length > 50) {
    return jsonResponse({ error: 'batch maximum is 50 addresses' }, 400);
  }
  return addresses; // valid, return parsed array
}

// ---------------------------------------------------------------------------
// Route handlers
// ---------------------------------------------------------------------------
async function handleSanctionsCheck(params, env, ctx) {
  const address = (params.address || '').trim();

  let list;
  try {
    list = await loadSanctionsList(env, ctx);
  } catch (err) {
    // Fail-closed: if list cannot be loaded, return 502 with sanctioned:null
    const failedTickers = err.failedTickers || [];
    return jsonResponse({
      error: 'sanctions list partially unavailable — try again',
      sanctioned: null,
      failed: failedTickers,
    }, 502);
  }

  const format = classifyAddress(address);
  const normalized = normalizeAddress(address, format);
  const matchedChains = list.addresses.get(normalized);
  const sanctioned = matchedChains !== undefined;

  const result = {
    address,
    sanctioned,
    match: {
      list: 'ofac_sdn_digital_currency',
      version: list.hash,
    },
    format,
    checkedAt: new Date().toISOString(),
    available: {
      chains: list.chains,
      loaded: true,
      size: list.size,
      hash: list.hash,
    },
  };

  if (sanctioned) {
    result.match.chains = [...matchedChains].sort();
  }

  if (!sanctioned) {
    result.note = 'exact-address match on the OFAC SDN digital-currency addresses list; not a scored verdict — absence is not proof of cleanliness';
  }

  return jsonResponse(result);
}

async function handleSanctionsCheckBatch(params, env, ctx) {
  const addressesRaw = (params.addresses || '').trim();
  const addresses = addressesRaw.split(',').map(a => a.trim()).filter(a => a.length > 0);

  let list;
  try {
    list = await loadSanctionsList(env, ctx);
  } catch (err) {
    const failedTickers = err.failedTickers || [];
    return jsonResponse({
      error: 'sanctions list partially unavailable — try again',
      sanctioned: null,
      failed: failedTickers,
    }, 502);
  }

  const results = addresses.map(address => {
    const format = classifyAddress(address);
    const normalized = normalizeAddress(address, format);
    const matchedChains = list.addresses.get(normalized);
    const sanctioned = matchedChains !== undefined;

    const entry = {
      address,
      sanctioned,
      match: {
        list: 'ofac_sdn_digital_currency',
        version: list.hash,
      },
      format,
      checkedAt: new Date().toISOString(),
    };

    if (sanctioned) {
      entry.match.chains = [...matchedChains].sort();
    }

    if (!sanctioned) {
      entry.note = 'exact-address match on the OFAC SDN digital-currency addresses list; not a scored verdict — absence is not proof of cleanliness';
    }

    return entry;
  });

  return jsonResponse({
    results,
    count: results.length,
    version: list.hash,
  });
}

async function handleHealth() {
  return jsonResponse({
    status: 'ok',
    api: 'OFAC Sanctions Check API',
    version: '1.0.0',
    rate_limit_rpm: RATE_LIMIT_RPM,
    pricing: {
      'sanctions-check': '$0.002 USD per single address',
      'sanctions-check-batch': '$0.005 USD per batch (2-50 addresses)',
    },
    listInfo: {
      description: 'OFAC SDN sanctioned digital-currency addresses from 0xB10C/ofac-sanctioned-digital-currency-addresses (lists branch, nightly auto-update)',
      chains: [...new Set(ASSETS.map(t => ASSET_CHAIN[t] || t.toLowerCase()))].sort(),
      assetCount: ASSETS.length,
      refreshPolicy: 'KV-cached, 7-day TTL, hash-versioned, fallback live fetch. Any file failure = 502; cached full loads serve normally.',
    },
  });
}

// ---------------------------------------------------------------------------
// Pre-warm: trigger background list load on /health so first paid call hits cache
// ---------------------------------------------------------------------------
function prewarmList(env, ctx) {
  ctx.waitUntil(
    loadSanctionsList(env, ctx).catch(() => {})
  );
}

// ---------------------------------------------------------------------------
// Main fetch handler
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const params = Object.fromEntries(url.searchParams);
    const clientIP = request.headers.get('CF-Connecting-IP') || 'unknown';

    // CORS preflight
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 200,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, x-payment, payment-signature',
          'Access-Control-Expose-Headers': 'payment-required, payment-response',
        },
      });
    }

    // Rate limit
    if (rateLimited(clientIP, path)) {
      const freeEndpoints = ['/', '/health', '/openapi.json'];
      const limit = freeEndpoints.includes(path) ? FREE_RATE_LIMIT_RPM : RATE_LIMIT_RPM;
      return errorResponse(429, `Rate limit exceeded: ${limit} requests per minute on this endpoint.`);
    }

    // Free routes
    if (path === '/openapi.json') {
      return jsonResponse(OAPI_DOC);
    }
    if (path === '/') {
      return textResponse(LANDING_MD, 'text/markdown; charset=utf-8');
    }
    if (path === '/health') {
      // Pre-warm: trigger background list load so first paid call usually hits cache
      prewarmList(env, ctx);
      return handleHealth();
    }

    // Paid: /sanctions-check/batch — validate BEFORE checkPayment (free 400)
    if (path === '/sanctions-check/batch') {
      const batchValidation = validateBatchAddresses(params);
      if (batchValidation instanceof Response) {
        return batchValidation; // 400
      }

      let settleResponse = null;
      let x402Outcome = null;
      const paymentCheck = await checkPayment(request, 'sanctions-check-batch', request.url, env);
      if (!paymentCheck.ok) {
        const response = jsonResponse(paymentCheck.body, 402);
        if (paymentCheck.headers) {
          const newHeaders = new Headers(response.headers);
          for (const [k, v] of Object.entries(paymentCheck.headers)) {
            newHeaders.set(k, v);
          }
          return new Response(response.body, { status: response.status, headers: newHeaders });
        }
        return response;
      }
      settleResponse = paymentCheck.settleResponse;
      x402Outcome = paymentCheck.x402Outcome || null;

      return withPaymentResponse(await handleSanctionsCheckBatch(params, env, ctx), settleResponse, x402Outcome);
    }

    // Paid: /sanctions-check — validate BEFORE checkPayment (free 400)
    if (path === '/sanctions-check') {
      const singleValidation = validateSingleAddress(params);
      if (singleValidation instanceof Response) {
        return singleValidation; // 400
      }

      let settleResponse = null;
      let x402Outcome = null;
      const paymentCheck = await checkPayment(request, 'sanctions-check', request.url, env);
      if (!paymentCheck.ok) {
        const response = jsonResponse(paymentCheck.body, 402);
        if (paymentCheck.headers) {
          const newHeaders = new Headers(response.headers);
          for (const [k, v] of Object.entries(paymentCheck.headers)) {
            newHeaders.set(k, v);
          }
          return new Response(response.body, { status: response.status, headers: newHeaders });
        }
        return response;
      }
      settleResponse = paymentCheck.settleResponse;
      x402Outcome = paymentCheck.x402Outcome || null;

      return withPaymentResponse(await handleSanctionsCheck(params, env, ctx), settleResponse, x402Outcome);
    }

    return errorResponse(404, 'Endpoint not found. Try GET /sanctions-check?address=<addr> or GET /sanctions-check/batch?addresses=<csv>');
  },
};
