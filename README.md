# OFAC Sanctions Check API

x402 pay-per-call sanctions screening API. Checks a digital-currency address against the OFAC SDN sanctioned-digital-currency-addresses list.

**$0.002/address (single), $0.005/batch (2–50 addresses). No API key needed.**

## Data Source

[0xB10C/ofac-sanctioned-digital-currency-addresses](https://github.com/0xB10C/ofac-sanctioned-digital-currency-addresses) — MIT-licensed tool that extracts sanctioned digital-currency addresses from the [Treasury SDN XML](https://ofac.treasury.gov/sanctions-list-service). The `lists` branch is auto-updated nightly at 0 UTC via GitHub Actions.

Coverage: 18 asset types — ARB, BCH, BSC, BSV, BTG, DASH, ETC, ETH, LTC, SOL, TRX, USDC, USDT, XBT (BTC), XMR, XRP, XVG, ZEC.

## Refresh Policy

- **KV-cached**: the merged address set is cached in Cloudflare KV with a 7-day TTL.
- **Hash-versioned**: every response includes a `version` field = first 8 hex chars of SHA-256 of the sorted, deduplicated address list.
- **Fallback live fetch**: if KV is cold or a read fails, the worker fetches all 18 asset files live from GitHub raw CDN.
- **Optional GH_TOKEN**: if set as a worker secret, used in GitHub raw fetches to lift rate caps (not set in this deployment — tokenless raw fetch works for typical traffic).

|## Fail-Closed Behavior

If the sanctions list cannot be loaded (any file failure = 502), paid endpoints return:
```json
{"error": "sanctions list partially unavailable — try again", "sanctioned": null, "failed": ["TICKER", "..."]}
```
The service never serves `sanctioned: false` from an unverified load. Cached full loads serve normally.

## Exact-Match Semantics

This is a **deterministic exact-address match** against the OFAC SDN digital-currency address list. Addresses are normalized before lookup:
- EVM (0x-prefixed): lowercased
- Base58 families (BTC, LTC, TRX, XMR, SOL, etc.): case-preserved

**Absence is not proof of cleanliness.** This API does not score, rate, or provide risk assessments. It is one component of a broader compliance program.

## Rate Limit

- Paid endpoints: 20 requests/minute per IP
- Free endpoints: 60 requests/minute per IP

## Deployment

```bash
npx wrangler deploy
```

Requires secrets: `MERCHANT_ADDRESS`, `CDP_API_KEY_ID`, `CDP_API_KEY_SECRET`.

## License

MIT (tool); the address data is from the US Treasury OFAC SDN list (public domain).
