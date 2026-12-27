# Buyer Story: OFAC Sanctions Check API

## What This Does

A compliance agent (or a developer building compliance tooling) screens a payment destination address against the OFAC SDN digital-currency address list before sending funds. The API checks one address ($0.002) or a batch of 2–50 addresses ($0.005) and returns a deterministic exact-match verdict with chain provenance — is this exact address on the OFAC SDN list or not?

Two routes:
- `GET /sanctions-check?address=<addr>` — single address, $0.002
- `GET /sanctions-check/batch?addresses=<csv>` — 2–50 addresses, $0.005

## Before / After

### Single address check

| Before (competitors) | After (this API) |
|---|---|
| zato API `wallet-risk` endpoint: 3 calls / 3 payers at $0.006 with menu pricing; the bare sanctions-check part of a composite product. Requires account + API key. | One USDC transfer, no account, $0.002 per address, agent-native x402, live in one call. |
| Chainalysis KYT: $10,000+/year minimum. | $0.002 per address, no minimum, no contract. |
| Elliptic: enterprise pricing, custom contract. | $0.002 per address, pay as you go. |

### Batch check (2–50 addresses)

| Before | After |
|---|---|
| zato batch pricing at $0.006 for 3 addresses (effective $0.002/addr with higher minimum). | $0.005 for up to 50 addresses ($0.0001/addr at full batch). |
| Manual: visit OFAC website, download XML, extract addresses, match — 30+ minutes. | One API call, ~1 second. |

## Price Decision

- Single check: **$0.002** — undercuts the zato `wallet-risk` menu's sanctions-component pricing (zato bundles sanctions into a composite $0.006/3-call product with scored-verdict features we don't offer). The standalone deterministic list-lookup SKU is unoccupied at this price point.
- Batch (2–50): **$0.005** — undercuts zato's $0.006 for 3 addresses by offering 50 for less.
- Combo-verdict space is flooded by same-day $0.001 SKUs (scored token/wallet verdicts). We explicitly do NOT compete there — this is a deterministic list-lookup primitive.

## Competitive Positioning

The standalone deterministic sanctions list-lookup SKU is unoccupied. Existing products either:
1. Bundle sanctions into a composite scored-verdict product (zato, Chainalysis, Elliptic) at much higher minimums
2. Require manual download and parsing of the Treasury SDN XML

Our $0.002 single / $0.005 batch fills this gap: a cheap, deterministic, no-account-needed primitive for pre-send compliance screening.

## NOT a Scored Verdict

This is an exact-address match against the OFAC SDN list. It is NOT:
- A scored or rated risk assessment
- A screening against any other sanctions regime
- A guarantee that an address is "clean" because it's not on this list

**Absence is not proof of cleanliness.** Always use this as one component of a broader compliance program.

Every `sanctioned: false` response carries a note field restating this. Responses include chain provenance (`match.chains` array listing which asset lists matched).
