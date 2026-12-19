# Paymos SDK for CFML & BoxLang (`paymos-sdk`)

Zero-dependency CFML, BoxLang, and CommandBox SDK (`Paymos-labs/forgebox-paymos`, ForgeBox slug `paymos-sdk`) for integrating [Paymos](https://paymos.io/) custodial crypto payments into Lucee 5.3+, BoxLang 1.0+, Adobe ColdFusion 2021+, and ColdBox applications.

## Overview

[Paymos](https://paymos.io/) is a custodial crypto payment processor with unified double-entry merchant balances per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or KYB gating Sandbox or Production at sign-up:

- **Supported settlement assets (5):**
  - **4 stablecoins (2 invoice decimal places):** `USDT`, `USDC`, `USD1`, `DAI`
  - **1 gold-backed asset (6 invoice decimal places):** `XAUT` (strictly separate from stablecoins)
- **Supported mainnet networks:**
  - **13 invoice deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
  - **11 Payment Channel and withdrawal networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `PLASMA` (`NEAR` and `SUI` are deposit-only)
- **45 ISO 4217 fiat invoicing currencies** with exact minor-unit validation (`0` decimals for `JPY`, `KRW`, `VND`, `CLP`; `3` decimals for `BHD`, `KWD`; `2` decimals for the remaining 39 currencies) — see [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- **Transparent fees:** `1.0%` standard incoming processing fee (`0.3%` on request for high-volume merchants) and zero Paymos withdrawal commission (disclosed subsidised network fee only) — see [Pricing](https://paymos.io/pricing)

## Installation

Install directly from ForgeBox with CommandBox:

```bash
box install paymos-sdk
```

Compatibility:
- **Lucee** `>= 5.3.0` (JVM 11+)
- **BoxLang** `>= 1.0.0` (JVM 21+)
- **Adobe ColdFusion** `>= 2021.0.0` (JVM 11+)
- **ColdBox** (optional WireBox module wiring via `ModuleConfig.cfc`; zero ColdBox runtime dependency when used standalone)

## Architecture & Components

| Component | ColdBox WireBox Mapping | Responsibility |
| --- | --- | --- |
| `models/PaymosCatalog.cfc` | `PaymosCatalog@paymos` | Canonical Paymos API constants, 4 stablecoins strictly separate from gold-backed `XAUT`, 13/11 networks, 45 ISO 4217 fiats, 9 `InvoiceStatus` states, 18 webhook events, and amount formatting/validation |
| `models/CheckoutUrl.cfc` | `CheckoutUrl@paymos` | Strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), API origin lock (`https://api.paymos.io`), multi-pass path validation, and RFC 3986 encoding |
| `models/PaymosSigner.cfc` | `PaymosSigner@paymos` | Canonical `Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp` signer using JVM `HmacSHA256` / `SHA-256` / `Base64`, empty-body `""` hash (never `sha256("")`), RFC 3986 encode-before-sort query canonicalizer, exact lowercase credential pairing (`pk_*`/`rk_*` + matching `sk_*`), and `/v1/balances` `pk_*` refusal |
| `models/WebhookVerifier.cfc` | `WebhookVerifier@paymos` | Fail-closed constant-time (`MessageDigest.isEqual`) verifier across all `(secret, v1)` pairs with zero early exit, rotated `previousSecret` (`whsec_*`) support, `0..86400s` replay window, strict `X-Webhook-Signature` header extraction, duplicate/alias rejection, and 1 MiB body cap |
| `models/ProblemDetails.cfc` | `ProblemDetails@paymos` | RFC 9457 `ProblemDetails` parser/builder/serializer (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, never promoting field-level errors to top-level fields) plus linear-time O(N) fail-closed secret redaction and surrogate-safe truncation |
| `models/PaymosClient.cfc` | `PaymosClient@paymos` | Hardened JVM `java.net.http.HttpClient` (`Redirect.NEVER`, TLS 1.2+, HTTPS endpoint identification, total wall-clock deadline + bounded streaming response cap) locked to `https://api.paymos.io` with unsigned `getServerTime()`, `createInvoice()`, `getInvoice()`, `cancelInvoice()` (with required `reason`), `listInvoices()`, `getBalances()`, `createWithdrawal()`, `createPaymentChannel()`, and `createRefund()` |

## Quick Start

### 1. Create an Invoice & Validate Hosted Checkout URL

Production and Sandbox share the single API origin `https://api.paymos.io`. Your lowercase API key prefix selects the environment (`pk_live_*` / `rk_live_*` + `sk_live_*` for Production; `pk_test_*` / `rk_test_*` + `sk_test_*` for Sandbox):

```cfscript
client = new models.PaymosClient(
	apiKey    = server.system.environment.PAYMOS_API_KEY,
	apiSecret = server.system.environment.PAYMOS_API_SECRET
);

invoice = client.createInvoice( {
	"project_id"        : "prj_1",
	"amount"            : "47.00",
	"currency"          : "USD",
	"external_order_id" : "order-1042",
	"products"          : [
		{
			"title"       : "Studio Pro",
			"description" : "One-month access",
			"quantity"    : 2,
			"unit_amount" : "24.50"
		}
	]
} );

// CheckoutUrl enforces https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}
checkoutUrl = new models.CheckoutUrl();
safePaymentUrl = checkoutUrl.validate( invoice[ "payment_url" ] );
```

### 2. Verify Incoming Paymos Webhooks

Read the exact raw UTF-8 HTTP request body bytes and pass the full HTTP headers struct through `verifyHeadersAndParseEnvelope()` (or `verifyHeaders()`) so duplicate headers, malformed header names, and non-canonical header aliases are rejected fail-closed before updating order state. See [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify):

```cfscript
verifier = new models.WebhookVerifier();
problemHelper = new models.ProblemDetails();

httpData = getHTTPRequestData( false );
verification = verifier.verifyHeadersAndParseEnvelope(
	headers          = httpData.headers,
	rawBody          = httpData.content,
	primarySecret    = server.system.environment.PAYMOS_WEBHOOK_SECRET,
	previousSecret   = server.system.environment.PAYMOS_WEBHOOK_SECRET_PREVIOUS ?: "",
	toleranceSeconds = 300
);

if ( !verification[ "valid" ] ) {
	problem = problemHelper.localError(
		status = 401,
		code   = "authentication",
		title  = "Webhook Verification Failed",
		detail = "Invalid or expired X-Webhook-Signature header."
	);
	headers = problemHelper.responseHeaders();
	// Emit HTTP 401 with Content-Type: application/problem+json; charset=utf-8,
	// X-Content-Type-Options: nosniff, Cache-Control: no-store, and problemHelper.toJson( problem )
}
```

### 3. Check Server Clock Skew (Unsigned `GET /v1/time`)

`GET https://api.paymos.io/v1/time` is anonymous and sends zero `Authorization` or `X-Request-Timestamp` headers:

```cfscript
timeClient = new models.PaymosClient();
clockInfo = timeClient.getServerTime();
// clockInfo.server_time, clockInfo.local_time, clockInfo.skew_seconds
```

### 4. Query Unified Balances & Withdrawals (Payout Key `rk_*`)

Payment keys (`pk_*`) are refused on payout endpoints (`/v1/balances` and `/v1/withdrawals`). Construct a separate `PaymosClient` with a Payout key (`rk_live_*` or `rk_test_*`) and its environment-matching signing secret (`sk_live_*` or `sk_test_*`):

```cfscript
payoutClient = new models.PaymosClient(
	apiKey    = server.system.environment.PAYMOS_PAYOUT_KEY,
	apiSecret = server.system.environment.PAYMOS_PAYOUT_SECRET
);

balances = payoutClient.getBalances();
withdrawal = payoutClient.createWithdrawal( {
	"destination_address" : "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
	"currency"            : "USDT",
	"network"             : "TON",
	"amount"              : "10.50",
	"external_order_id"   : "payout-2048"
} );
```

### 5. ColdBox WireBox Usage (Optional)

In a ColdBox application, configure `moduleSettings[ "paymos-sdk" ]` in `config/ColdBox.cfc` and inject any model with WireBox:

```cfscript
property name="paymosClient"    inject="PaymosClient@paymos";
property name="webhookVerifier" inject="WebhookVerifier@paymos";
property name="checkoutUrl"     inject="CheckoutUrl@paymos";
property name="problemDetails"  inject="ProblemDetails@paymos";
```

## Running Tests

Run the full conformance, security, redaction, and loopback HTTP integration test suite (including all 20/20 Paymos SDK conformance vectors) via CommandBox:

```bash
box package show
box execute tests/run_tests.cfm
```

Or with Docker (`ortussolutions/commandbox`):

```bash
docker run --rm -v "$(pwd):/app" -w /app ortussolutions/commandbox:latest \
  bash -c "box package show && box execute tests/run_tests.cfm"
```

## Documentation & Legal

- [Paymos Home](https://paymos.io/)
- [Paymos Overview & API Docs](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Guide](https://paymos.io/docs/webhooks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)
- [Privacy Policy](https://paymos.io/privacy)
- [Terms of Service](https://paymos.io/terms)

## Support, Security & License

- Support: `support@paymos.io`
- Security disclosures: `security@paymos.io` — see [SECURITY.md](https://github.com/Paymos-labs/forgebox-paymos/blob/main/SECURITY.md)
- Changelog: [CHANGELOG.md](https://github.com/Paymos-labs/forgebox-paymos/blob/main/CHANGELOG.md)
- Source repository: [https://github.com/Paymos-labs/forgebox-paymos](https://github.com/Paymos-labs/forgebox-paymos)
- License: [MIT](https://github.com/Paymos-labs/forgebox-paymos/blob/main/LICENSE) (`Copyright (c) 2026 Paymos Labs`)
