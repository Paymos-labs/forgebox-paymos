# Changelog

All notable changes to `paymos-sdk` (`Paymos-labs/forgebox-paymos`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-19

### Added

- Zero-dependency CFML / BoxLang / CommandBox SDK (`paymos-sdk`) with optional ColdBox `ModuleConfig.cfc` WireBox wiring (`@paymos` namespace).
- `models/PaymosCatalog.cfc`: canonical Paymos Merchant API v1 metadata covering 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2dp) strictly separate from gold-backed `XAUT` (6dp), 13 mainnet invoice deposit networks vs. 11 Payment Channel and withdrawal networks (`NEAR` and `SUI` deposit-only), all 45 ISO 4217 fiat invoicing currencies, 9 `InvoiceStatus` states, and 18 canonical webhook event types.
- `models/CheckoutUrl.cfc`: strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`), API origin lock, multi-pass path traversal checks, and RFC 3986 encoder.
- `models/PaymosSigner.cfc`: canonical `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp` signer using JVM `HmacSHA256` / `SHA-256` / `Base64`, empty-body `""` hashing, RFC 3986 encode-before-sort query canonicalizer, exact lowercase credential pairing (`pk_*`/`rk_*` with matching `sk_*`), and `/v1/balances` `pk_*` refusal.
- `models/WebhookVerifier.cfc`: constant-time `MessageDigest.isEqual` verification across all `(secret, v1)` pairs with zero early exit, rotated `previousSecret` support, `0..86400s` replay window, strict `X-Webhook-Signature` header checks, duplicate/alias rejection, and 1 MiB payload cap.
- `models/ProblemDetails.cfc`: RFC 9457 `ProblemDetails` parser/serializer (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, never promoting field-level errors to top-level fields) plus linear-time O(N) fail-closed redaction across raw, multi-pass `%XX`, `\u00XX`, `\u{...}`, `\xXX`, control-byte prefixes, `HMAC-SHA256`, `Bearer`/`Basic`, and `t=...,v1=...` without splitting `[REDACTED]` or UTF-16 surrogate pairs.
- `models/PaymosClient.cfc`: JVM `java.net.http.HttpClient` (`Redirect.NEVER`, TLS 1.2+, total wall-clock deadline + bounded response streaming) locked to `https://api.paymos.io` with unsigned `getServerTime()`, `createInvoice()`, `getInvoice()`, `cancelInvoice()` (requiring `reason`), `listInvoices()`, `getBalances()`, `createWithdrawal()` (full token decimal precision), `createPaymentChannel()`, and `createRefund()`.
- Self-contained test suite pinning all 20/20 `contract.json` conformance vectors plus security, redaction, and loopback HTTP server integration tests.
