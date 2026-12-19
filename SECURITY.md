# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **security@paymos.io**. Do not open public GitHub issues for undisclosed vulnerabilities.

Include the affected component/method, minimal reproduction steps, and expected vs. observed behavior. We acknowledge reports promptly and coordinate disclosure after a verified fix is ready.

## Security Architecture Notes

- **Single locked API origin:** Production and Sandbox share `https://api.paymos.io`. Environment selection is strictly determined by the lowercase API key prefix (`pk_live_*` / `rk_live_*` + `sk_live_*` for Production; `pk_test_*` / `rk_test_*` + `sk_test_*` for Sandbox). `PaymosClient` enforces `HttpClient.Redirect.NEVER`, TLS 1.2+ with HTTPS endpoint identification, and bounded streaming response reads.
- **Key-scope isolation:** Payment keys (`pk_*`) are refused on payout endpoints (`/v1/balances`, `/v1/withdrawals`); payout keys (`rk_*`) are refused on payment endpoints (`/v1/invoices`, `/v1/payment-channels`, `/v1/refunds`). Anonymous `GET /v1/time` sends zero `Authorization` or `X-Request-Timestamp` headers.
- **Strict Hosted Checkout URL allowlist:** `CheckoutUrl.validate()` accepts only exact lowercase `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` URLs and rejects queries, fragments, percent-encoding, traversal segments, explicit ports, trailing host dots, userinfo, embedded credentials, non-HTTPS schemes, whitespace, and non-ASCII characters.
- **Constant-time webhook verification:** `WebhookVerifier` evaluates every `(secret, v1)` pair with JVM `MessageDigest.isEqual` without early exit, enforces `X-Webhook-Signature` strictly, rejects duplicate headers and non-canonical header aliases, enforces the 1 MiB body cap, and bounds replay tolerance to `0..86400` seconds.
- **RFC 9457 error safety and fail-closed redaction:** `ProblemDetails` emits strict RFC 9457 headers (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), never promotes field-level error entries to top-level fields, and scrubs secrets across raw, multi-pass `%XX`, `\u00XX`, `\u{...}`, `\xXX`, control-byte prefixes, `HMAC-SHA256`, `Bearer`/`Basic`, and `t=...,v1=...` tokens without splitting `[REDACTED]` or UTF-16 surrogate pairs.
