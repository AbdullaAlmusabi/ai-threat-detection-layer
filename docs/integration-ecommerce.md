# Integrating ShieldGuard with an e-commerce chatbot (design notes)

Status: **design for later work.** Only the `X-End-User-ID` header (layer 1) is
implemented today; layers 2–4 describe how the prototype would extend to a public,
anonymous-user deployment such as an online store's AI assistant.

## Deployment shape

```
Shopper's browser ──► Store website / chat widget ──► Store backend
                                                        │  Ollama-format request
                                                        │  + X-End-User-ID: <store visitor id>
                                                        ▼
                                              ShieldGuard gateway ──► LLM (Ollama)
                                                        │
                                                        ▼
                                                   SOC dashboard
```

The store backend already knows each visitor through its anonymous session cookie
(the same cookie that holds a guest shopping cart). No sign-up is required.

## Identifying anonymous shoppers (strongest signal first)

| Layer | Signal | Status | Blocking stops |
|---|---|---|---|
| 1 | `X-End-User-ID` header set by the integrating app (store visitor/session ID). Mirrors the end-user convention used by LLM gateways such as LiteLLM (`user` field / `x-litellm-end-user-id`) and OpenAI's `user` field. | **Implemented** (`shieldguard.gateway.identity`) | That visitor for the life of their store session |
| 2 | Anonymous signed token issued by the gateway on first contact (cookie for browser widgets, response header for API callers), signed with `itsdangerous`. | Planned | That browser until cookies are cleared |
| 3 | Conversation hash chain (per-client anchored). | **Implemented** (`shieldguard.gateway.chain`) | That conversation; also detects forged history |
| 4 | Network fingerprint: source IP + client app family. | **Implemented** (default for Ollama clients) | Repeat offenders resetting tokens (use with care: shared IPs) |

## Progressive enforcement (planned)

1. Block the conversation (session block, implemented).
2. Block the visitor / token (client block, implemented for layers 1 and 4).
3. Repeat evasion from one network → temporary rate limit or IP block (`slowapi`),
   or signal the store to present a CAPTCHA. CAPTCHA belongs to the store's frontend,
   not to the gateway.

## What the store needs to do

1. Point its LLM calls at the ShieldGuard gateway instead of directly at the model.
2. Add `X-End-User-ID: <its anonymous visitor/session id>` to each request.
3. Optionally render the gateway's block notice in its chat widget as-is.

## Privacy notes

- ShieldGuard stores redacted excerpts only; the visitor ID is stored as given, so stores
  should pass an opaque session ID, never an email address or account name.
- Browser fingerprinting libraries are deliberately not used (consent obligations under
  GDPR/ePrivacy); IP + client family is the coarsest signal that still works.
