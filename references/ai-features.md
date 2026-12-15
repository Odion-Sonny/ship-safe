# LLM features inside the app

Many vibe-coded products are "AI wrappers": chat, summarize, generate, search-with-RAG, or an in-app agent that calls tools. These add risks that ordinary web checklists miss. Map to the OWASP Top 10 for LLM Applications; the points below are the ones that show up most.

## 1. Keep provider keys server-side
- Never call OpenAI/Anthropic/Gemini directly from browser code, and never enable "dangerously allow browser" style options. Put a server endpoint in front: authenticate the user, validate and size-limit input, rate limit, call the provider, return only what the UI needs.
- Real audits keep finding LLM keys in public bundles. See `secrets-crypto.md`.

## 2. Denial-of-wallet
- Per-user and per-IP rate limits; per-request `max_tokens`, input length caps, file size caps; daily/monthly spend caps at the provider; require login for anything that costs money; CAPTCHA or proof-of-work on anonymous endpoints.
- Cap agent loops (max steps, max tool calls, wall-clock timeout).

## 3. Prompt injection (direct and indirect)
- Any text the model reads can contain instructions: user input, web pages, emails, PDFs, tickets, database rows, tool results, other agents' messages. The model cannot reliably tell data from commands. Design as if injection will succeed.
- **Limit the blast radius, don't rely on prompt wording.** The system prompt saying "ignore malicious instructions" is not a control.
- Apply the "lethal trifecta" check: if one agent session has (a) access to private data, (b) exposure to untrusted content, and (c) a way to send data out (links, images, HTTP calls, email), an attacker can exfiltrate. Remove at least one leg.
- Disable automatic rendering of model-generated images/links to attacker-controllable URLs; this is a common exfiltration channel.

## 4. Treat model output as untrusted input
- Never `eval`, `exec`, or shell-run model output; never build SQL from it; escape/sanitize before rendering as HTML or Markdown (see `injection.md`).
- Validate structured output against a schema before acting on it; reject unknown tools/fields.

## 5. Tools and agency: least privilege
- Give the model the narrowest tools possible, scoped to the current user's data (pass the user's identity into the tool, enforce authorization in the tool, not in the prompt).
- Read-only by default. Require explicit human confirmation for destructive, financial, or outbound actions (delete, send, pay, publish, share).
- Never give an in-app agent a service-role/admin credential. If it can reach it, an injected instruction can use it.

## 6. Data isolation (RAG, memory, caches)
- Tenant/user filter on every retrieval query, applied server-side, not by the model. A vector store without per-user filtering is a cross-tenant leak.
- Do not share semantic caches or conversation memory across users.
- Index only content the requesting user could already read; re-check permissions at retrieval time.

## 7. Privacy and logging
- Know what you send to the provider (PII, secrets, other users' data); minimize it. Check retention/training terms for the provider plan used.
- Redact before logging prompts and responses; log tool calls and denials for audit.

## 8. System prompts are not secrets
- Don't put keys, internal URLs, or business-sensitive rules in prompts. Assume users can extract them.

## 9. Abuse and safety
- Content moderation where users can generate public content; per-user quotas; ability to ban and to purge.

## Verify
- Try to make your own app leak its system prompt, call a tool as another user, or render attacker-controlled HTML/images, using test data on a local or staging copy.
- Confirm the app still behaves safely when the model returns malformed or hostile output.
