# Chrome / browser extensions (Manifest V3)

Extensions are a favorite vibe-coding target (small, personal, quick to ship) and a high-privilege one: they run inside pages you don't control, hold permissions across sites, and update silently. The scanner reads every `manifest.json` that has a `manifest_version` and checks the points below; it also flags message listeners with no sender or origin check.

## Principle: the page is hostile

A content script lives in the page's world. Anything it reads from the DOM, `window.postMessage`, or a page-controlled URL is untrusted input, and anything the *page* can trigger in your extension (via messages or `externally_connectable`) is an attack on your extension's privileges.

## Checklist

1. **Minimal permissions.** Prefer `activeTab` and narrow `host_permissions` (`https://api.yoursite.com/*`) over `<all_urls>` / `*://*/*`. Use `optional_host_permissions` and request at runtime for features that need more. Avoid `debugger`, `nativeMessaging`, `proxy`, `management`, and blocking `webRequest` unless the product truly needs them. Broad permissions also raise store-review friction.
2. **Strict CSP, no remote code.** MV3 forbids remotely hosted code; keep it that way. No `unsafe-eval`, no `script-src` from `http(s)://` origins, no `new Function`/`eval` on message data or LLM output. Bundle every library locally.
3. **`externally_connectable`**: list only your own origins. Never use wildcards like `*://*/*`, which let any website call your extension's `onMessageExternal` handlers.
4. **Validate every message.** In `chrome.runtime.onMessage` / `onMessageExternal`, check `sender.id` (is it my extension?), `sender.origin`/`sender.url` and `sender.tab` (which page sent it?), then validate the message shape with a schema before acting. A content script can be driven by the page, so treat its messages as untrusted even though they come "from your extension".
5. **`window.postMessage` handlers**: compare `event.origin` to an exact allowlist and `event.source` to the expected window; ignore everything else.
6. **No HTML injection into host pages.** Don't write page text, URLs, or LLM output into the DOM with `innerHTML`; use `textContent` or build elements. Injecting into someone else's page with their cookies in scope turns your XSS into theirs.
7. **Don't ship secrets.** Everything in the package is readable by every user (unzip the `.crx`). No LLM/API keys, no service credentials, no signing secrets. Put them behind your own authenticated backend endpoint and authenticate the extension user (OAuth via `chrome.identity`).
8. **Backend trust.** Your server must not trust that requests come from "your" extension: the extension ID and headers can be forged. Authorize by user token and apply rate limits and spend caps, especially if the extension proxies to an LLM.
9. **`web_accessible_resources`**: restrict `matches` to the sites that need them; every exposed file can be probed by any site to detect your extension and, if it renders attacker-influenced content, to attack it.
10. **Storage and data**: use `chrome.storage.local` for non-secret settings; don't store tokens in page-accessible places (`localStorage` of a host page, cookies you set on host domains). Minimize and disclose collected data; many policies and regulations apply to browsing data.
11. **Updates and supply chain**: pin dependencies, lock the publisher account with 2FA (a hijacked store account pushes malware to every user), review dependency updates, and don't load config or rules from remote URLs without validation and signing.

## AI features in extensions

Page content summarized or acted on by a model is untrusted *and* may contain instructions (indirect prompt injection). Don't give an in-extension agent the ability to act across tabs, read other sites, or send data out without explicit user confirmation, and keep the model's key and tool permissions server-side (see `ai-features.md`).

## Verify

- Install the unpacked extension in a fresh browser profile; open a page you control that sends crafted messages (`postMessage`, `chrome.runtime.sendMessage` from a content-script context, `externally_connectable` sender) and confirm they are rejected.
- Diff the manifest between versions; unexpected permission growth is a review blocker.
- Run `python3 scripts/scan.py <extension-dir>`.
