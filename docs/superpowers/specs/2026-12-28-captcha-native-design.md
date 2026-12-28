# reCAPTCHA native lane (no Captain)

Date: 2026-12-28
Status: approved by operator ("gas 1 dan 2 eksekusi")

## Intent

LASR must handle reCAPTCHA without depending on the external Captain service
(`panel.captain.boxd.sh`). Two capabilities:

1. **Native mint + enforcement probe** — mint a real token inside the
   authorised Camoufox session, then measure whether the target actually
   enforces it. The reportable bug is usually enforcement, not the widget.
2. **Offline audio solve** — the classic audio challenge path, transcribed by a
   local STT model, for targets where the widget presents an interactive
   challenge.

## Why

`solver.txt` shows Captain is an out-of-tree HTTP service. LASR's WAF ladder
(`browser_handoff` → `sync_cookie` → `replay_request`) only understands clearance
cookies (`cf_clearance`, `aws-waf-token`, …). reCAPTCHA has no clearance cookie:
the artifact is a token bound to sitekey/action/hostname with a ~120s TTL.
Without a native lane every reCAPTCHA target needs a third-party service on the
network path, which is a privacy and availability dependency for assessments.

## Non-goals

- Defeating interactive challenges at enterprise score thresholds. If Google
  withholds an audio challenge, the lane reports `challenge_unavailable`.
- A universal solver service. No bundled model weights, no network solver API.
- Changing the WAF ladder semantics or the `solve` action.

## Approaches considered

| Approach | Trade-off |
|---|---|
| Native mint + enforcement probe | Zero external service. Only reaches targets whose check is weak (reuse, action mismatch, no siteverify, client-only). |
| Offline audio solve | No third party, but heavy optional deps (ffmpeg + whisper-class model) and works only when Google offers audio. |
| Provider ladder (Captain/CapSolver) | Easiest, but keeps the dependency the operator wants gone. |

Chosen: 1 and 2. Both are additive modules; the provider ladder can land later
behind the same interface.

## Design

### Modules

- `src/lasr/captcha.py` (stdlib only)
  - `detect_from_html()` → vendor, version (v2 / v3 / enterprise), sitekey,
    action, evidence markers.
  - `CaptchaVault` — host-scoped token cache with TTL (default 120s), returns
    metadata only (`sha256`, length, prefix, sitekey, action). Raw tokens never
    appear in tool results, events, or evidence.
  - `classify_submission()` → accepted / rejected / unknown from the app's own
    response body markers.
  - `enforcement_verdicts()` — pure function turning named submissions into
    verdicts: `no_token_accepted`, `garbage_token_accepted`,
    `token_reuse_accepted`, `action_mismatch_accepted`,
    `expired_token_accepted`, else `enforced`.

- `src/lasr/captcha_audio.py` (stdlib + optional STT)
  - `solve_recaptcha_audio(sitekey, ...)` with an injected `http` callable and
    `stt` callable, defensive parsing of anchor/reload/payload/userverify.
  - `load_stt()` tries faster-whisper, then openai-whisper, then vosk
    (`LASR_VOSK_MODEL`); raises `CaptchaAudioUnavailable` with the install hint.
  - ffmpeg converts the challenge audio to 16 kHz mono WAV when available.

### Integration

- `browser` action `captcha` with `op: detect|mint`. Reuses the existing
  navigation/scope/RoE checks, evidence store, and pacing. Mint stores the token
  in the vault and returns metadata only (`revealed: false`).
- `http_request` gains `captcha_field` (e.g. `g-recaptcha-response`): injects the
  vaulted token for that host into a JSON or form body. Explicit opt-in, so no
  token leaks to unrelated requests.
- CLI lane `lasr captcha detect|mint|probe|solve-audio`, mirroring `waf-live`:
  probe runs in-process against a `ToolExecutor`, so every submission is
  evidence-backed, and only hashes are printed.

### Safety

Scope allowlist, RoE, policy gate, and identification header stay enforced.
Tokens are treated as credentials: stored in the vault, referenced by SHA-256,
never logged. Audio solver traffic is limited to Google reCAPTCHA hosts through
a `host_allowed` callback.

## Testing

- `tests/test_captcha.py` — detection fixtures, vault TTL/redaction, verdict
  matrix, `captcha_field` injection (JSON and form), audio flow against a
  loopback fixture speaking the anchor/reload/payload/userverify shape, STT
  unavailable path.
- Existing suites untouched; new code must not import Camoufox or whisper at
  module import time.
