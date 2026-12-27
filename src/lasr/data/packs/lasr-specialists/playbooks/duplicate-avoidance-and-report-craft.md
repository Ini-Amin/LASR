# Duplicate Avoidance & Triage-Ready Report Craft

## Purpose
Maximize unique, accepted findings by targeting surfaces automated scanners skip
and presenting verified impact in crisp, triager-ready language free of hype.

## Target Prioritization (Low-Duplicate Surfaces)
1. **Newly Shipped Features & Changelogs:** Release notes, beta/preview flags,
   newly acquired product lines, and recently added GraphQL/v2 mutations.
2. **Deep Authenticated & Multi-Step Flows:** Onboarding, billing, org invites,
   SSO setup, webhooks, async exports, and cross-role workflows requiring two
   accounts and real state setup.
3. **Cross-Component Boundaries:** Edge middleware -> origin app, web app ->
   mobile API, browser -> Electron/desktop IPC, LLM agent -> backend tools.
4. **Always-Skip Noise (unless chained to proven impact):** Missing generic
   security headers, SPF/DMARC/CAA, cookie flags without exploit path, version
   banners, clickjacking on non-sensitive pages, self-XSS, rate-limit gaps on
   non-auth endpoints, theoretical issues without reproduction.

## Report Structure (Impact-First)
1. **Title:** `[Component] [Root Vulnerability] allows [Concrete Actor] to [Proven Impact]`
2. **Summary (3-4 sentences):** State exact endpoint/component, attacker privilege
   level, broken security invariant, and proven impact. Never use speculative
   hedging ("could potentially", "might allow").
3. **Root Cause:** Exact behavioral mismatch (and `file:line` when source is
   available), explaining why the check fails.
4. **Minimal Reproduction Steps:** Self-contained, clean HTTP requests (`curl`
   or short script) with redacted tokens, exact expected vs actual response
   excerpts, and a clean negative control.
5. **Severity & CVSS 3.1 Justification:** Match every vector metric (`AV/AC/PR/UI/S/C/I/A`)
   strictly to what was demonstrated; note preconditions honestly so triagers do
   not downgrade trust.
6. **Remediation:** Concrete, surgical fix aligned with the target's stack.

## Verification Contract
- Every claim in the draft must trace to a verified receipt hash and reproduce
  cleanly on a fresh second pass.

## Safety Limits
- Scrub all researcher credentials, API keys, and third-party data before
  exporting any report.
