# Phishing Email Analysis

**Domain:** weaponization - analyzing suspicious emails safely and extracting evidence.

## Purpose
Determine whether an email is malicious, what it tries to achieve, and which indicators support containment. Safety comes first: links and attachments are handled only in controlled environments.

## When to use
- A user reports a suspicious email or a mail gateway alert needs review.
- Credential harvesting, attachment malware, or business email compromise is suspected.
- Responders need indicators from a message for blocking and hunting.

## Workflow
1. Preserve the original message file and record sender, recipients, and received time.
2. Inspect header authentication results and the full received chain for origin and relay anomalies.
3. Extract body URLs, attachments, embedded images, and QR codes without opening them directly.
4. Detonate links and attachments in a sandbox or isolated environment with logging enabled.
5. Analyze attachments: file type, macros, scripts, and any dropped or downloaded payloads.
6. Identify the credential harvesting page, brand impersonation, or conversation pattern.
7. Check sending infrastructure and related indicators for additional targeting.
8. Record indicators, verdict, confidence, and recommended blocking or user action.

## Signals and validation
- Sender domain lookalike behavior, authentication failures, or mismatch between display name and address.
- URLs that redirect to a credential form or download an executable or script.
- Attachment that executes code in the sandbox and attempts network connections.
- Message content matches a known campaign or targets a specific user group.

## Pitfalls
- Clicking links from an analysis workstation that shares the production network.
- Opening attachments outside a sandbox and risking execution on the analyst host.
- Ignoring header chain details or QR codes that bypass URL scanners.
- Including personal user data or active credentials in shared reports.

## Output contract
- Message metadata and header analysis summary.
- Extracted URLs, attachments, hashes, and infrastructure indicators.
- Payload behavior summary from sandbox or static analysis.
- Verdict with confidence, recommended actions, and containment indicators.
