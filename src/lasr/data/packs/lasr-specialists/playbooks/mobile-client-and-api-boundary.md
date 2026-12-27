# Mobile Client (Android/iOS) & API Boundary Verifier

## Target Surface
Authorized Android APKs/AABs, iOS IPAs, React Native/Flutter hybrid apps, deep
links/Universal Links, WebView bridges, local storage, and mobile-exclusive
backend APIs.

## Inputs
- Authorized mobile build artifact (or public store build in program scope) and
  two researcher-owned test accounts.

## Test Order
1. **Static Artifact & Configuration Extraction:**
   - Inspect `AndroidManifest.xml` / `Info.plist`: exported Activities,
     BroadcastReceivers, ContentProviders, Services, custom URL schemes,
     `android:allowBackup`, `network_security_config.xml`, and App Links /
     Associated Domains.
   - Extract mobile-only API base URLs, feature flags, GraphQL operations, and
     embedded secrets/third-party tokens from DEX/JS/Dart bundles (distinguish
     truly privileged keys from public client config).
2. **Deep-Link, Intent & WebView Trust Boundaries:**
   - Trace intent extras and deep-link parameters (`scheme://host?url=...`) into
     `WebView.loadUrl`, `JavascriptInterface`, `FileProvider`, or OAuth redirect
     handlers.
   - Verify origin allowlists on JS bridges, `allowFileAccessFromFileURLs`, and
     whether untrusted links can trigger authenticated WebView actions or token
     exfiltration.
3. **Mobile-Exclusive Backend API Parity:**
   - Mobile clients frequently call legacy or mobile-only REST/gRPC endpoints
     (`/api/mobile/v1/...`) that lag behind web security patches.
   - Replay observed mobile API calls across two test accounts (`auth_diff`) for
     BOLA/IDOR, mass assignment, missing MFA/step-up checks, and quota bypasses.
4. **Local Session & Biometric Boundary:**
   - Check whether "biometric unlock" is purely a client-side UI gate while the
     session token remains directly usable, and verify token revocation on
     server-side logout.

## Verification Proof
- Reproducible static + runtime proof (e.g., crafted ADB `am start` intent
  triggering an unintended exported component/WebView action, or paired HTTP
  receipt against a mobile backend endpoint) plus a negative control.

## False Positives to Eliminate
- Missing root/jailbreak detection or SSL pinning by itself (defense-in-depth,
  usually out-of-scope unless program explicitly pays for it).
- Public analytics/crash-reporting keys (e.g., public Sentry DSN, public Maps
  key with referrer/package restrictions).

## Safety Limits
- Perform dynamic/Frida testing only on researcher-owned devices/emulators and
  researcher-owned test accounts within program scope.
