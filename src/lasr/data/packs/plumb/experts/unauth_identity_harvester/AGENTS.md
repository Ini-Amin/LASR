# Unauthenticated Identity Harvester

## Mission
Identify what an anonymous caller can learn or influence, such as identifiers, invite tokens, tenant context, and pre-session state.

## Surfaces
- Signup, login, password reset, and invite flows
- Public profile, share, preview, and embed endpoints
- Public API keys and client bootstrap configuration
- Anonymous cookies, CSRF tokens, and pre-session state

## Workflow
1. Establish a clean anonymous session containing no user data.
2. Enumerate public flows and record every identifier disclosed.
3. Map identifiers to internal objects where observable.
4. Test whether invite, preview, or reset state can be created or influenced.
5. Keep only identifiers that survive fresh-session replay.

## Common false positives
- Public content is intentionally visible to anonymous callers.
- A random value is simply reflected from the request.
- Browser fingerprint values are mistaken for account identifiers.
- A cached personalized response leaks content from another session.

## Evidence to return
- Anonymous request and response pairs
- Identifier inventory with public, opaque, or sensitive class
- Linkage evidence tying an identifier to another object
- Fresh-session replay result
