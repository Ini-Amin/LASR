# Spring actuator / agent-skill exposure playbook

Anonymous `/actuator` availability alone is not necessarily a bug. Rate the
impact by which endpoints and writes are actually reachable.

## Checklist
- `GET /actuator` index; enumerate every advertised endpoint.
- `GET /actuator/configprops`, `/actuator/env`, `/actuator/info`,
  `/actuator/metrics`, `/actuator/health/liveness`, `/actuator/health/readiness`.
- `GET /actuator/loggers` and `/actuator/loggers/ROOT`.
- Hosted agent skills (`/skills/.../SKILL.md`) may include environment variable names or deployment tokens.

## Verify impact
- Try POST changing logger level (e.g. `{"configuredLevel":"DEBUG"}`) and revert afterward.
- Check that no production secrets or bearer tokens are present; redact them in evidence.
- Check write endpoints are not merely returning 403 for *your own* demo account.

## Controls
- Anonymous return of `{}` for info and 404 for details usually indicates no disclosure.
