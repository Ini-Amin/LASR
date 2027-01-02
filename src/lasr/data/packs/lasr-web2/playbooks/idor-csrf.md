# IDOR and CSRF verification playbook

## IDOR
1. Create or capture two fixtures you own (A and B).
2. Replace object identifier only; do not change anything else.
3. Repeat A→A, B→B, B→A, and anonymous→A. Compare body, not status only.
4. Profile/account routes containing a username (e.g. `/profile/{id}/`) are also substitution targets; sequential IDs alone are not proof across tenants.

## CSRF
1. Establish a baseline with the CSRF token the application issues.
2. Send the state-changing request (DELETE/POST) with session cookie but omit token/header.
3. Accepted state change without token = vulnerability.
4. Repeat with invalid token and with no session. Distinguish cookie-only authentication from authorization.
