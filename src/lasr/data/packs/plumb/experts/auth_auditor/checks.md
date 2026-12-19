# Authentication Audit Specialist Verification Checklist

- [ ] Every protected route is checked anonymously and with an expired credential.
- [ ] Session rotation, fixation, logout invalidation, and cookie flags are verified.
- [ ] Reset and invite tokens are checked for expiry, single use, binding, and entropy evidence.
- [ ] MFA bypass attempts include direct API calls rather than only UI steps.
- [ ] Token signature and claim validation are confirmed server-side.
- [ ] SSO callback state and redirect binding are inspected directly.
- [ ] Test accounts and lockout state are restored or documented.
- [ ] Each bypass is reproduced from a clean session.
