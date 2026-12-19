# Vertical Authorization Auditor Verification Checklist

- [ ] The role and permission matrix comes from server behavior and documented roles.
- [ ] Lower-role tests cover API handlers directly.
- [ ] Role and permission fields are tested for mass assignment.
- [ ] Token scope and issued claims are inspected.
- [ ] Privileged effect is verified beyond a successful status code.
- [ ] Token refresh and cached-permission effects are ruled out.
- [ ] State changes are reversed after proof.
- [ ] Role assumptions come only from observed permissions.
