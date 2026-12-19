# Credential and Configuration Hunter Verification Checklist

- [ ] Search roots stay inside the approved scope.
- [ ] Every candidate has an artifact path or hash reference.
- [ ] Secret values are redacted before any report or ticket.
- [ ] Liveness is tested with the least-privileged relevant operation.
- [ ] Values intended for public distribution are excluded with evidence.
- [ ] Token expiry and scope claims are decoded where applicable.
- [ ] Trust-setting misconfigurations include a demonstrated consequence.
- [ ] Rotation guidance does not assume access to secret owners.
