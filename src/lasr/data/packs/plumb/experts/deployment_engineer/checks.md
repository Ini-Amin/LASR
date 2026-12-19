# Test Deployment Engineer Verification Checklist

- [ ] Every image is pinned by digest or exact version.
- [ ] Required services, ports, and dependencies are documented.
- [ ] Seed data contains only synthetic accounts and markers.
- [ ] Ports bind to localhost or an isolated test network.
- [ ] Health checks confirm database and application readiness.
- [ ] Startup succeeds from a clean checkout.
- [ ] Teardown removes containers, volumes, and temporary users.
- [ ] Rebuild instructions reproduce the same environment.
