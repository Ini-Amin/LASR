# Runtime Sandbox Auditor Verification Checklist

- [ ] Effective capabilities and seccomp profile are recorded.
- [ ] Mounts and host path mappings are enumerated.
- [ ] Runtime socket and service-account token presence is checked.
- [ ] Namespace visibility is tested read-only first.
- [ ] Escape attempts target approved mounts or device paths.
- [ ] Host-side effect is verified from the host or separate observer.
- [ ] Container root privileges are compared with host root.
- [ ] Any created host artifact is listed and removed.
