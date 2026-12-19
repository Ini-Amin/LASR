# Dynamic Behavior Prober Verification Checklist

- [ ] The probe list states a purpose and maximum request volume.
- [ ] A baseline is captured before each variation.
- [ ] Responses record headers, body hash, timing, and redirects.
- [ ] Repeated requests separate stable behavior from noise.
- [ ] State-changing methods are used only where approved.
- [ ] Cached and uncached paths are distinguished.
- [ ] Round-robin backend effects are considered.
- [ ] Each observation states what is not yet proven.
