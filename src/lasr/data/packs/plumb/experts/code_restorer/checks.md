# Target Code Restorer Verification Checklist

- [ ] Artifact hash or revision identifies the restored context.
- [ ] The sink and its immediate guards appear in the reconstruction.
- [ ] Decompiler-generated statements carry confidence markers.
- [ ] Source maps are compared against the deployed bundle hash.
- [ ] Runtime traces confirm the critical branch where available.
- [ ] Framework defaults are labeled inferred until observed.
- [ ] Unrecoverable code stays explicit.
- [ ] Restoration scope remains tied to the finding path.
