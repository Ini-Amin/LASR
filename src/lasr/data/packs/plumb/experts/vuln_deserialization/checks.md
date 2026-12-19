# Deserialization Auditor Verification Checklist

- [ ] The untrusted entry point and serialized format are confirmed.
- [ ] Target classpath and runtime libraries are known.
- [ ] The minimal payload targets one gadget or handler path.
- [ ] Parser errors are distinguished from sink execution.
- [ ] Side effects use a harmless marker or controlled callback.
- [ ] The payload is tested against the matching target version.
- [ ] Class allowlists and filters are accounted for.
- [ ] Payload encoding and decoding steps are saved exactly.
