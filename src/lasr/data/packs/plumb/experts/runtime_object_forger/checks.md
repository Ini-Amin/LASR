# Runtime Object Forger Verification Checklist

- [ ] Target parser and content type are identified.
- [ ] A benign baseline object maps successfully.
- [ ] Each payload adds one behavior-changing property per trial.
- [ ] The target class and setter path are confirmed.
- [ ] Parser errors are distinguished from sink execution.
- [ ] Side effects use a harmless observable target.
- [ ] Payload works with a fresh session and clean server state.
- [ ] Unknown or failed class names are recorded.
