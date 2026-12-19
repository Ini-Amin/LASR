# Attack Chain Analyst Verification Checklist

- [ ] Each link names its starting privilege, action, and resulting artifact.
- [ ] The next component is shown accepting the artifact from the prior link.
- [ ] The chain starts from a defined anonymous or low-privilege position.
- [ ] Links are tested both separately and in sequence.
- [ ] Every assumed permission is verified against the observed token or response.
- [ ] Unproven links are excluded from the demonstrated outcome.
- [ ] Impact is bounded by the last resource actually reached.
- [ ] A replay transcript or driver proves the complete order.
