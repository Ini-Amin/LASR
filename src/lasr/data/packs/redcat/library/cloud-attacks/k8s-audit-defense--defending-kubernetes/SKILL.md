# Kubernetes Audit Defense

**Domain:** cloud-attacks - defending Kubernetes clusters with audit logs and policy review.

## Purpose
Detect and reduce risky Kubernetes activity by reviewing audit logs, RBAC, admission controls, and runtime behavior. The goal is defensible cluster configuration and observable privilege use.

## When to use
- A cluster needs a security review or post-incident investigation.
- Suspicious pod creation, exec, secret access, or role binding changes are reported.
- Detection coverage for Kubernetes control plane activity is being assessed.

## Workflow
1. Confirm audit logging is enabled and retained, with policy covering metadata and request bodies where needed.
2. Inventory nodes, namespaces, service accounts, workloads, and ingress paths.
3. Review cluster-admin and wildcard role bindings, especially to service accounts and anonymous groups.
4. Inspect pod security settings: privileged containers, hostPath mounts, host networking, added capabilities.
5. Analyze audit events for secret reads, exec and attach sessions, pod creation, and role changes.
6. Check admission policies and namespaces for enforcement gaps or broad exemptions.
7. Correlate control plane events with node runtime telemetry and image provenance.
8. Prioritize findings by reachable privileges and exposure, then define hardening actions.

## Signals and validation
- Role binding creation that grants broad permissions to a workload identity outside normal deployment.
- Pod spec with hostPath, privileged mode, or host namespace access in a workload that does not need it.
- Exec or attach requests from an unusual identity, source address, or time window.
- Secret list or get activity concentrated on service account tokens and cloud credentials.

## Pitfalls
- Treating default RBAC sprawl as acceptable because it came with the distribution.
- Relying on audit logs alone while ignoring kubelet, container runtime, and node logs.
- Assuming namespace boundaries isolate tenants without testing role and service account permissions.
- Failing to account for short-lived credentials and automounted service account tokens.

## Output contract
- Findings list with affected namespace, identity, resource, and evidence references.
- Risk-ranked RBAC and workload configuration issues.
- Detection rules or audit query examples for confirmed risky behaviors.
- Hardening plan with candidate admission policies and validation steps.
