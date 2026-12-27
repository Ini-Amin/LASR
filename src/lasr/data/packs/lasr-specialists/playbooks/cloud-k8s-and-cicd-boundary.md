# Cloud, Kubernetes & CI/CD Trust-Boundary Verifier

## Target Surface
Authorized cloud accounts/workloads (AWS/GCP/Azure), Kubernetes clusters and
admission webhooks, container images/registries, GitHub Actions / GitLab CI /
self-hosted runners, and artifact/package pipelines.

## Inputs
- Authorized cloud/K8s/CI scope, read-only workload context or repo workflow
  manifests (`.github/workflows/*`, Helm/K8s YAML, Terraform/IaC).

## Test Order
1. **CI/CD Trigger & Injection Boundaries:**
   - Audit `pull_request_target`, `workflow_run`, `issue_comment`, and reusable
     workflows for untrusted PR head checkout or expression interpolation
     (`${{ github.event.pull_request.title }}`, branch names, commit messages)
     reaching shell steps.
   - Check overly broad `GITHUB_TOKEN` permissions (`contents: write`,
     `id-token: write`, `packages: write`) and OIDC trust policies (`sub` claim
     missing branch/environment constraints).
2. **Cloud Identity, Metadata & Storage Boundaries:**
   - Verify SSRF-to-IMDS isolation (IMDSv2 hop limit, GCP `Metadata-Flavor`
     header requirement, Azure `Metadata: true`), presigned URL scoping/expiry,
     and public/cross-account bucket or registry policies.
   - Check IAM / workload-identity privilege boundaries (`AssumeRole`,
     `PassRole`, overly permissive wildcard trust policies).
3. **Kubernetes & Admission Boundaries:**
   - Review RBAC for unintended pod exec/attach, secret read, CSR approval, or
     mutating/validating webhook bypasses (namespace selector exclusions,
     failurePolicy `Ignore`, annotation/path injection into ingress controllers).
   - Check hostPath mounts, privileged containers, default service-account token
     automounting, and container-to-host network policies.
4. **Dependency & Artifact Integrity:**
   - Check for unclaimed internal package names (dependency confusion), unpinned
     third-party Actions (mutable tags instead of commit SHAs), and unsigned
     release/download pipelines.

## Verification Proof
- Concrete manifest/policy root cause plus minimal authorized proof (e.g.,
  non-destructive read of an authorized canary object, dry-run RBAC `auth can-i`
  evidence, or local workflow/admission repro) and a clean negative control.

## False Positives to Eliminate
- Standard `pull_request` workflows on forks where GitHub automatically strips
  secrets and restricts token permissions to read-only.
- Publicly readable buckets intended to serve public static web assets.

## Safety Limits
- Never exfiltrate production cloud secrets, mutate production IAM/K8s state, or
  publish squatted packages to public registries unless explicitly contracted.
