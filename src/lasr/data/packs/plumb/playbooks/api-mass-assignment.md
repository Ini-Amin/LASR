# API mass assignment and property binding playbook

## Use when
Endpoints accept JSON, form data, or multipart updates for users, profiles,
organizations, projects, billing, or settings. The server may bind request
fields directly to an internal model or allow nested objects.

## Recon
1. Read your own object as a privileged-facing or self endpoint and record
   every response field. Hidden fields often reveal bindable property names.
2. Check docs, JavaScript bundles, schema files, and GraphQL types for fields
   not exposed in the UI.
3. Record the baseline fields that the UI normally sends for create and update.

## Probe sequence
1. Create a low-privilege test object and add one candidate privileged field
   at a time: role, admin, owner, active, verified, plan, balance, credit,
   limit, permissions, organization_id, tenant_id, status, is_staff, and
   internal flags.
2. For nested binding, add nested objects and dotted or bracket keys such as
   profile.role, settings.plan, or user[role] when the parser supports them.
3. Test update methods (PUT, PATCH, POST, and method override) because one
   handler may whitelist fields and another may not.
4. For mass assignment on registration or invite, see whether fields accepted
   during create persist and are honored by authorization checks immediately.
5. If the response hides the change, read the object back with a privileged or
   fresh session and verify the stored field value.
6. Try read-only fields and computed fields to see whether they are trusted
   when echoed back on a later update.

## Verification
- Baseline object JSON, probe request, and post-update read proving the field
  changed and grants an observable capability or data scope.
- Show a normal update without the field leaves the value unchanged.
- For nested parameter binding use a second syntax only if the first is
  rejected; keep each request minimal.

## False positives
- Field appears in the response because the server echoes input but stores a
  separate sanitized value.
- Admin flag affects UI labels only and API authorization ignores it.
- Role field was already settable by the user by design.
- Update was applied to a duplicate object created by retry, not the original.
