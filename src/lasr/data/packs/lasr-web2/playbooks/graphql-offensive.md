# GraphQL offensive review playbook

Goal is not merely "introspection works" — establish what can be reached and read.

## 1. Introspect
- `{__schema{queryType{name} types{name}}}`
- `{__type(name:"UserObject"){name fields{name type{name kind}}}}`
- Enumerate `queryType.fields.args` and `mutationType.fields.args`.
- Test level/authorization headers (`X-DVGA-MODE: Beginner`) to see whether a higher access mode changes responses.

## 2. Reach sensitive data
- Query fields exposing usernames/passwords or tokens (`{users{username password}}`).
- Aliases can repeat the same field to test caching or authorization differences.

## 3. Diagnostic / execution surfaces
- Inspect `systemDiagnostics(username,password,cmd)` after learning the credential source.
- Test direct command arguments only after valid credential material has been obtained through the document's own data flow.

## 4. Evidence
- Keep the exact GraphQL request and response pair for introspection, data read, and execution separately.
- Try unauthenticated and authenticated cases; missing credentials should be rejected.
