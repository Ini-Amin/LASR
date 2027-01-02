# GraphQL Offensive Review

# GraphQL offensive skill

Reconnaissance sequence: anonymous introspection, full `__schema` type
exploration, `__type` fields, then sensitive queries and diagnostic
functions. Aliased fields help test authorization behavior across query
fields. Always store JSON request/response pairs.

Flag a vulnerability only when data or command capability differs from
what a public introspection endpoint is meant to provide.
