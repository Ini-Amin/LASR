# CSRF and IDOR Comparisons

# CSRF/IDOR skill

Never claim IDOR from a public single object alone. Use two fixtures
owned by the test operator, compare identities A→A, B→B, B→A, anon→A,
then the same for anonymous ID substitution.

For CSRF, scan the state-changing request with valid cookie but no
token before attempting any header bypass.
