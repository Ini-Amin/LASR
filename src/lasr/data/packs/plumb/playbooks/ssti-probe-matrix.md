# Server-side template injection probe matrix

## Use when
User input appears in rendered pages, emails, PDFs, previews, or error pages
processed by a server template engine. Start with harmless arithmetic and
string operations before attempting object traversal.

## Polyglot and engine probes
1. Send an expression that evaluates under multiple engines, for example
   ${7*7}, {{7*7}}, and <%= 7*7 %>. If output becomes 49, the input is being
   evaluated. Keep each probe in a separate request for evidence.
2. Confirm plain reflection first by sending a marker without delimiters.
   A marker reflected verbatim is not SSTI.
3. Identify engine family with syntax-valid probes for Jinja2/Twig, Freemarker,
   Velocity, Mako, ERB, and Thymeleaf. Record exact evaluated output.
4. Test string operations and basic accessors to learn sandbox limits, for
   example {{7*'7'}} and bracket access to a harmless constant.
5. Only after evaluation is proven, test bounded object traversal needed to
   show impact, such as reading a configuration value or environment variable
   with a known benign name. Stop at the smallest proof.

## Verification
- Use baseline request with plain marker, probe with delimiters, and a control
  request with a malformed expression that should stay literal.
- Quote the exact rendered response containing the evaluated value.
- Record content type and whether the response is HTML, PDF text, or email.

## False positives
- Client-side template evaluated the expression in the browser.
- The framework stores the value and renders it later with escaping in a
  different context.
- Expression produced the same digits during a random or cached response.
- Error page reflects the payload inside a JSON string, which is literal echo.

## Bounded impact checks
- Prefer reading a harmless version string or a configured non-secret constant.
- Avoid spawning processes or calling tools unless the goal requires code
  execution proof and the environment is isolated.
- Rate limit probes; template compilation failures can be expensive.
