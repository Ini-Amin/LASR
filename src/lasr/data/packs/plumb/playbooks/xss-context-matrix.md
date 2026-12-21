# XSS context matrix playbook

## Use when
User-controlled input appears in HTML, attributes, JavaScript, JSON embedded in
HTML, CSS, or markdown rendering. Determine the exact output context before
choosing a payload; a reflected marker is not proof of execution.

## Context discovery
1. Send a unique alphanumeric marker into each input and locate every
   reflection in the response body and headers.
2. Classify each reflection: HTML text, quoted or unquoted attribute, URL
   attribute, script string, JSON literal, style block, or template fragment.
3. Note encoding, surrounding characters, and whether HTML entities are
   decoded once or twice.
4. Check where the value is stored and rendered later for stored variants.

## Payload ladder
- HTML text: use a simple tag or event handler and verify DOM execution.
- Attribute: break out only if quoting allows it, or use an attribute event
  that fires on the existing tag.
- URL attribute: use a javascript scheme only where the browser context
  allows it and the response Content-Type is HTML.
- Script string: close the string, statement, or script block as required by
  the surrounding syntax; avoid raw closing tags when the parser escapes them.
- JSON in HTML: test whether the parser treats it as script data and whether
  angle brackets are encoded in the response.
- Stored: submit once, then load the rendering page as a clean browser context
  including the target's CSP and cookie scope.

## CSP and filters
- Read Content-Security-Policy before escalating. Test whether a nonce or hash
  restricts inline script and whether external script hosts are allowlisted.
- Check DOMPurify or sanitizer output in the browser DOM, not just server
  source. Mutation XSS appears only after browser parsing.
- If direct tags are filtered, try alternate event handlers, SVG or MathML
  parsing quirks, and double encoding only where the application decodes twice.

## Verification
- Capture the executed marker in DOM or console and store the response hash.
- Show baseline marker reflection and a probe with the exact payload.
- For stored XSS, prove another identity or a fresh session loads and executes.

## False positives
- Payload is escaped in the HTML source but decoded in a later JS step.
- Content-Type is JSON or text and browser does not parse as HTML.
- Console error only, no payload execution.
- Headless test context had CSP disabled unlike the real target page.
