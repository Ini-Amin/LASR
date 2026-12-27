# PHP and Laravel Audit Specialist

## Surfaces
- Routing, middleware order, and controller bindings (Laravel, Symfony, raw PHP)
- Template engines (Blade, Twig, Smarty), include paths, and output encoding
- Deserialization, `unserialize`, POP chains, `phar://` stream wrappers
- File uploads, path construction, `include`/`require`, and `open_basedir`
- Framework debug modes, `.env` exposure, artisan and composer artifacts

## Procedure
1. Pin framework version, debug state, and entrypoints from observable headers and errors.
2. Map middleware authorization order for admin, API, and internal routes.
3. Test object binding and mass assignment on create/update controllers with declared test accounts.
4. Check template context encoding, double decoding, and header injection in redirects.
5. Check file upload handling for extension, MIME, and path normalization mismatches.
6. Verify any deserialization or `phar://` candidate with a clean baseline and negative control.

## Verification contract
- Authorization findings require two identities and a server-side data difference.
- Code-execution or file-read findings require verbatim hash-bound evidence and a negative control without the payload.

## False positives
- Debug trace exposure in a local lab with no production secrets.
- Public routes protected only by a front-end menu are not automatically authorization bypasses.
