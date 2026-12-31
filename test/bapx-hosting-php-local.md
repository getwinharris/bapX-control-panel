# Disposable PHP-FPM Git release proof (branch-only)

The exact stable Hestia source pin 6e1d84cb enables PHP-FPM by default with the
nginx-only installer. The native default web templates route `.php` via
FastCGI to the configured domain pool and the default pool runs as the named
tenant with an explicit `open_basedir`.

The fixture uses exact MIT Azure-Samples/php-docs-hello-world revision
`df425ea6ef61f981c71537ec89d1d821a2de975c`, with its unmodified license and
source hashes, and constructs a deterministic B Git commit changing only
`index.php`. It serves and verifies exact dynamic A (Hello World), B (PHP
must write a synthetic tenant-owned private record and demonstrate path
confinement), then A again through native Hestia document-root changes,
private CA, TLS hostname and leaf pin, and a unique local NAT mapping. It
checks source bytes, native pool ownership, selected PHP/web roots, FPM
service, unselected release/path denial, cross-tenant access, and preservation
of the new private record after code rollback.

A separate static sibling uses the exact Agency Core publication primitive,
and both its selected revision and data/HTTPS contents must remain unchanged
through PHP A/B/A. Agency's existing SiteStore is **static-only**; publishing
PHP there could serve raw code. The PHP bridge is a private test-only native
release operation, not an Agency production deploy route or paid entitlement.

No external database, DNS changes, real user data, external mail, public
traffic, commercial entitlement, or production package installation. This
does not exercise persistent runtime services, arbitrary PHP applications,
or Node. The temporary CI container is deleted even on failure.
