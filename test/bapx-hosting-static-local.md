# Disposable static Git hosting acceptance

This is a test-only native integration fixture, not a product entitlement,
tenant provisioning route, deploy adapter, or production service.

## Exact sources

- Hestia stable fork: `6e1d84cb7a64f9840e8f702e0f31fc17c8127bc0`; build
  and install the local CI packages from this exact source in the disposable
  Hestia Docker environment only. The fixture checks installed critical
  command source against the checkout.
- Agency main: `2ea64882e0579c388c248396c3e33ee9f5310cbc`; existing
  `publish-site stage/release/status` owns static publication snapshots and
  project/owner binding. Verify the exact checkout before compiling the Core.
- The common native fixture guard/CLI helper from
  `d8467879d486070d8adc5831b72c69f7b71cdb6e:test/bapx-hestia-api-local.py`
  is checked by file SHA-256 before use. It is not part of the installed
  Hestia source.
- Public open-source project:
  [Start Bootstrap Bare](https://github.com/StartBootstrap/startbootstrap-bare/tree/9e17b3746e253e04eef809c9b5c8a303cb98ca13)
  at `9e17b3746e253e04eef809c9b5c8a303cb98ca13`, MIT license. All four
  prebuilt static assets and unchanged LICENSE are pinned by SHA-256.
  No project build, npm installation or browser execution (its upstream
  page includes a CDN script). HTTP probes compare actual delivered bytes.

Source-only preflight (no Hestia calls):

```sh
python3 -B test/bapx-hosting-static-local.py --source-only /absolute/oss-checkout
```

Native tests run only inside the expressly opted-in, root-owned disposable
Hestia CI container, with `BAPX_DISPOSABLE_HOSTING_TEST=1`,
`BAPX_DISPOSABLE_API_TEST=1`, and the exact stable Hestia source SHA.
The branch-only focused workflow is deliberately not a release/main
workflow. Do not merge that workflow into the default branch.

## Acceptance, and what it does not prove

For each fictional Smart/Pro/Max tenant (native site caps 1/10/25), the fixture
creates its own native user/package/domain, verifies no DNS zone, publishes
the same Git A through the real Agency release primitive, and lets a test-only
bridge copy the selected static allowlist into an owned native release
directory. Hestia's existing same-domain docroot command selects that
release. Private-CA TLS, hostname, exact leaf, and native NAT-to-local-interface
binding must all verify before the fixture reads delivered HTML and assets.
There is no public DNS, public IP connection, production key, real account
or customer workload.

A synthetic Git B modifies only index.html. Upgrade and republish A for each
tenant; the rollback produces a new Agency release identity with the
original Git bytes. While B serves, write private synthetic business data
outside the content root; preserve that newer write through rollback.
Check the other two tenants' exact HTTPS bytes, selected release receipts
and private marker hashes before/after every switch. Wrong owner publication
status, native wrong-owner domain/docroot and cross-user private file reads
must fail. This is not an atomic zero-downtime or public ingress claim.

Fill each native package to its exact site cap using disposable empty
domains and require native limit code 8 for the extra domain, with no
extra record. Synthetic native disk limits 64/128/256 MiB are deliberately
small and separate from the current planned 5/25/62.5 GB **shared workspace**
allowances. Measure actual synthetic private data with Hestia and require
native package downgrade to 1 MiB to fail code 8 without changing the
tenant package. This proves native package policy, not kernel filesystem
quota enforcement or a paid bapX entitlement. PHP, Node and other dynamic
hosting are outside this acceptance; no new dependency/install on production.

The fixture removes only the unique owned disposable tenants/packages and
the local temporary source/CA data. The controlled CI container and network
are removed even on failure. No private keys, passwords or raw native
provider logs are published. Source or CI success must not be called live
hosting, customer migration, production HTTPS, checkout or mail readiness.
