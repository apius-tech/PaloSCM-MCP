# AGENTS.md

MCP server for Strata Cloud Manager. The service account's role decides whether it can write; there is no read-only switch. TypeScript, Node 22+, vitest. Commands: `npm run build`, `npm test`, `npm run typecheck`, `npm run build:plugin`.

## Rules

- `ScmClient` sends GET, plus POST only to the fixed read-only paths in `SEARCHES`. Never add another method or a free-form path to it.
- Every write goes `plan_*` → `Plans.apply` → `ScmWriter`. Never call `ScmWriter` from anywhere else, never skip or pre-answer the elicitation, and build its text only from the plan. Claude Code shows only three lines of a message and can't unfold the rest, so keep the paging in `confirmationPages`; in its own terminal the lines use the full width. Form fields are no way around it: the fullscreen mode cuts their descriptions, and a field per fact means scrolling. Check both display modes with `scripts/try-dialog.sh`.
- `ScmWriter` changes only the resources in `WRITABLE`, never retries a change whose outcome is unknown, and always pushes with `admin` set to its own account.
- Tool input never becomes part of an API path, except IDs validated by a strict pattern. Paths live in `src/api/resources.ts`.
- Resolve every folder or firewall through `Locations`: SCM answers an unknown folder with an empty list, not an error.
- This is a public repository: never commit real tenant data (TSG IDs, serials, hostnames, addresses, ticket numbers).
- Automated live tests use a View Only account. Real writes happen only together with the user. Never print or commit secrets.
- `scripts/check-specs.mjs` runs weekly and fails when a path in `src/api/resources.ts` disappears from the published specs.
- After adding a resource, run `scripts/smoke.mjs`: some endpoints in the published specs answer 404 or 500.

## API behaviour worth knowing

- A query with `device=` ignores `position` and returns the whole rulebase. Use `fetchRules`.
- `/config/device/v1/*` settings answer HTTP 500 to `limit`/`offset`.
- `total` is wrong on some endpoints (config versions report the page size).
- The access token names the roles of the service account (claim `access`). `get_started` uses them. The login answers 401 to a wrong ID or secret and 500 to a tenant the account has no access to.
- `Region` reads the data region from `/subscription/v1/instances`, which answers HTTP 415 to clients that accept Brotli. Other apps of a tenant can run in other regions.
- Incidents need the right `X-PANW-Region`; a wrong region gives an empty list, and an unknown filter property is ignored. Expose filters only as enums.
- Config Cleanup calls the SCM manager `SCM`, Policy Optimizer calls it `cloud_managed`. Both match only rules defined directly in `location` and answer an unknown one with an empty list.
- A push job (`CommitAndPush`) reports OK even when a firewall failed. Only its child jobs (`CommitAll`, by `parent_id`) show the real result. `config-versions/running` already names the new version while the firewall is still committing.
- NAT rules can't be moved: `:move` answers HTTP 500, and Palo Alto Networks tracks the gap as ADI-61451 (`scripts/watch-nat-move.sh` watches it weekly for issue #8). Changing `position` with PUT is accepted but has no effect.
- QoS policy rules can't be written: the API (and its spec) has no zones, addresses or services for them, so a new rule would match everything and an update could wipe the conditions. PBF rules have no `:move`.
- SCM lists built-in decryption, PBF and QoS entries in `All` with only id, name and folder. Never update them.
- Live state (`/operations/v1/jobs/*`) answers HTTP 403 to a View Only account. A firewall with the advanced routing engine answers the old route command with success and no result.
- Policy Optimizer's list always reports `recommendation_count: 0`; only the per-rule endpoint has the real recommendations.
- Pending changes are not in the public API. `src/api/pending.ts` reads them from the undocumented API of the web panel (`paas-N.prod.<region>.panorama.paloaltonetworks.com`), which accepts service accounts. It answers an unknown version with the latest one, and no changes with the text `No changes found`. Any surprise must stay an error, never an empty list.
- Logs are not in the public API either. `src/tools/logs.ts` reads them from the API of the Log Viewer (`pa-<region>01.api.prismaaccess.com`), which accepts service accounts, View Only included. It silently ignores unknown columns, in filters too, and then returns unfiltered logs: check every column against `fieldList` and filter only by requested columns. It builds SQL from the values, so keep quotes and backslashes out. In "contains" filters `_` matches any character. The public `/insights/v3.0` twin answers `Table not found`.
- `config-versions` and rules describe the candidate or pushed SCM configuration, not local settings on the firewall.
