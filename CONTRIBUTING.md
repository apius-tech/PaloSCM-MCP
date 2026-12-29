# Contributing

1. Open an issue first for anything larger than a small fix.
2. Read [AGENTS.md](AGENTS.md): it holds the safety rules and the SCM API behaviour that isn't in the official docs.
3. Add a test. `npm test` and `npm run typecheck` must pass.
4. **Never include real tenant data**: no TSG IDs, serial numbers, hostnames, addresses or secrets in code, tests, issues or logs. Use `HQ-FW`, `10.0.0.0/8` or `192.0.2.0/24`.

**Releasing:** raise the version in `package.json`, `package-lock.json` and `src/server.ts` and add it to `CHANGELOG.md`. CI then publishes the plugin from `main` to the `claude-plugin` branch and creates the GitHub release. If the server changed without a new version, e.g. after a dependency update, CI publishes it as the next patch version; choose a version above the latest release.
