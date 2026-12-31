# Palo SCM MCP by Apius

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Inspect and manage Palo Alto Networks firewalls in Strata Cloud Manager (SCM) from an AI assistant.** Made by [Apius Technologies](https://github.com/apius-tech), not by Palo Alto Networks. An [MCP](https://modelcontextprotocol.io) server for Claude Code and other MCP clients that talks directly to the SCM REST API. For firewalls and Panorama managed through the PAN-OS API, see [Palo-MCP](https://github.com/apius-tech/Palo-MCP).

> **Warning:** this server gives an AI model access to your firewall configuration. Models make mistakes. Give the service account only the role it needs, and read every change before you approve it.

- **You decide what it can do** with the roles of the service account. With *View Only Administrator* as its only role, it can only read.
- **You approve every change** in a dialog opened by the server itself. The model can't answer it.
- **No SDK, no telemetry, nothing written to disk.** Secrets in responses are masked.

## Quick start

### 1. Create a service account in SCM

1. Open [Identity & Access Management](https://stratacloudmanager.paloaltonetworks.com/settings/iam/access) (**System Settings → Identity & Access Management**) and select your tenant.
2. Press **Add Identity**, choose the type **Service Account** and give it a name.
3. Copy the **Client ID** and **Client Secret**. SCM shows the secret only once.
4. Assign a role for **All Apps & Services**. To start safely choose *View Only Administrator*: then nothing can be changed.

### 2. Install

| You use | Install |
|---|---|
| The **Claude app** on a computer (chat and Cowork) | the extension: one file, no terminal, no Node.js |
| **Claude Code**, in a terminal or in the app's Code tab | the plugin |
| Claude in a **browser or on a phone** | nothing: the server runs on your computer, so use one of the above there |
| Another MCP client | [see below](#other-mcp-clients) |

**Extension:** download [`apius-palo-scm.mcpb`](https://github.com/apius-tech/PaloSCM-MCP/releases/latest/download/apius-palo-scm.mcpb), double-click it, press **Install** and enter the client ID and secret. The secret is kept in the system's secure storage. To update, install the newer file the same way. In a Team or Enterprise plan an administrator may have to allow the extension.

**Plugin** (needs Node.js 22.19 or later):

```sh
claude plugin marketplace add apius-tech/PaloSCM-MCP@claude-plugin
claude plugin install apius-palo-scm@apius-palo-scm
```

In Claude Code type `/plugin`, select **Palo SCM MCP by Apius** and configure it: enter the client ID and secret. Then type `/reload-plugins`.

### 3. Say "Help me get started with Palo SCM"

Claude checks the connection, tells you what the account can do and suggests first questions. If something is wrong, it guides you through the fix. Never paste the secret into the conversation.

Changes need an app that can show the server's approval dialog. Where it can't, changes are refused and only reading works.

### Other MCP clients

```json
{
  "mcpServers": {
    "palo-scm": {
      "command": "npx",
      "args": ["-y", "github:apius-tech/PaloSCM-MCP"],
      "env": {
        "SCM_CLIENT_ID": "mcp@1234567890.iam.panserviceaccount.com",
        "SCM_CLIENT_SECRET": "your-secret"
      }
    }
  }
}
```

### Settings

| Variable | Meaning |
|---|---|
| `SCM_CLIENT_ID` | service account, `name@<TSG ID>.iam.panserviceaccount.com` (required) |
| `SCM_CLIENT_SECRET` | the secret, or a 1Password reference `op://vault/item/field`, read with the `op` CLI |
| *(macOS keychain)* | used when the secret is empty: `security add-generic-password -s PaloSCM-MCP -a "<client id>" -w` |
| `SCM_TSG_ID` | only to work in another tenant than the one in the client ID |
| `SCM_REGION` | only if the data region can't be detected, e.g. `de` |

## Try asking

- "Which rules on Branch-FW let traffic in from the internet?"
- "Where is 10.1.2.3 used?"
- "What are the most important open incidents that aren't best-practice findings?"
- "Which rules have had no hits for 90 days?"
- "What was blocked for 10.1.2.3 in the last hour, and by which rule?"
- "Is every firewall running the latest pushed version?"

## Tools

| Tool | Shows |
|---|---|
| `get_started` | whether the setup works, what the account can do, and what to ask first |
| `list_folders`, `list_snippets`, `list_devices` | hierarchy, firewalls, versions, HA, licences |
| `get_rules` | security, NAT, decryption, app override, authentication, PBF, QoS, DoS and SD-WAN rules in evaluation order |
| `get_objects` | addresses, groups, services, tags, applications, EDLs, HIP |
| `get_network` | zones, interfaces, routing, IKE/IPsec, DNS proxy, DHCP |
| `get_security_profiles` | threat, URL, DNS, file and decryption profiles |
| `get_device_settings` | management, DNS/NTP, sessions, updates |
| `get_identity` | authentication, server profiles, certificates |
| `find_object` | an object by name or IP, with the groups and rules that use it |
| `get_live_state` | current routes and interface state from the firewall itself (needs a role above View Only) |
| `get_logs` | traffic, threat, URL, decryption, GlobalProtect, User-ID, authentication, system and config logs from Strata Logging Service, with filters |
| `get_logging`, `get_sls_forwarding` | where logs go from the firewalls and from Strata Logging Service |
| `summarize_incidents`, `list_incidents`, `get_incident` | SCM incidents with remediation |
| `get_zero_hit_rules` | rules without hits (Config Cleanup) |
| `list_optimizable_rules`, `get_rule_recommendations` | broad rules and narrower proposals (Policy Optimizer) |
| `list_pending_changes`, `get_push_result`, `list_jobs`, `get_job`, `list_config_versions`, `get_running_versions`, `list_local_config_versions` | changes not pushed yet, the result of a push on each firewall, jobs, change history, versions on firewalls |

`location` is a folder or a firewall (hostname or serial number). Configuration is read from the **candidate**, so it can contain changes that haven't been pushed. Some tools need the matching SCM licence.

## Making changes

With a service account whose role allows changes. SCM refuses them for any other account.

| Tool | Does |
|---|---|
| `plan_address`, `plan_address_group`, `plan_service`, `plan_service_group`, `plan_tag`, `plan_security_rule`, `plan_nat_rule`, `plan_decryption_rule`, `plan_pbf_rule`, `plan_rule_move` | prepares a change and shows the difference; changes nothing |
| `plan_push` | prepares a push to the firewalls, limited to this service account's own changes |
| `apply_plan` | carries out one plan after you approve it |

- **Approval comes from a person.** The server asks through [MCP elicitation](https://modelcontextprotocol.io/specification/2025-06-18/client/elicitation) and shows the exact change, the firewalls it reaches and warnings, for example about very broad rules. A client without elicitation can't change anything. An automation that you set up to answer such dialogs bypasses this protection.
- **What you approve is what runs.** A plan works once, expires after 30 minutes, and is refused if the item changed in the meantime.
- **Small scope.** Only addresses, static address groups, services, service groups, tags, and security, NAT, decryption and PBF rules can be changed. Changes stay in the candidate until a separately approved push.
- **The role is the final safeguard.** The server has no switch of its own for read-only use; to rule out changes, use an account whose only role is *View Only Administrator*. Roles add up.

## Privacy

- **No data collection**, telemetry or analytics.
- **Direct communication only:** requests go from your machine only to Palo Alto Networks: `auth.apps`, `api.strata` and `api.sase` at `paloaltonetworks.com`, for pending changes the web panel hosts of your region (`paas-<number>.prod.<region>.panorama.paloaltonetworks.com`), and for logs `pa-<region>01.api.prismaaccess.com`.
- **Your AI provider sees the answers.** Firewall configuration returned by the tools becomes part of the conversation with your model. Known secret fields are masked, but names, addresses and descriptions are not. Logs show who connected where: user names, addresses, visited domains.
- **Nothing is stored.** Data and plans live only in memory.

## Development

```sh
npm ci && npm test && npm run typecheck
node scripts/smoke.mjs <folder> <firewall> <ip>   # every read tool against a live tenant
node scripts/smoke-plans.mjs <folder>             # plans only, declines every approval
```

Both live scripts take the `SCM_*` variables above; use a View Only account. See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md).

## Disclaimer

Provided "as is", without warranty of any kind. You are responsible for what a model does through this server. Try it in a lab first and keep your own change control. Report security problems as described in [SECURITY.md](SECURITY.md).

Not affiliated with or endorsed by Palo Alto Networks. Palo Alto Networks, PAN-OS, Panorama, Prisma and Strata are trademarks of Palo Alto Networks, Inc.

## License

[MIT](LICENSE). See also [NOTICE](NOTICE).
