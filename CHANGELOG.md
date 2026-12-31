# Changelog

## 4.4.1

- Setup help and README follow the Claude app, where chat and Cowork are now one: use the extension there and the plugin in Claude Code.
- An approval dialog that nobody answers for 10 minutes now says so, and that nothing was changed.

## 4.4.0

- **Fewer approval dialogs:** in Claude Code's terminal they use the full width of the window, so most changes fit in one. Fields that are "any" are shown together.
- **`plan_decryption_rule`** creates, updates and deletes decryption rules, and `plan_rule_move` moves them.
- **`plan_pbf_rule`** creates, updates and deletes policy-based forwarding rules. SCM's API can't move them.

QoS rules stay read-only: SCM's API doesn't show which traffic they match, so a change could not be shown for approval or made safely.

## 4.3.1

- Setup help fits how the server was installed, as an extension or as a plugin.
- The skill is now called `scm-setup` and also helps where the server isn't running, for example in chat, by pointing to the desktop extension.
- README: a table shows what to install for which app.

## 4.3.0

**Guided first use:** say "Help me get started with Palo SCM". `get_started` checks the settings, login, role, region, firewalls, logs and approval dialogs, explains how to fix what is missing, and suggests first questions. Login and settings errors now say what is wrong and what to do.

## 4.2.0

**`get_logs` reads firewall logs** from Strata Logging Service: traffic, threat, URL, decryption, GlobalProtect, User-ID, authentication, system and config, filtered by firewall or folder, time, address or subnet, port, action, severity, user, rule and application. *View Only Administrator* is enough.

It uses the API behind SCM's own Log Viewer at `pa-<region>01.api.prismaaccess.com`. That API is undocumented and may change; the tool then reports an error instead of wrong results.

## 4.1.0

**Install in the Claude desktop app with a double-click:** every release now has an `apius-palo-scm.mcpb` file that asks only for the client ID and secret. The app doesn't pass plugin settings to a server, so the plugin alone can't start there.

**Less to configure:** the TSG ID comes from the client ID, the data region from SCM, and `SCM_CLIENT_SECRET` also takes a 1Password reference (`op://…`). `SCM_TSG_ID` and `SCM_REGION` still override this. A TSG ID already set in the plugin stays in use.

The 1Password CLI is also found when the server is started by a desktop app.

## 4.0.1

The plugin links to its documentation, support and privacy information.

## 4.0.0

**The plugin is now called `apius-palo-scm` ("Palo SCM MCP by Apius")** and its server `apius-scm`, so that nobody takes it for a product of Palo Alto Networks. Tool names change with it, e.g. in permission rules. The tools and the `SCM_*` variables stay the same.

## 3.1.2

The plugin has an icon.

## 3.1.1

Long approval dialogs say "OK = next" instead of "Accept = next": the button is called Submit in the Claude desktop app.

## 3.1.0

New write tool `plan_nat_rule` for source and destination NAT. SCM's API can't move NAT rules: a new one goes to the bottom of its section, and you move it in the SCM panel.

New read tool `get_live_state`: the current routing table, or the route to one address, and the state of interfaces, read from the firewall. SCM refuses it to View Only accounts.

## 3.0.0

**The service account's role alone decides what the server can do.** The write tools are always there, and `SCM_ALLOW_WRITE` ("Allow changes" in the plugin) is gone; `false` no longer has an effect. To rule out changes, use an account whose only role is *View Only Administrator*. You still approve every change in a dialog.

## 2.4.0

New write tools `plan_service`, `plan_service_group` and `plan_tag`. Rules can only use services that exist, and a service covering almost every port is treated like `any`.

## 2.3.0

The push approval shows what SCM will really send, including changes from earlier sessions, instead of only what this server changed itself. If SCM doesn't say, the dialog does. New tools `list_pending_changes` (needs `SCM_REGION`) and `get_push_result`, which reports the result on every firewall.

## 2.2.2

Approvals name dynamic groups that may contain the changed object, and an object named like an IP address is judged by its value.

## 2.2.1

First public release: 23 read-only tools, and optional write tools for addresses, address groups, security rules and pushes, in which the user approves every change.
