---
name: scm-setup
description: Guides a user through connecting Claude to Strata Cloud Manager (SCM) for the first time. Use when the user asks how to set up, install, configure or start with the Palo SCM plugin or what it can do, when an SCM tool reports missing settings, a failed login or no firewalls, or when the user asks about firewalls in SCM but no SCM tools are available in this conversation.
---

# Connecting to Strata Cloud Manager

Lead the user one step at a time and wait for each step to work before giving the next. Answer in their language.

**Never ask for the client secret in the conversation.** The user types it into the settings form. If they paste it anyway, tell them to reset it in SCM.

## If the tool `get_started` is available

1. Call it.
2. **Not ready:** explain the problem in one sentence and go through its `steps`. Then call it again.
3. **Ready:** say in two or three sentences what is connected and whether changes are possible. Offer the requests from `try_asking` and run the one the user picks.
4. If changes are possible, explain once: every change is shown in a dialog first, it stays in the candidate configuration, and only a separately approved push affects traffic.

## If it isn't available

The server isn't running here. Ask which app they use:

| App | What to do |
|---|---|
| The Claude app on a computer (chat and Cowork) | The plugin's server gets no settings there. Download the extension <https://github.com/apius-tech/PaloSCM-MCP/releases/latest/download/apius-palo-scm.mcpb>, double-click it, press **Install** and enter the client ID and secret. Node.js is not needed. If installing is blocked, an administrator of the Team or Enterprise plan has to allow it. |
| Claude Code | Check that `node --version` is 22.19 or later, that the plugin is enabled in `/plugin`, and the server's status in `/mcp`. |
| claude.ai in a browser, or mobile | The server runs on a computer, so it isn't available there. Use the desktop app with the extension, or Claude Code. |

They need a service account. An SCM administrator creates it at <https://stratacloudmanager.paloaltonetworks.com/settings/iam/access>: **Add Identity**, type **Service Account**, a role for **All Apps & Services**. Suggest *View Only Administrator* for the first try: then nothing can be changed. SCM shows the secret only once.

After installing, they start a new conversation and say "Help me get started with Palo SCM".
