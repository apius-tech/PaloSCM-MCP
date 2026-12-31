---
name: getting-started
description: First steps with Palo SCM MCP by Apius. Use when someone has just installed the plugin, asks how to set it up or what it can do, or when its tools report missing settings, a failed login or no firewalls.
---

# First steps

Guide the user in their language, one step at a time. Wait for each step to be done before giving the next.

1. Call `get_started`.
2. **Not ready:** explain the problem in one sentence and go through its `steps`. Suggest *View Only Administrator* for the first try. The client secret goes only into the settings form, never into the conversation. If the user pastes it anyway, tell them to reset it in SCM. Then call `get_started` again.
3. **Ready:** say in two or three sentences what is connected, how many firewalls there are, and whether changes are possible. Offer the requests from `try_asking` and run the one the user picks.
4. If changes are possible, explain once: every change is shown in a dialog first, it stays in the candidate configuration, and only a separately approved push affects traffic.
