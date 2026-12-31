---
name: scm-change-workflow
description: Safe workflow for changing Palo Alto Networks firewalls in Strata Cloud Manager. Use whenever the user asks to add, edit, move, disable or delete addresses, address groups, services, service groups, tags, or security, NAT, decryption or policy-based forwarding rules in SCM, or to push configuration.
---

# Changing configuration in SCM

Changes land in the **candidate** configuration. Only a push affects traffic.

1. **Read first.** Find the object and where it is used (`find_object`); for rules, look at the neighbours (`get_rules`): the first matching rule wins. NAT alone allows no traffic, so check that a security rule does. Reuse existing objects instead of creating duplicates.
2. **Folder.** A change in a parent folder (`All`, `ngfw-shared`) reaches every firewall below it. Say so plainly.
3. **Plan.** Call a `plan_*` tool. It changes nothing. Show the user the changes, the firewalls affected and the warnings.
4. **Apply.** `apply_plan` opens a dialog in which the user sees the exact change. If they decline, don't retry and don't look for another way (script, API, other account).
5. **Push separately.** Use `plan_push` only when the user asks for it. Put the ticket number in the description; ask if you don't know it. If the plan says the full list is unknown, have the user check it in SCM first.
6. **Verify.** After a push call `get_push_result` until it stops running and report the result for every firewall. Then check `list_pending_changes`.

If the connection breaks during a change, read the current state first: the change may have been made. If SCM answers that the role doesn't allow a change, tell the user and don't work around it.
