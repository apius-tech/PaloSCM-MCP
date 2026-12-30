# Changelog

## 2.4.0

New write tools `plan_service`, `plan_service_group` and `plan_tag`. Rules can only use services that exist, and a service covering almost every port is treated like `any`.

## 2.3.0

The push approval shows what SCM will really send, including changes from earlier sessions, instead of only what this server changed itself. If SCM doesn't say, the dialog does. New tools `list_pending_changes` (needs `SCM_REGION`) and `get_push_result`, which reports the result on every firewall.

## 2.2.2

Approvals name dynamic groups that may contain the changed object, and an object named like an IP address is judged by its value.

## 2.2.1

First public release: 23 read-only tools, and optional write tools for addresses, address groups, security rules and pushes, in which the user approves every change.
