# Changelog

## 2.2.0

Approvals are easier to read: plain field names, at most three rows per page, and a note that nothing is live until a push.

## 2.1.3

Approvals can no longer interleave, wide characters are counted when splitting pages, and free text is quoted so it can't imitate the dialog.

## 2.1.2

The approval dialog now shows the whole change. Claude Code folds messages after three lines, so longer changes are split into pages, with warnings and affected firewalls first.

## 2.1.1

Accepting the approval dialog is enough; the extra checkbox is gone. A declined and a closed dialog are reported separately.

## 2.1.0

First version prepared for public release: 23 read-only tools, and optional write tools that need the user's approval for every change. `SCM_REGION` has no default any more.
