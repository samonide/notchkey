# How we work

## Branches

`main` always holds finished, checked work. Nothing is pushed to it directly: make a branch, open a pull request, merge when the checks pass, then delete the branch.

| Prefix | For | Example |
| --- | --- | --- |
| `feat/` | New features | `feat/unlock-screen` |
| `fix/` | Bug fixes | `fix/save-prompt-lost` |
| `design/` | Look and layout | `design/card-detail` |
| `spike/` | Experiments | `spike/feasibility` |
| `docs/` | Documentation | `docs/install` |
| `chore/` | Tooling and upkeep | `chore/ci` |

## Commits

One change per commit, written as `type(area): what changed`, for example `fix(popup): keep focus after unlock`. Use the prefixes above as types.

## Never commit

- Real passwords, tokens, keys, vault exports or browser profiles
- Real server addresses or email addresses. Use `.example` or `.test`
- Bitwarden source code. It is GPL or under its own licence, and this project is MIT

Every push and pull request is scanned for secrets. If one gets in, treat it as leaked: revoke it first, then clean up.
