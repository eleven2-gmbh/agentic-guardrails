<div align="center">

# agentic-guardrails

**Let Claude Code work on your Mac – inside limits it cannot change.**

[![Release](https://img.shields.io/github/v/release/eleven2-gmbh/agentic-guardrails?sort=semver)](https://github.com/eleven2-gmbh/agentic-guardrails/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache_2.0-blue)](LICENSE)
![macOS](https://img.shields.io/badge/platform-macOS-lightgrey?logo=apple)
![Python: standard library only](https://img.shields.io/badge/python-stdlib_only-3776AB?logo=python&logoColor=white)
![Claude Code 2.1.314+](https://img.shields.io/badge/Claude_Code-2.1.314%2B-D97757)

[How it works](#how-it-works) · [Quick start](#quick-start) · [Configuration UI](#configuration-ui) ·
[Configure](#configure) · [Design notes](docs/design-notes.md)

</div>

A coding agent runs shell commands with your rights: your ssh keys, your cloud logins, your
customers' servers, every package registry. **agentic-guardrails** hardens
[Claude Code](https://code.claude.com) on a developer's Mac so that the agent stays useful
and the risky moves need you: root-owned managed settings, the macOS sandbox with a network
allowlist, a hook that reads every command before it runs, and package protection against
supply-chain attacks – all generated from one small policy you can read in a minute.

Maintained by [eleven2 gmbh](https://www.eleven2.de), used every day on our own machines.

```mermaid
flowchart LR
  subgraph build["Your policy – built once, installed root-owned"]
    direction TB
    B["baseline.json<br/><i>product rules</i>"] --> BP["build.py<br/>merge · check · diff"]
    O["org.json<br/><i>your organisation</i>"] --> BP
    L["local.&lt;host&gt;.json<br/><i>this machine</i>"] --> BP
    UI(["Configuration UI<br/><i>optional</i>"]) -. edits .-> O
    UI -. edits .-> L
    BP --> P["policy.json"]
    BP --> M["managed-settings.json"]
  end

  subgraph run["Every tool call Claude makes"]
    direction TB
    CC(["Claude Code"]) --> H{"PreToolUse hook<br/>guard.py"}
    H -- "no objection" --> R{"Managed permission rules<br/>allow · ask · deny"}
    H -- "ask / deny" --> YOU(["you decide"])
    R --> SB["macOS sandbox (Seatbelt)<br/>working directories only"]
    SB --> NET["Network allowlist<br/>proxy, ssh through ssh-proxy"]
    SB --> PKG["Socket Firewall<br/>7-day release age, no install scripts"]
  end

  P --> H
  M -- "install.sh (sudo)" --> R
```

## Highlights

- **Settings Claude cannot touch.** `managed-settings.json` is installed root-owned: no
  bypass mode, only managed hooks and permission rules, credential files denied.
- **Every command read before it runs.** The hook knows how `git`, `gh`, `ssh` and package
  managers start programs or move data, and asks you in exactly those cases.
- **A real boundary underneath.** Each shell command runs in the macOS sandbox, writes stay
  in your working directories, network only to an allowlist – for ssh too.
- **Supply-chain protection by default.** Installs go through Socket Firewall, new releases
  wait 7 days, no install scripts, wheels only.
- **One policy, three layers.** Product baseline, organisation, machine. Layers may add
  facts and tighten rules; `locked` entries cannot be loosened at all.
- **Point and click, if you like.** An optional local UI edits the layers, shows the diff
  and builds – every step is also a `build.py` command.
- **No dependencies.** `/usr/bin/python3` and the standard library; the UI vendors one
  checked Vue file. Nothing to `npm install` in a supply-chain product.
- **Honest about its limits.** The hook is a guard rail that sees only text; the boundaries
  are the sandbox, the allowlist and the root-owned settings. The design notes say why.

## Quick start

```sh
git clone https://github.com/eleven2-gmbh/agentic-guardrails.git
cd agentic-guardrails && git checkout "$(git describe --tags --abbrev=0)"

./build.py --init ~/my-guardrails --template example   # your organisation and machine layer
$EDITOR ~/my-guardrails/org.json ~/my-guardrails/local.*.json   # or: ./build.py --ui --config ~/my-guardrails
./build.py --config ~/my-guardrails --diff             # see what you get
./install.sh --config ~/my-guardrails                  # builds, runs the tests, installs with sudo
```

Restart every Claude Code session afterwards. `uninstall.sh` removes everything again.
Details: [Configure](#configure) and [Install](#install).

## Configuration UI

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/config-ui-dark.png">
    <img src="docs/images/config-ui.png" width="860"
         alt="The configuration UI: the organisation layer's Add tab with documentation hosts and an own domain, its purposes ticked, and the baseline entries next to each list">
  </picture>
</p>

`./build.py --ui --config ~/my-guardrails` starts a small server on `127.0.0.1`. Forms come
from the rules themselves (`build.py --describe`), every change is checked by `build.py`,
and before building you see the diff of both generated files. The UI never runs `sudo` –
it shows the `install.sh` command to copy into your terminal. See
[docs/config-ui.md](docs/config-ui.md).

## How it works

| Layer | What it enforces | Where |
|---|---|---|
| Managed settings | bypass mode off; writes outside the working directories blocked; reading ends at the read boundary (sandbox `denyRead` plus the hook for Read/Grep/Glob, design notes 12); credential files denied; `ask` for `git push`, cloud CLIs, gists; only managed hooks, only managed permission rules and sandbox read paths | `managed-settings.json`, generated, root-owned |
| Sandbox | every Bash command runs in Seatbelt; network only to an allowlist (registries, code hosts, documentation, the organisation's own domains); ssh through the sandbox proxy, so the allowlist holds for ssh too | `managed-settings.json`, `bin/ssh-proxy.py` |
| Hook | reads each command: git network options that start programs, `git push` in any spelling, `gh` writes, ssh commands that change a server or let data leave it, reads of secrets and logs with personal data on servers, package installs without Socket Firewall, dependency changes in manifests, project settings that open outside folders | `hooks/guard.py` |
| Package protection | installs only through [Socket Firewall](https://socket.dev), a release-age window of 7 days for npm, pip, uv and Composer, no install scripts, wheels only | `baseline.json`, `snippets/` |
| Auto-mode text | the classifier is told the same rules the hook enforces | generated into `managed-settings.json` |

The hook is a guard rail, not a security boundary: it sees only the text of a tool call.
The boundaries are the sandbox, the network allowlist and the root-owned settings. See
[docs/design-notes.md](docs/design-notes.md).

## Where it applies

| Surface | Covered |
|---|---|
| Claude Code in the terminal, VS Code, JetBrains | yes |
| Desktop app, Code tab; Agent SDK on the same machine | yes (they read the same managed settings) |
| Subagents, background agents, forks | yes (hooks fire for their tool calls, managed restrictions apply) |
| Agents with `isolation: "worktree"`; Cowork on the local machine | probably; not tested |
| Cloud sessions, remote agents, the Claude chat app | no |

## Layout

| Path | Content |
|---|---|
| `layer.schema.json` | JSON Schema of a layer for editors, generated by `./build.py --schema` |
| `baseline.json` | the product's rules, the same on every machine; ids, `locked` entries, `baseline_version` |
| `<config>/org.json` | your organisation: name, own domains, ssh hosts (your folder, not part of the product) |
| `<config>/local.<host>.json` | this machine: working directories, projects for `/patch-check`, agent socket |
| `<config>/policy.json` | generated from the three; the hook reads it |
| `<config>/managed-settings.json` | generated; Claude Code reads it |
| `build.py` | merges the layers, checks them, writes both files; `--diff`, `--check`, `--audit` |
| `hooks/guard.py` | the PreToolUse and SessionStart hook |
| `bin/ssh-proxy.py` | ssh `ProxyCommand` through the sandbox's HTTP proxy |
| `launchd/claude-ssh-agent.plist` | template for an ssh-agent with a fixed socket the sandbox may reach |
| `scripts/` | `guard-log.py` (decision log), `patch-scan.sh` (read-only patch check), `ssh-key-rotate.sh` |
| `skills/` | `/dep-check` (vet a package before adding it), `/patch-check` |
| `snippets/` | npm, pip, Composer, ssh and shell configuration the installer adds |
| `examples/` | an example organisation and machine layer |
| `ui/` | the optional configuration UI (`build.py --ui`), Vue vendored in `ui/vendor/` |
| `tests/` | `test_guard.py` (hook), `test_build.py` (layer merge), `test_ui.py` (UI server); tests of your own configuration live in your folder |

## Configure

Keep your configuration in a folder of your own, outside this repository: it holds your
organisation's facts, so a private repository next to this checkout suits it well.

```
agentic-guardrails/     this repository, one clone
my-guardrails/          your configuration (private), with product-version holding v1.2.3
```

`product-version` is optional and holds the tag your configuration was built and tested
with. With it, `install.sh` only installs from a clean checkout at exactly that tag.
To update, check out the new tag, rebuild, test, and commit the new `product-version`
together with the regenerated files. Tests in your folder find this checkout in the
environment variable `AGENTIC_GUARDRAILS_DIR`.

Create the folder with `./build.py --init ~/my-guardrails` (empty layers) or
`--template example` (a copy of `examples/`); it writes `org.json` and
`local.<short host name>.json` and never overwrites a file. Then edit them. A layer may only

- `add` facts: own domains, ssh hosts, working directories, documentation hosts, sandbox paths,
- `set` values without a security direction: names, descriptions, the log path, the LaunchAgent label,
- `tighten` rules: more secret or personal-data patterns, more always-ask tools, a longer release-age window,
- make `exceptions` (`off`, `shadow`, `set`) with an `id`, a `reason` and an `expires` date.

Entries the baseline lists under `locked` cannot be changed at all. `build.py` refuses
unknown keys, unknown or duplicate ids, values of the wrong type, expired exceptions and
a baseline version outside the layer's `requires_baseline`.

```
./build.py --help                            # every command and option
./build.py --config ~/my-guardrails --diff   # what would change
./build.py --config ~/my-guardrails          # write policy.json and managed-settings.json there
/usr/bin/python3 -I tests/test_guard.py && /usr/bin/python3 -I tests/test_build.py \
  && /usr/bin/python3 -I tests/test_ui.py
```

`./build.py --describe` prints these rules as JSON (every path, its type, the stricter
direction, the ids an exception may name), for an editor or a configuration tool.

A layer only holds what differs from the baseline, so most paths are not in the file.
Do not copy baseline values in: a copied `set` value would override later baseline
changes, and a copied `tighten` value stops the build once the baseline gets stricter.
To see every path while editing, point the layer at the schema of the release you pin in
`product-version` (`--init` does it for new folders):

```json
{
  "$schema": "https://raw.githubusercontent.com/eleven2-gmbh/agentic-guardrails/v1.1.0/layer.schema.json",
  "requires_baseline": ">=1.0 <2",
  ...
}
```

Change the tag in it together with `product-version`. Offline, or between releases, a
path to `layer.schema.json` in this checkout, relative to the layer file, works as well
(`--init` writes that when the checkout is not at a tag). VS Code and other editors then complete every
allowed path, show what it does and its baseline value, and flag unknown keys.
`build.py` ignores the key and remains the check. `./build.py --schema` regenerates the
file; a test keeps it current.

Optional: `./build.py --ui --config ~/my-guardrails` starts a local configuration UI on
`127.0.0.1` (forms from `--describe`, every change checked by `build.py`, then `--diff`
and the build). It writes only `org.json` and `local.<host>.json` and never runs
`install.sh`; see [docs/config-ui.md](docs/config-ui.md).

### Updating the product

A layer names the baseline it was written for (`requires_baseline`) and the shape of the
file (`layer_format`, 1 when missing). When an update renames an id or a path
(`renamed`, `renamed_paths` in `baseline.json`) or changes the layer format, the build
still works and prints a note; `--migrate` shows the change as a diff and writes it
with `--write`:

```
./build.py --config ~/my-guardrails --migrate           # what would change, writes nothing
./build.py --config ~/my-guardrails --migrate --write   # write it, then build and test
```

A major baseline version (outside `requires_baseline`) is not migrated: read the release
notes and adjust the layers by hand.

Tests of your own configuration (for example that your domains reach every list) go into
the same folder as `test_*.py`; `install.sh` runs them before installing. Without
`--config`, `build.py` and `install.sh` use `config/` in this checkout, which git ignores.

## Install

Requirements: macOS, Claude Code 2.1.314 or later, `/usr/bin/python3` (3.9, standard
library only), Homebrew Python 3.14 for the ssh proxy.

```
./build.py --config ~/my-guardrails --audit   # in your own terminal: what in ~/.claude
                                             # and project settings stops applying
./install.sh --config ~/my-guardrails         # checks build and tests, then installs with sudo
```

After installing, restart every Claude Code session. `uninstall.sh` removes everything
again.

## Maintain

- Every decision of the hook is logged (`~/Library/Logs/claude-guard/decisions.jsonl`
  by default). `scripts/guard-log.py` shows which rule asks how often.
- A rule that asks often and is always confirmed is a warning sign: narrow it instead of
  getting used to clicking.
- After every Claude Code update, repeat a short acceptance test: one case that must ask,
  one that must stay silent, one control case.

## Licence

Copyright 2026 eleven2 gmbh. Licensed under the Apache License 2.0, see [LICENSE](LICENSE).

## Security

To report a weakness in the guard rails, see [SECURITY.md](SECURITY.md).
