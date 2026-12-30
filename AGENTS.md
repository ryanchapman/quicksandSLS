# AGENTS.md

Notes for agents working in QuicksandSLS, mainly on writing a profile's `policy.sb`
(`Profiles/<id>/{profile.json,policy.sb}`).

## Writing a profile policy

### Required in every profile
Every policy blocks these, reads and writes, whatever the app. An app that genuinely needs one
gets a narrow exception with a comment explaining why. Don't drop the whole rule.

**Credentials** (`deny file-read* file-write*`):
- SSH: `~/.ssh`
- Git: `~/.git-credentials`, `~/.netrc` (also used by Heroku and others)
- AWS: `~/.aws`
- Google Cloud: `~/.config/gcloud`
- Azure: `~/.azure`
- Cloudflare: `~/Library/Preferences/.wrangler` (Wrangler on macOS), `~/.wrangler` (older
  Wrangler), `~/.cloudflared` (tunnel certificates)
- Oracle Cloud: `~/.oci`
- DigitalOcean: `~/Library/Application Support/doctl`, `~/.config/doctl`
- Other clouds and hosts: `~/.config/hcloud` (Hetzner), `~/.aliyun` (Alibaba), `~/.bluemix`
  (IBM), `~/.fly` (Fly.io), `~/Library/Application Support/com.vercel.cli` (Vercel)
- Kubernetes: `~/.kube`. This breaks `kubectl` inside the app; that's intended.
- Browser storage, as in the existing profiles.

**Keychains:** no reading keychain files.
- Deny `/Library/Keychains` and `~/Library/Keychains`. Keychain contents are read from these
  files in-process, so blocking the files blocks the login and System keychains even though
  `securityd` stays reachable.
- The only exception is the app's own keychain (`<app>-sandboxed.keychain-db[^/]*` plus the
  `.fl<hex>` lock files), for its Safe Storage entry.

**Password managers:** deny `mach-lookup` to them, and file access to their data.
- Match services with `global-name-regex`, not `global-name-prefix`. Some services are
  registered under a Team ID prefix (`2BUA8C4S2C.com.1password.browser-helper`), which a prefix
  of `com.1password` doesn't match. This was tested: `(global-name-prefix "com.1password")` let
  that lookup through, while this rule refused it:
  ```scheme
  (deny mach-lookup
    (global-name-regex #"(^|\.)com\.1password")
    (global-name-regex #"(^|\.)com\.bitwarden")
    (global-name-regex #"(^|\.)org\.keepassxc")
    (global-name-regex #"(^|\.)com\.dashlane")
    (global-name-regex #"(^|\.)com\.lastpass")
    (global-name-regex #"(^|\.)me\.proton\.pass")
    (global-name-regex #"(^|\.)com\.agilebits"))
  ```
- 1Password's names were checked on a real Mac. The others are each vendor's reverse-DNS
  domain and haven't been checked. To find a manager's real service names, run
  `launchctl print user/$(id -u) | grep -i <vendor>`.
- Data: 1Password's `~/Library/Group Containers/<TeamID>.com.1password*` (regex), and any
  other manager's vault folder under `~/Library/Application Support` or `Group Containers`.
- To test a mach rule, call `bootstrap_look_up` under `sandbox-exec`, e.g. from Python with
  ctypes. `1100` (not privileged) means the sandbox refused. `1102` (unknown service) means the
  lookup went through.

### Don't copy a profile blindly
- An existing profile is a starting point for its structure and its sensitive-data denies
  (browsers, `~/.ssh`, `~/.aws`, keychains, 1Password). It is not a list of things the new app
  needs.
- Every `allow` needs a reason found in the app's source: which code reads or writes the path,
  and what happens without it. If you can't name it, leave the allow out.
- Example: the first T3 Code draft kept Claude Desktop's write access to `~/.claude`. T3 Code
  didn't need it, and it gave a sandboxed agent a way out.

### For every writable path, ask who reads it outside the sandbox
Writing a file that an unsandboxed program later runs or loads is a sandbox escape. Never make
these writable:
- Agent config: `~/.claude` (hooks, settings), `~/.claude.json` (MCP servers),
  `~/.codex/config.toml`, `~/.config/opencode` (MCP servers, plugins), `~/.pi/agent`
  (extensions it runs), `~/.cursor`, `~/.gemini`.
- Anything on `PATH` (`~/.local/bin`, `~/bin`), shell startup files, editor plugin folders
  (nvim), build-tool init scripts (`~/.gradle/init.d`), git hooks or config outside the project.
- Launchers the app installs for you to run outside it (e.g. T3 Code's `~/.t3/bin/t3`). Deny
  writes to them even when their parent folder is writable.
- Policy files that control the app (e.g. `/Library/Application Support/T3Code`). Deny writes to
  them even if they are root-owned.
- QuicksandSLS already denies writes to the app bundle, `~/Library/LaunchAgents` and its own
  folders (`protectionRules` in `Sources/AppBuilder.swift`).

### Reads matter too
- Agent homes hold tokens (`~/.codex/auth.json`), MCP configs with API keys (`~/.claude.json`,
  `~/.cursor/mcp.json`) and past transcripts. Deny reads as well as writes unless the app needs
  them.
- Check how the app handles a denied read. Seatbelt returns EPERM, not ENOENT, so code that only
  tolerates "not found" may fail. Read the error handling around each read before you block it.
- If a read is only for optional extras (skills, user MCP servers), block it. Put a
  commented-out `(allow file-read* ...)` rule right after the deny, with a comment saying what
  turning it on gives. Later rules win, so the uncommented allow re-enables reads, and the
  home-wide write deny still blocks writes.

### Move agent homes rather than open them
- Prefer giving each agent a home inside the app's own state folder (`~/.t3/agents/<agent>`),
  using settings the app or agent supports: `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `XDG_*_HOME`
  (OpenCode), `PI_CODING_AGENT_DIR` (Pi). Then deny the real homes.
- Check whether the app already does this. T3 Code gives Gemini a private `GEMINI_HOME` and keeps
  Cursor's sign-in under `~/.t3`.
- Check which values the app expands `~` in. T3 Code expands it only in `CODEX_HOME`,
  `CLAUDE_CONFIG_DIR` and `GROK_HOME` (`provider-core` `pathExpansion.ts`). For anything else,
  write a placeholder (`@HOME@`) and fill it in at install with `sed`.
- An agent that can't write its own home usually breaks (OpenCode's database, Pi's sessions).
  When you leave a home read-only, check that the agent can still save.

### Look for remote code execution before writing rules
- List every way the app can be driven from elsewhere: listen address (`0.0.0.0` vs loopback),
  cloud relays, tunnels, webhooks, Tailscale serve. Anything that drives a coding-agent app can
  run commands.
- Seatbelt can't enforce loopback-only. This was tested:
  - `(allow network-bind (local ip "localhost:*"))` still allows binding `0.0.0.0`. The address
    is ignored.
  - `network-inbound` with a remote filter doesn't filter accepted connections by peer.
- Turn these off with the app's own controls (T3 Code: managed policy
  `/Library/Application Support/T3Code/policy.json`, whose `limits.clients` doesn't include
  `remote`). Ship that file in the profile folder, document the install in the README, and deny
  writes to where it's installed.
- Check the app's policy schema for strictness. T3 Code refuses to start on unknown keys, so
  validate every key against the schema source.

### Electron apps
- `--user-data-dir` may be ignored. T3 Code calls `app.setPath("userData", ...)` itself. Find
  the real folder in the source before writing rules for it.
- Allow the app's own `Caches`, `HTTPStorages` (and `.binarycookies`), `Logs`, `Saved
  Application State` and `Preferences` plist by bundle ID or app name. Check which one each uses:
  Electron often uses the app name ("T3 Code Beta"), not the bundle ID.
- Safe Storage keychain service and account are "<app name> Safe Storage" and "<app name> Key".
- Check the updater. QuicksandSLS's `update` section is for Squirrel/Sparkle-style feeds;
  electron-updater GitHub feeds don't fit it.

## Testing a policy
Test every claim in a comment, both the denied cases and the allowed cases, with `sandbox-exec`
against a scratch home:

```bash
H=<scratch>/home; mkdir -p $H/src $H/.t3
sandbox-exec -f Profiles/<id>/policy.sb -D HOME=$H -D TMPDIR=<scratch>/tmp \
  -D SRC_ROOT=$H/src -D WORKSPACE=$H/src sh -c 'cat $HOME/.ssh/id_ed25519'
```

- Check reads (`cat`) and writes (`echo x >> file`) separately.
- Test the opt-in variant too: uncomment the rule with `sed` into a scratch copy and run the
  same checks.
- Validate JSON files (`python3 -I -c 'import json; json.load(open(...))'`).
- Say plainly what wasn't tested (the real app, agents launching, schema decoding you couldn't
  run).

- Avoid regexes with several optional groups in a row, such as `(\.dev)?(\.x)?(/.*)?$`. They
  compile but don't match (tested on macOS 26.5.2). List the paths with `subpath` instead.

## Keep these in sync
When a policy changes, update all of them:
- the policy's header and section comments
- `profile.json` `description`
- the README table row and the profile's README section, including install commands

Commit only the files for the profile at hand. The tree often has unrelated uncommitted work,
including in `README.md`, so stage just your hunks.
