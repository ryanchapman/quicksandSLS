# River Pilot audit

What was searched for: malware, telemetry and code that contacts its authors. River Pilot's code was
only read, never built or run, and nothing was changed in it.

| Commit | Date audited | Result |
|---|---|---|
| `2b10fd12492f68d959dbbb58d64fafe830f0f4a7` | 2 January 2027 | No malware found. Telemetry and phone-home code listed below. |

Audit again only when the commit changes, starting from `git diff` against the last one here.

## What contacts someone

| What | Where it goes | When | In the sandboxed copy |
|---|---|---|---|
| Usage analytics (`apps/desktop/src-tauri/src/usage.rs`) | `api.mixpanel.com` | Only in builds made with a Mixpanel token, which their docs say the published apps are. First launch asks, with the box already ticked. Sends which views and actions you use, counts, provider and model names, and a random install ID. No prompts, paths or file names. | Blocked by the firewall |
| Launch offer (`crates/core/src/launch_offer.rs`) | `services.river.ai` | During first setup, before any sign-in | Blocked by the firewall |
| Updates (`update.rs`, `crates/installer`) | GitHub releases | Soon after launch, then about every 15 minutes. Installs by itself. May use your `gh` sign-in. | Off, because `RIVER_PILOT_HOME` is set |
| River account: models, billing, limits, invites, sharing, web search (`crates/core/presets/river*.toml`) | `*.river.ai`, `view.riverusercontent.com` | When you sign in to River or share a page | Blocked by the firewall |
| Phones (`crates/net`) | Iroh relays and DNS, `*.iroh.link` | When you turn phones on | Blocked, and can't use the proxy |
| OpenRouter headers | `openrouter.ai` | With each request, if you use OpenRouter. They name River Pilot, not you. | Not changed |
| Tab suggestions | The thread's model provider | After a reply, once a model is chosen for them | Firewall asks about the host |

## What was checked

- Every host name in the Rust, TypeScript, script and preset files, and the code that makes HTTP
  requests to River, Mixpanel and GitHub.
- Programs it starts, decoded or encoded data, private macOS libraries (only the iOS Simulator's),
  clipboard, keychain and other agents' files. It reads threads of Claude Code, Codex and Cursor for
  its import feature.
- Hidden Unicode characters in every text file: none.
- Dependencies' sources: all 939 Rust packages come from crates.io. The one patched npm package,
  mermaid, gets a harmless one-line change.
- Build scripts (`build.rs`).

## What wasn't

- The code is about 700,000 lines. It was searched and the relevant parts read, not read line by line.
- The code inside third-party packages, except `open` and `tauri-plugin-opener`.
- Two prebuilt files, used only for Android: `river-pilot-a11y.dex` (its text strings look as
  described, but it wasn't rebuilt from source) and `gradle-wrapper.jar`.
- The iPhone and Android apps.
- The published app, which can't be compared with the source.

## The published app, tried in the sandbox

On 2 January 2027, release `river-pilot/270102-97451454` ran as a sandboxed copy on macOS 26.5.2.
`River-Pilot.dmg` has SHA-256 `9c3efc83c16dcf41de0d81ad8dab5ded9b53f26f7d09a7eb45a5c2b82010d796` and
is signed and notarized for River AI LLC (`ZCX85GT9A2`). The window opened, the daemon started and
the window reconnected to it, and no LaunchAgent was added. The firewall refused `services.river.ai`
and `api.mixpanel.com`; the only other hosts tried were `localhost:1234` and `localhost:11434`.
Not tried: sign-in, a model provider, agents, terminals, git and browser tabs.
