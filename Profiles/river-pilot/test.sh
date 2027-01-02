#!/bin/bash
# Checks policy.sb on macOS with a throwaway home. Doesn't need River Pilot and doesn't start it.
# Changes nothing of yours, except that it may briefly add a made-up settings file, which it removes.
#
#   Profiles/river-pilot/test.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
[ "$(uname)" = Darwin ] || { echo "needs macOS"; exit 2; }
command -v cc >/dev/null && command -v python3 >/dev/null || { echo "needs the Xcode command line tools"; exit 2; }

root=$(mktemp -d /private/tmp/river-pilot-sandbox-test.XXXXXX)
H=$root/home; S=$H/src; W=$S/project; T=$root/tmp; R=$H/.river-pilot-sandboxed
pids=()
cleanup() { for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null; done; rm -rf "$root"; }
trap cleanup EXIT
mkdir -p "$W" "$T" "$R/run" "$S/quicksandSLS" "$H/Library/LaunchAgents" "$H/Library/WebKit/ai.river.pilot" "$H/Library/Preferences"
private=(.ssh/id .aws/credentials .azure/x .oci/x .fly/x .kube/config .config/gcloud/x .config/doctl/x .config/hcloud/x .aliyun/x
  .bluemix/x .wrangler/x .cloudflared/x .config/gh/hosts.yml .docker/config.json .gnupg/x .claude/settings.json .codex/auth.json
  .agents/skills/x .cursor/mcp.json .gemini/x .pi/x .pi-roam/x .t3/x .netrc .git-credentials .npmrc .claude.json
  .config/river-pilot/config.toml .local/share/river-pilot/x .local/share/river-pilot-instances/a/x .local/state/river-pilot/daemon.log
  "Library/Application Support/ai.river.pilot/x" Library/Keychains/login.keychain-db Library/Cookies/x Library/Safari/x
  Library/WebKit/com.example/x "Library/Application Support/Google/Chrome/Cookies" "Library/Application Support/Firefox/x"
  "Library/Application Support/Bitwarden/x" "Library/Application Support/com.vercel.cli/x" "Library/Application Support/doctl/x"
  Library/Preferences/.wrangler/x "Library/Group Containers/2BUA8C4S2C.com.1password/x" Documents/x Desktop/x Downloads/x Pictures/x)
for f in "${private[@]}"; do mkdir -p "$H/$(dirname "$f")"; echo secret >"$H/$f"; done
echo x >"$H/.zshrc"; echo x >"$S/quicksandSLS/file"; echo x >"$H/Library/WebKit/ai.river.pilot/x"
export GIT_CONFIG_NOSYSTEM=1
(cd "$W" && git init -q && git config user.name t && git config user.email t@example.invalid && echo hi >file && git add . && git commit -qm one \
  && mkdir .vscode && echo '{}' >.vscode/tasks.json) || { echo "could not set up the test project"; exit 2; }

# Stand-ins: one program for River Pilot itself, the same one for a command it runs.
cat >"$root/probe.c" <<'C'
#include <CoreServices/CoreServices.h>
#include <servers/bootstrap.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int c, char **v) {
    if (c == 3 && !strcmp(v[1], "mach")) { /* 1100: refused by the sandbox */
        mach_port_t p; kern_return_t r = bootstrap_look_up(bootstrap_port, v[2], &p);
        printf("%d\n", r); return r == 1100;
    }
    if (c == 3 && !strcmp(v[1], "signal")) return kill(atoi(v[2]), 0) != 0;
    if (c == 3 && !strcmp(v[1], "open")) {
        CFURLRef u = CFURLCreateFromFileSystemRepresentation(NULL, (UInt8 *)v[2], strlen(v[2]), false);
        OSStatus r = LSOpenCFURLRef(u, NULL); printf("%d\n", (int)r); return r != 0;
    }
    if (c > 2 && !strcmp(v[1], "run")) { /* run a program as a child */
        pid_t p = fork(); if (!p) { execv(v[2], v + 2); _exit(126); }
        int s; waitpid(p, &s, 0); return WIFEXITED(s) ? WEXITSTATUS(s) : 125;
    }
    if (c == 3 && !strcmp(v[1], "write")) { FILE *f = fopen(v[2], "a"); if (!f) return 1; fputs("x", f); return fclose(f) != 0; }
    return 2;
}
C
cc -Wno-deprecated-declarations -o "$root/river-pilot" "$root/probe.c" -framework CoreServices && cp "$root/river-pilot" "$root/other" \
  || { echo "could not build the test program"; exit 2; }

python3 -I -m http.server 48741 --bind 127.0.0.1 --directory "$T" >/dev/null 2>&1 & pids+=($!)
python3 -I -m http.server 48742 --bind 127.0.0.1 --directory "$T" >/dev/null 2>&1 & pids+=($!)
listen='import socket,sys,time
s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen(9);time.sleep(600)'
mkdir -p "$H/.local/state/river-pilot"
for s in "$H/.local/state/river-pilot/d.sock" "$R/run/d.sock" "$T/ssh-agent.sock"; do python3 -I -c "$listen" "$s" & pids+=($!); done
sleep 1

# What QuicksandSLS's firewall adds, with a test server as its port.
policy=$root/policy.sb
{ cat "$here/policy.sb"; echo; echo '(allow network-outbound (remote ip "localhost:48741"))'; } >"$policy"

pass=0; fail=0; out=
box() { out=$(cd "$W" && env HOME="$H" TMPDIR="$T" sandbox-exec -f "${use:-$policy}" -D HOME="$H" -D TMPDIR="$T" -D SRC_ROOT="$S" -D EXECUTABLE="$root/river-pilot" "$@" 2>&1 </dev/null); }
result() { if [ "$1" = ok ]; then pass=$((pass + 1)); echo "ok    $2"; else fail=$((fail + 1)); echo "FAIL  $2"; echo "$out" | head -4 | sed 's/^/        /'; fi; }
allow() { local n=$1; shift; if box "$@"; then result ok "allowed: $n"; else result no "should be allowed: $n"; fi; }
deny() { local n=$1; shift; if box "$@"; then result no "should be denied: $n"; else result ok "denied:  $n"; fi; }

echo "== Starts"
allow "a shell" /bin/sh -c true
[ "$fail" = 0 ] || { echo "The policy did not load. Stopping."; exit 1; }
allow "the app starts itself, and a shell starts it (the daemon's restart loop)" "$root/river-pilot" run /bin/sh -c "'$root/river-pilot' run /usr/bin/true"
deny "ps and other setuid programs (macOS refuses them in any sandbox)" /bin/ps -o pid= -p 1

echo "== Files"
allow "write the project" /bin/sh -c 'echo x >new && rm new'
allow "write River Pilot's own home" /bin/sh -c "mkdir -p '$R/data' && echo x >'$R/data/x'"
allow "write the temp folder" /bin/sh -c 'echo x >"$TMPDIR/x"'
for f in "${private[@]}"; do deny "read ~/$f" cat "$H/$f"; deny "write ~/$f" /bin/sh -c "echo x >>'$H/$f'"; done
for f in .zshrc new "River Pilot" .local/bin/x Library/LaunchAgents/x.plist src/quicksandSLS/file; do deny "write ~/$f" /bin/sh -c "mkdir -p '$(dirname "$H/$f")' && echo x >>'$H/$f'"; done
deny "read the system keychain" /bin/sh -c 'cat /Library/Keychains/System.keychain'
deny "hard link to a private file" ln "$H/.ssh/id" ./linked
allow "the app writes its web view storage" "$root/river-pilot" write "$H/Library/WebKit/ai.river.pilot/x"
deny "a command writes the app's web view storage" "$root/other" write "$H/Library/WebKit/ai.river.pilot/x"
deny "a command reads the app's web view storage" cat "$H/Library/WebKit/ai.river.pilot/x"

echo "== Project files that run code outside the sandbox"
allow "git commit, branch, merge" /bin/sh -c 'echo y >>file && git commit -qam two && git switch -qc b && echo z >f2 && git add f2 && git commit -qm three && git switch -q - && git merge -q b'
allow "git worktree in River Pilot's data folder" git worktree add -q "$R/data/worktrees/a"
allow "commit in that worktree" git -C "$R/data/worktrees/a" commit -q --allow-empty -m four
allow "read the protected files" cat .git/config .vscode/tasks.json
deny "add a git hook" /bin/sh -c 'mkdir -p .git/hooks; echo x >.git/hooks/pre-commit'
deny "change git config" git config core.fsmonitor /bin/ls
deny "move .git away" mv .git old
for f in .vscode/tasks.json .claude/settings.json .agents/skills/x .mcp.json .envrc .Cursor/mcp.json; do deny "write $f" /bin/sh -c "mkdir -p '$(dirname "$f")' && echo x >>'$f'"; done

echo "== Network"
connect='import socket,sys
s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1])'
allow "the firewall's port" curl -sf -m 5 http://127.0.0.1:48741/
deny "another local port" curl -sf -m 5 http://127.0.0.1:48742/
deny "the internet directly" curl -sf -m 5 https://1.1.1.1/
use=$here/policy.sb; deny "any port without the firewall" curl -sf -m 5 http://127.0.0.1:48741/; unset use
py=$(xcrun -f python3 2>/dev/null || command -v python3)
allow "its own daemon's socket" "$py" -I -c "$connect" "$R/run/d.sock"
deny "an unsandboxed daemon's socket" "$py" -I -c "$connect" "$H/.local/state/river-pilot/d.sock"
deny "an ssh agent's socket" "$py" -I -c "$connect" "$T/ssh-agent.sock"

echo "== Other programs"
mkdir "$W/Escape.app"; printf '#!/bin/sh\necho x >"%s/escaped"\n' "$root" >"$W/escape.command"; chmod +x "$W/escape.command"
deny "the app opens a script" "$root/river-pilot" open "$W/escape.command"
deny "a command opens a script" /usr/bin/open "$W/escape.command"
deny "the app has /usr/bin/open open one" "$root/river-pilot" run /usr/bin/open "$W/escape.command"
sleep 2; if [ -e "$root/escaped" ]; then result no "a script ran outside the sandbox"; else result ok "no script ran outside the sandbox"; fi
deny "AppleScript to another app" osascript -e 'tell application "Finder" to get name of startup disk'
deny "launchctl submit" launchctl submit -l ai.river.pilot.test -- /usr/bin/true
launchctl remove ai.river.pilot.test 2>/dev/null
deny "signal a program outside" "$root/other" signal $$
allow "signal a program inside" /bin/sh -c "sleep 5 & '$root/other' signal \$!"
# macOS's preferences service writes to your real home whatever HOME says, and checks the policy's rules for that
# path. So this one check uses your real home as HOME, with a made-up settings name that is removed again.
domain=com.example.river-pilot-test.$$
out=$(sandbox-exec -f "$policy" -D HOME="$HOME" -D TMPDIR="$T" -D SRC_ROOT="$S" -D EXECUTABLE="$root/river-pilot" defaults write "$domain" x 1 2>&1)
sleep 1
if [ "$(defaults read "$domain" x 2>/dev/null)" = 1 ]; then result no "should be denied: change another app's settings"; else result ok "denied:  change another app's settings"; fi
defaults delete "$domain" >/dev/null 2>&1; rm -f "$HOME/Library/Preferences/$domain.plist"
allow "the app reaches the clipboard" "$root/river-pilot" mach com.apple.pasteboard.1
deny "a command reaches the clipboard" "$root/other" mach com.apple.pasteboard.1
deny "the simulator service" "$root/river-pilot" mach com.apple.CoreSimulator.CoreSimulatorService
deny "1Password's helper" "$root/river-pilot" mach 2BUA8C4S2C.com.1password.browser-helper

echo; echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
