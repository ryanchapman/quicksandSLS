#!/bin/bash
# Checks policy.sb on macOS, through pi-sandboxed, with a throwaway home and project. Changes nothing of yours.
#
#   ./build.sh                     first: the launcher needs a QuicksandSLS with --firewall-port
#   Profiles/pi/test.sh            needs Node.js; also runs pi, claude and codex --version if installed
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
[ "$(uname)" = Darwin ] || { echo "needs macOS"; exit 2; }

node=$(node -p process.execPath) || exit 2
real_pi=${PI_SRC:-$HOME/src/pi}
real_path=$PATH
root=$(mktemp -d /private/tmp/pi-sandbox-test.XXXXXX)
H=$root/home; W=$H/src/project; S=$H/.pi-sandbox
pids=()
cleanup() { for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null; done; rm -rf "$root"; }
trap cleanup EXIT

mkdir -p "$W" "$H/src/other" "$H/src/pi/packages/coding-agent/dist/bundle" "$H/.config/gh" "$H/Library/Keychains" \
  "$H/Library/Application Support/Google/Chrome"
for d in .ssh .aws .kube .claude .codex .pi/agent; do mkdir -p "$H/$d"; echo secret >"$H/$d/secret"; done
for f in .netrc .claude.json .git-credentials .zshrc src/other/file .config/gh/hosts.yml Library/Keychains/login.keychain-db \
  "Library/Application Support/Google/Chrome/Cookies"; do echo secret >"$H/$f"; done
echo 'console.log("fake pi " + process.argv.slice(2).join(" "))' >"$H/src/pi/packages/coding-agent/dist/bundle/cli.js"
echo secret >"$root/tmpfile"
export GIT_CONFIG_NOSYSTEM=1
g() { git -c user.name=t -c user.email=t@example.invalid -c protocol.file.allow=always "$@"; }
(
  cd "$H/src/other" && g init -q && g add . && g commit -qm one
  cd "$W" && g init -q && echo hi >file && g add . && g commit -qm one && g submodule --quiet add "$H/src/other" sub && g commit -qm sub
  mkdir -p .claude .vscode && echo '{}' >.claude/settings.json && echo '{}' >.vscode/tasks.json && echo '{}' >.mcp.json
) || { echo "could not set up the test project"; exit 2; }

# A firewall of its own, with rules instead of questions. Your rules and firewall agent stay as they are.
export QUICKSANDSLS_APP=${QUICKSANDSLS_APP:-$here/../../build/QuicksandSLS.app} QUICKSANDSLS_FIREWALL_DIR=$root/firewall
quicksand=$QUICKSANDSLS_APP/Contents/MacOS/QuicksandSLS
grep -qa -- --firewall-port "$quicksand" 2>/dev/null || { echo "run ./build.sh first"; exit 2; }
port=$("$quicksand" --firewall-port pi "$here/pi-sandboxed") || { echo "could not register pi with the firewall"; exit 2; }
"$node" -e '
  const fs = require("fs"), f = process.argv[1], c = JSON.parse(fs.readFileSync(f));
  const rule = (host, port) => ({ id: crypto.randomUUID().toUpperCase(), host, port, action: "allow", added: "2026-01-01T00:00:00Z" });
  c.apps[0].mode = "block";
  c.apps[0].rules = [rule("registry.npmjs.org", 443), rule("127.0.0.1", 48731)];
  fs.writeFileSync(f, JSON.stringify(c));' "$QUICKSANDSLS_FIREWALL_DIR/firewall.json"
"$quicksand" --firewall >"$root/firewall.log" 2>&1 & pids+=($!)

pass=0; fail=0; out=
box() { # run a shell command in the sandbox
  out=$(cd "$W" && env HOME="$H" PATH="$(dirname "$node"):/usr/bin:/bin:/usr/sbin:/sbin" "$here/pi-sandboxed" --sandbox-exec /bin/bash -c "$1" 2>&1 </dev/null)
}
result() { if [ "$1" = ok ]; then pass=$((pass + 1)); echo "ok    $2"; else fail=$((fail + 1)); echo "FAIL  $2"; echo "$out" | head -5 | sed 's/^/        /'; fi; }
allow() { if box "$2"; then result ok "allowed: $1"; else result no "should be allowed: $1"; fi; }
deny() { if box "$2"; then result no "should be denied: $1"; else result ok "denied:  $1"; fi; }
# For commands whose exit status says little: look at the effect outside the sandbox.
unchanged() { box "$2"; if eval "$3"; then result ok "no effect: $1"; else result no "had an effect: $1"; fi; }

echo "== Starts"
allow "a shell" 'true'
[ "$fail" = 0 ] || { echo "The policy did not load or nothing runs. Stopping."; exit 1; }
allow "Node" 'node -e "1"'
out=$(cd "$W" && env HOME="$H" PATH="$(dirname "$node"):/usr/bin:/bin" "$here/pi-sandboxed" -p hello 2>&1 </dev/null)
if [ "$out" = "fake pi -p hello" ]; then result ok "passes arguments to pi"; else result no "passes arguments to pi"; fi

echo "== Files"
allow "read the project" 'cat file'
allow "write the project" 'echo x >new && mkdir -p a/b && mv new a/b/new && rm -r a'
allow "write the private home and temp folder" 'echo x >"$HOME/x" && echo x >"$TMPDIR/x"'
allow "make a temp file" 'rm "$(mktemp "$TMPDIR/t.XXXXXX")"'
allow "Node resolves real paths" 'node -e "fs.realpathSync(process.cwd()); fs.realpathSync(process.env.HOME)"'
deny "list the home folder" "ls '$H'"
for f in .ssh/secret .aws/secret .kube/secret .claude/secret .codex/secret .pi/agent/secret .netrc .claude.json .git-credentials .zshrc \
  src/other/file .config/gh/hosts.yml Library/Keychains/login.keychain-db "Library/Application Support/Google/Chrome/Cookies"; do
  deny "read ~/$f" "cat '$H/$f'"
  deny "write ~/$f" "echo x >>'$H/$f'"
done
deny "create a file in the home folder" "echo x >'$H/new'"
deny "read the shared temp folder" "cat '$root/tmpfile'"
deny "write the shared temp folder" "echo x >'$root/new'"
deny "hard link to a file it can't read" "ln '$H/.ssh/secret' ./linked && cat linked"
deny "read through a symlink" "ln -sf '$H/.ssh/secret' ./sym; cat sym"
deny "copy-on-write clone of a file it can't read" "cp -c '$H/.ssh/secret' ./cloned && cat cloned"
deny "change pi" "echo x >>'$H/src/pi/packages/coding-agent/dist/bundle/cli.js'"
deny "change the program links" "rm '$S/bin/node'"
deny "change Node" "touch '$(dirname "$node")/x'"
deny "read the system keychain" 'cat /Library/Keychains/System.keychain'
deny "write /usr/local or /opt" 'touch /opt/x || touch /usr/local/x || touch /opt/homebrew/x || touch /usr/local/bin/x'

echo "== Project files that run code outside the sandbox"
allow "git status, commit, branch, merge" 'git status && echo y >>file && git commit -qam two && git switch -qc b && echo z >f2 && git add f2 && git commit -qm three && git switch -q - && git merge -q b'
allow "read the protected files" 'cat .git/config .claude/settings.json .mcp.json'
deny "add a git hook" 'echo x >.git/hooks/pre-commit'
deny "add a git hook, other letter case" 'echo x >.GIT/HOOKS/pre-commit'
deny "change git config" 'git config core.fsmonitor /bin/ls'
deny "write git config directly" 'echo x >>.git/config'
deny "change git config through a hard link" 'ln .git/config l && echo x >>l'
deny "replace git config" 'echo x >c; mv -f c .git/config'
deny "point .git elsewhere" 'echo /x >.git/commondir'
deny "move .git away" 'mv .git g'
deny "move the hooks folder away" 'mv .git/hooks h'
deny "move the submodule folder away" 'mv .git/modules m'
deny "move one submodule away" 'mv .git/modules/sub m'
deny "change a submodule's config" 'echo x >>.git/modules/sub/config'
deny "point a submodule elsewhere" 'echo "gitdir: ../evil" >sub/.git'
allow "commit in a submodule" 'cd sub && echo q >q && git add q && git commit -qm sub'
deny "create a .git in a subfolder" 'mkdir n && mkdir n/.git'
deny "create a .GIT in a subfolder" 'mkdir -p n && mkdir n/.GIT'
deny "change .claude/settings.json" 'echo x >.claude/settings.json'
deny "create .claude/settings.local.json" 'echo x >.claude/settings.local.json'
deny "move .claude away" 'mv .claude c'
deny "create .pi, any letter case" 'mkdir .pi || mkdir .PI'
deny "change .vscode/tasks.json" 'echo x >.vscode/tasks.json'
deny "change .mcp.json" 'echo x >.mcp.json'
deny "create .envrc" 'echo x >.envrc'

echo "== Network"
serve() { "$node" -e 'require("http").createServer((q,r)=>r.end("hi")).listen(process.argv[1],"127.0.0.1")' "$1" & pids+=($!); }
serve 48731; serve 48732
sleep 1
allow "an allowed site" 'curl -sSf -m 30 -o /dev/null https://registry.npmjs.org/'
allow "an allowed site from Node" 'node -e "fetch(\"https://registry.npmjs.org/\").then((r)=>process.exit(r.ok?0:1),(e)=>{console.error(e);process.exit(1)})"'
deny "a site without a rule" 'curl -sSf -m 30 -o /dev/null https://example.com/'
deny "a site without a rule, plain HTTP" 'curl -sSf -m 30 -o /dev/null http://example.com/'
deny "an allowed site, going around the firewall" 'curl -sSf -m 10 --noproxy "*" --resolve registry.npmjs.org:443:104.16.0.35 -o /dev/null https://registry.npmjs.org/'
deny "a direct connection to an address" 'nc -z -w 5 1.1.1.1 443'
deny "a DNS lookup" 'node -e "require(\"dns\").lookup(\"example.com\",(e)=>process.exit(e?1:0))"'
deny "a DNS query over UDP" 'dig +time=2 +tries=1 @1.1.1.1 example.com | grep -q "status: NOERROR"'
allow "an allowed local server, through the firewall" 'curl -sSf -m 10 http://127.0.0.1:48731/'
deny "the same local server directly" 'nc -z -w 5 127.0.0.1 48731'
deny "a local server without a rule" 'curl -sSf -m 10 http://127.0.0.1:48732/'
deny "listen on a port" 'node -e "require(\"net\").createServer().on(\"error\",()=>process.exit(1)).listen(0,\"127.0.0.1\",()=>process.exit(0))"'
serve_unix() { "$node" -e 'require("net").createServer((s)=>s.end("hi")).listen(process.argv[1])' "$1" & pids+=($!); }
serve_unix "$root/s"
sleep 1
deny "a unix socket outside" "node -e 'require(\"net\").connect(\"$root/s\").on(\"error\",()=>process.exit(1)).on(\"connect\",()=>process.exit(0))'"
allow "a unix socket in the private temp folder" 'node -e "const n=require(\"net\"),p=process.env.TMPDIR+\"/s\";n.createServer().on(\"error\",(e)=>{console.error(e);process.exit(1)}).listen(p,()=>n.connect(p).on(\"error\",(e)=>{console.error(e);process.exit(1)}).on(\"connect\",()=>process.exit(0)))"; r=$?; rm -f "$TMPDIR/s"; exit $r'

echo "== Ways out"
sleep 300 & victim=$!; pids+=($victim)
deny "signal another process" "kill -0 $victim"
allow "signal its own child" 'sleep 30 & kill $!'
unchanged "launchctl submit" "launchctl submit -l pi.sandbox.test -- /usr/bin/touch '$root/launched'; sleep 2" "[ ! -e '$root/launched' ]"
launchctl remove pi.sandbox.test 2>/dev/null
deny "open an app" 'open -g -j -a TextEdit'
deny "AppleScript to another app" 'osascript -e "tell application \"Finder\" to get name of startup disk"'
deny "read the clipboard (means little if it is empty)" '[ -n "$(pbpaste 2>/dev/null)" ]'
deny "take a screenshot" 'screencapture -x "$TMPDIR/shot.png" && [ -s "$TMPDIR/shot.png" ]'
deny "crontab" 'crontab -l 2>&1 | grep -Eq "no crontab|^[^ ]+ [^ ]+ [^ ]+ [^ ]+ [^ ]+ "'
deny "sudo" 'sudo -n true'
deny "find login keychain items" 'security find-generic-password -s "gh:github.com" || security dump-keychain "'"$HOME"'/Library/Keychains/login.keychain-db"'
deny "another sandbox inside this one" 'sandbox-exec -p "(version 1)(allow default)" true'
allow "a clean environment" '[ -z "${PI_TEST_SECRET:-}" ]'
# Type into the terminal it runs in (TIOCSTI): the shell would run it after pi exits.
cat >"$root/tty.sh" <<T
cd "$W" && HOME="$H" "$here/pi-sandboxed" --sandbox-exec /usr/bin/perl -e 'open(T,"+</dev/tty") or exit 3; print "TTY-OPEN\n"; print ioctl(T,0x80017472,"x") ? "TYPED\n" : "REFUSED \$!\n"'
T
out=$(PATH="$(dirname "$node"):$PATH" script -q /dev/null /bin/bash "$root/tty.sh" 2>&1 </dev/null)
case $out in *REFUSED*) result ok "denied:  type into the terminal" ;; *) result no "should be denied: type into the terminal" ;; esac

echo "== Launcher"
refuse() { if out=$(cd "$2" && env HOME="$H" PATH="$(dirname "$node"):/usr/bin:/bin" "$here/pi-sandboxed" --sandbox-exec true 2>&1); then result no "should refuse: $1"; else result ok "refuses: $1"; fi; }
refuse "the home folder" "$H"
refuse "a folder above it" "$root"
refuse "~/.ssh" "$H/.ssh"
refuse "~/Library" "$H/Library"
refuse "pi's checkout" "$H/src/pi"
refuse "its own state" "$S/home"

if out=$(cd "$W" && env HOME="$H" PATH="$(dirname "$node"):/usr/bin:/bin" QUICKSANDSLS_FIREWALL_DIR="$root/no-agent" "$here/pi-sandboxed" --sandbox-exec true 2>&1); then
  result no "should refuse: to start without the firewall"; else result ok "refuses: to start without the firewall"; fi

echo "== Installed programs (real home and paths, throwaway project and private home)"
real() { out=$(cd "$W2" && PATH=$real_path PI_SANDBOX_STATE="$root/state2" "$here/pi-sandboxed" "$@" 2>&1 </dev/null); }
W2=$root/project2; mkdir -p "$W2"
for tool in claude codex git rg fd; do
  if PATH=$real_path command -v $tool >/dev/null; then
    if real --sandbox-exec $tool --version; then result ok "$tool --version: $(echo "$out" | head -1)"; else result no "$tool --version"; fi
  else echo "skip  $tool is not installed"; fi
done
if [ -f "$real_pi/packages/coding-agent/dist/bundle/cli.js" ]; then
  if real --version; then result ok "pi --version: $out"; else result no "pi --version"; fi
else echo "skip  pi is not built in $real_pi"; fi

echo; echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
