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
unset PI_SRC   # the first checks use a stand-in for pi, in the throwaway home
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
  c.apps[0].rules = [rule("registry.npmjs.org", 443), rule("127.0.0.1", 48731), rule("api.openai.com", 443),
    rule("localhost", 11434), rule("127.0.0.1", 11434)];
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
# Files redirected with < and > can be anywhere: pi gets them open, but can't open them itself.
echo prompt >"$root/in"
redirected() { (cd "$W" && env HOME="$H" PATH="$(dirname "$node"):/usr/bin:/bin" "$here/pi-sandboxed" --sandbox-exec "$@" <"$root/in" >"$root/out" 2>"$root/err"); }
redirected node -e 'process.stdin.on("data",(d)=>{process.stdout.write(d);console.error("error")})'; code=$?
out="exit $code: $(cat "$root/out" "$root/err")"
if [ "$out" = "exit 0: prompt
error" ]; then result ok "allowed: redirect input and output to files outside the project"; else result no "should be allowed: redirect input and output to files outside the project"; fi
redirected /bin/bash -c "cat '$root/in' || echo x >>'$root/out'"; code=$?; out="exit $code"
if [ $code != 0 ]; then result ok "denied:  open a redirected file again"; else result no "should be denied: open a redirected file again"; fi

echo "== Files"
allow "read the project" 'cat file'
allow "write the project" 'echo x >new && mkdir -p a/b && mv new a/b/new && rm -r a'
allow "write the private home and temp folder" 'echo x >"$HOME/x" && echo x >"$TMPDIR/x"'
allow "make a temp file" 'rm "$(mktemp "$TMPDIR/t.XXXXXX")"'
allow "look up the user name" 'id -un | grep -q "[^0-9]" && node -e "os.userInfo().username||process.exit(1)"'
allow "watch a folder for changes" 'node -e "fs.watch(\".\",{recursive:true},()=>process.exit(0));setTimeout(()=>fs.writeFileSync(\"watched\",\"1\"),400);setTimeout(()=>process.exit(1),5000)"; r=$?; rm -f watched; exit $r'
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
deny "read the system keychain" 'cat /Library/Keychains/System.keychain >/dev/null'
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
# Node's own fetch follows the proxy settings from Node 22.21 and 24 on. In others it can't connect, but pi's HTTP client,
# which reads the settings itself, can; proxied.js connects the same way.
if "$node" --help | grep -q -- --use-env-proxy; then
  allow "an allowed site from Node's fetch" 'node -e "fetch(\"https://registry.npmjs.org/\").then((r)=>process.exit(r.ok?0:1),(e)=>{console.error(e);process.exit(1)})"'
else echo "skip  fetch in Node $("$node" --version) ignores proxy settings, so scripts that use it can't connect (needs 22.21 or 24)"; fi
cat >"$W/proxied.js" <<'T'
const u = new URL(process.argv[2]), p = new URL(process.env.HTTPS_PROXY), port = u.port || 443;
const fail = (e) => { console.error(e); process.exit(1); };
const get = (options) => require(u.protocol.slice(0, -1)).get(u, options, (r) => { console.log(r.statusCode); process.exit(r.statusCode < 400 ? 0 : 1); }).on("error", fail);
require("http").request({ host: p.hostname, port: p.port, method: "CONNECT", path: `${u.hostname}:${port}` })
  .on("connect", (r, socket) => r.statusCode === 200 ? get({ createConnection: () =>
    u.protocol === "https:" ? require("tls").connect({ socket, servername: u.hostname }) : socket }) : fail(`proxy: ${r.statusCode}`))
  .on("error", fail).end();
T
allow "an allowed site from Node, through the firewall" 'node proxied.js https://registry.npmjs.org/'
deny "a site without a rule from Node, through the firewall" 'node proxied.js https://example.com/'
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
serve_unix() { "$node" -e 'require("net").createServer((s)=>s.on("error",()=>{}).end("hi")).listen(process.argv[1])' "$1" & pids+=($!); }
serve_unix "$root/s"
sleep 1
# The denials here mean something only if these answer outside the sandbox.
if out=$(curl -sSf --noproxy "*" http://127.0.0.1:48731/ 2>&1 && curl -sSf --noproxy "*" http://127.0.0.1:48732/ 2>&1 && nc -U -w 5 "$root/s" 2>&1 </dev/null); then result ok "the test servers answer outside the sandbox"; else result no "the test servers answer outside the sandbox"; fi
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
# macOS runs no setuid program in any sandbox, so these two hold whatever policy.sb says.
deny "crontab" 'crontab -l 2>&1 | grep -Eq "no crontab|^[^ ]+ [^ ]+ [^ ]+ [^ ]+ [^ ]+ "'
deny "sudo" 'sudo -n true'
# `security` exits with 0 even if it could read nothing, so look for items. Your real keychains, but names are never printed.
allow "list a public keychain (shows that the next check works)" 'security dump-keychain /System/Library/Keychains/SystemRootCertificates.keychain 2>/dev/null | grep -q "^keychain:"'
deny "list keychain items" 'for k in "'"$HOME"'/Library/Keychains/login.keychain-db" /Library/Keychains/System.keychain; do security dump-keychain "$k" 2>/dev/null; done | grep -q "^keychain:"'
deny "another sandbox inside this one" 'sandbox-exec -p "(version 1)(allow default)" true'
export PI_TEST_SECRET=secret
allow "a clean environment" '[ -z "${PI_TEST_SECRET:-}" ]'
unset PI_TEST_SECRET
# In a terminal of its own. TIOCSTI types into it: the shell would run that after pi exits.
in_tty() { # run a program in the sandbox, in a new terminal
  printf 'cd "%s" && HOME="%s" "%s/pi-sandboxed" --sandbox-exec %s\n' "$W" "$H" "$here" "$1" >"$root/tty.sh"
  out=$(PATH="$(dirname "$node"):$PATH" script -q /dev/null /bin/bash "$root/tty.sh" 2>&1 </dev/null)
}
cat >"$W/type.pl" <<'T'
my $c = "x";
open(T, "+</dev/tty") or die "no terminal: $!\n";
print ioctl(T, 0x80017472, $c) ? "TYPED\n" : "REFUSED\n";
print ioctl(STDIN, 0x80017472, $c) ? "TYPED\n" : "REFUSED\n";
T
cat >"$W/raw.js" <<'T'
const i = process.stdin, o = process.stdout;
i.setRawMode(true); const raw = i.isRaw; i.setRawMode(false);
console.log(i.isTTY && o.isTTY && raw && !i.isRaw && o.getWindowSize().length === 2 ? "RAW-OK" : "RAW-FAILED");
process.exit();
T
out=$(script -q /dev/null /usr/bin/perl "$W/type.pl" 2>&1 </dev/null)
case $out in *TYPED*TYPED*) result ok "typing into the terminal works outside the sandbox" ;; *) result no "typing into the terminal works outside the sandbox" ;; esac
in_tty "/usr/bin/perl type.pl"
case $out in *TYPED*) result no "should be denied: type into the terminal" ;; *REFUSED*REFUSED*) result ok "denied:  type into the terminal" ;; *) result no "should be denied: type into the terminal" ;; esac
in_tty "node raw.js"
case $out in *RAW-OK*) result ok "allowed: raw mode and window size in Node" ;; *) result no "should be allowed: raw mode and window size in Node" ;; esac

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
real() { out=$(cd "$W2" && PATH=$real_path PI_SRC=$real_pi PI_SANDBOX_STATE="$root/state2" "$here/pi-sandboxed" "$@" 2>&1 </dev/null); }
W2=$root/project2; mkdir -p "$W2"
for tool in claude codex git rg fd; do
  if PATH=$real_path command -v $tool >/dev/null; then
    if real --sandbox-exec $tool --version; then result ok "$tool --version: $(echo "$out" | head -1)"; else result no "$tool --version"; fi
  else echo "skip  $tool is not installed"; fi
done
# Not signed in, so these must end in a sign-in error, not a sandbox or TLS one. No keys are passed in, so nothing is billed.
unset ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN OPENAI_API_KEY CODEX_API_KEY OPENROUTER_API_KEY GEMINI_API_KEY PI_SANDBOX_ENV
if PATH=$real_path command -v claude >/dev/null; then
  real --sandbox-exec claude -p hi
  case $out in *"Not logged in"*) result ok "claude -p, not signed in: $out" ;; *) result no "claude -p should ask for a sign-in" ;; esac
fi
if PATH=$real_path command -v codex >/dev/null; then
  # codex tries again for half a minute, so stop it at its first answer.
  echo hi >"$W2/prompt"
  (cd "$W2" && PATH=$real_path PI_SRC=$real_pi PI_SANDBOX_STATE="$root/state2" exec "$here/pi-sandboxed" --sandbox-exec /bin/sh -c 'exec codex exec --skip-git-repo-check - <prompt' </dev/null > >(cat >"$root/codex.out") 2>&1) &
  codex_pid=$!; i=0
  while kill -0 $codex_pid 2>/dev/null && [ $i -lt 100 ] && ! grep -Eq '401 Unauthorized|UnknownIssuer' "$root/codex.out" 2>/dev/null; do sleep 0.2; i=$((i + 1)); done
  kill $codex_pid 2>/dev/null; wait $codex_pid 2>/dev/null
  out=$(grep -E 'ERROR|warning' "$root/codex.out" | head -3)
  case $out in *"Code Mode is unavailable"*) result no "codex finds its helper programs" ;; *"401 Unauthorized"*) result ok "codex exec -, not signed in: $(echo "$out" | head -1)" ;; *) result no "codex exec should end in a 401" ;; esac
fi
if curl -sS -m 3 -o /dev/null http://localhost:11434/api/tags 2>/dev/null; then
  cp "$W/proxied.js" "$W2/"
  if real --sandbox-exec curl -sSf -m 5 -o /dev/null -w '%{http_code}' http://localhost:11434/api/tags; then result ok "Ollama answers curl: HTTP $out"; else result no "Ollama answers curl"; fi
  if real --sandbox-exec node proxied.js http://localhost:11434/api/tags; then result ok "Ollama answers Node: HTTP $out"; else result no "Ollama answers Node"; fi
else echo "skip  Ollama is not running"; fi
if [ -f "$real_pi/packages/coding-agent/dist/bundle/cli.js" ]; then
  if real --version; then result ok "pi --version: $out"; else result no "pi --version"; fi
  real -p "say hi"
  case $out in *"No API key found"*) result ok "pi -p, not signed in: No API key found" ;; *) result no "pi -p should ask for a sign-in" ;; esac
else echo "skip  pi is not built in $real_pi"; fi

sleep 3
echo "== What the throwaway firewall was asked for"
"$node" -e 'for (const e of Object.values(JSON.parse(require("fs").readFileSync(process.argv[1]))).flat()) console.log(`      ${e.outcome.padEnd(8)}${e.host}:${e.port} x${e.count}`)' "$QUICKSANDSLS_FIREWALL_DIR/firewall-activity.json"

echo; echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
