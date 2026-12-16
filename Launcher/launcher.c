// QuicksandSLS launcher stub.
//
// This binary replaces the main executable (CFBundleExecutable) of the wrapped
// app, and, for Electron apps, of each helper app in Contents/Frameworks.
// It exec()s /usr/bin/sandbox-exec with the right policy, which in turn
// exec()s the original executable. Every exec keeps the same PID, so the Dock,
// the menu bar and LaunchServices all see one ordinary process.
//
// Main app layout:
//   Contents/MacOS/<Exec>                  <- this stub
//   Contents/MacOS/Sandboxed <Exec>        <- the original executable
//     (a prefix, not a suffix: Electron helpers identify themselves by how
//     their executable path ends, e.g. " (Renderer)")
//   Contents/Resources/sandboxer.sb        <- the sandbox policy
//   Contents/Resources/sandboxer-params    <- optional extra NAME=VALUE lines
//   Contents/Resources/sandboxer-args      <- optional launch arguments, one per line
//   Contents/Resources/sandboxer-env       <- optional NAME=VALUE environment
//     (the firewall's proxy settings); an empty VALUE unsets NAME
//   Contents/Resources/sandboxer-shell     <- optional login-shell wrapper; when
//     present, SHELL points at it (see the end of main)
//
// Signature-keeping layout (main app only): when
//   Contents/Resources/sandboxer-target
// exists, it holds a path relative to Contents, e.g.
//   Helpers/Claude.app/Contents/MacOS/Claude
// and that is run instead of "Sandboxed <Exec>". The original app sits there
// untouched, so its own signature, entitlements and provisioning profile stay
// valid (needed for e.g. Secure Enclave keys and keychain access groups).
// Its helpers then run inside this same sandbox: no helper stubs.
//
// Helper mode (Electron/Chromium helpers):
//   <App>/Contents/Frameworks/<Helper>.app/Contents/Resources/sandboxer-helper
// marks a helper. It holds the helper's bundle ID. The main policy lets the
// app start these stubs outside its own sandbox ("with no-sandbox"), because
// macOS can't apply a second sandbox inside a sandboxed process. The stub then
// picks the policy for the helper's type from the main bundle:
//   Contents/Resources/sandboxer-helper-<type>.sb   (Chromium profile plus
//                                                    every restriction of yours)
// and falls back to sandboxer.sb (your policy) for types with no such file.
// Every helper policy is at least as strict as your policy, so a misreported
// --type can't loosen anything.
//
// Parameters available to every policy via (param "NAME"):
//   APP_BUNDLE  absolute path of the (main) .app
//   EXECUTABLE  absolute path of the original executable
//   HOME        the user's home directory
//   TMPDIR      the per-user temp directory
//   USER        the user name
// plus every NAME=VALUE line in sandboxer-params, where a leading "~" and any
// "$HOME" / "${HOME}" are replaced with the home directory at launch time.
// Helpers also get the parameters Chromium's own profiles expect.

#include <errno.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define ORIG_PREFIX "Sandboxed "
#define POLICY_NAME "sandboxer.sb"
#define PARAMS_NAME "sandboxer-params"
#define ARGS_NAME "sandboxer-args"
#define ENV_NAME "sandboxer-env"
#define SHELL_NAME "sandboxer-shell"
#define TARGET_NAME "sandboxer-target"
#define HELPER_MARKER "sandboxer-helper"
#define CHROMIUM_PARAMS_NAME "sandboxer-chromium-params"
#define MAX_LIST 256

extern char **environ;

static void fail(const char *msg) {
    fprintf(stderr, "quicksandsls launcher: %s\n", msg);
    exit(126);
}

static char *xstrdup(const char *s) {
    char *d = strdup(s);
    if (!d) fail("out of memory");
    return d;
}

static char *fmt(const char *a, const char *b) {
    size_t len = strlen(a) + strlen(b) + 2;
    char *out = malloc(len);
    if (!out) fail("out of memory");
    snprintf(out, len, "%s=%s", a, b);
    return out;
}

// Returns a malloc'd copy of `value` with ~ / $HOME / ${HOME} expanded.
static char *expand_home(const char *value, const char *home) {
    size_t cap = strlen(value) * (strlen(home) + 1) + 1;
    char *out = malloc(cap);
    if (!out) fail("out of memory");
    out[0] = '\0';
    const char *p = value;
    if (p[0] == '~' && (p[1] == '/' || p[1] == '\0')) { strlcat(out, home, cap); p++; }
    while (*p) {
        if (strncmp(p, "${HOME}", 7) == 0) { strlcat(out, home, cap); p += 7; }
        else if (strncmp(p, "$HOME", 5) == 0) { strlcat(out, home, cap); p += 5; }
        else { size_t l = strlen(out); out[l] = *p++; out[l + 1] = '\0'; }
    }
    return out;
}

// Replaces the last path component: dirname in place.
static void chop(char *path) {
    char *slash = strrchr(path, '/');
    if (!slash || slash == path) fail("unexpected bundle layout");
    *slash = '\0';
}

// --- argument list for sandbox-exec ---------------------------------------
static char *args[MAX_LIST * 2 + 32];
static int nargs = 0;
static void push(char *s) {
    if (nargs >= (int)(sizeof(args) / sizeof(args[0])) - 1) fail("too many arguments");
    args[nargs++] = s;
}
static void define(const char *name, const char *value) {
    push("-D");
    push(fmt(name, value));
}

// Reads NAME=VALUE lines from `path` and passes them as -D parameters.
static void define_from_file(const char *path, const char *home) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, f) > 0) {
        line[strcspn(line, "\r\n")] = '\0';
        char *eq = strchr(line, '=');
        if (!eq || eq == line || line[0] == '#') continue;
        *eq = '\0';
        char *value = expand_home(eq + 1, home);
        define(line, value);
        free(value);
    }
    free(line);
    fclose(f);
}

// Sets (or, for an empty value, unsets) each NAME=VALUE line in `path`.
static void env_from_file(const char *path, const char *home) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, f) > 0) {
        line[strcspn(line, "\r\n")] = '\0';
        char *eq = strchr(line, '=');
        if (!eq || eq == line || line[0] == '#') continue;
        *eq = '\0';
        if (eq[1] == '\0') {
            unsetenv(line);
        } else {
            char *value = expand_home(eq + 1, home);
            setenv(line, value, 1);
            free(value);
        }
    }
    free(line);
    fclose(f);
}

// Reads a one-line file; returns malloc'd contents or NULL.
static char *read_line(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    char *line = NULL;
    size_t cap = 0;
    char *out = NULL;
    if (getline(&line, &cap, f) > 0) {
        line[strcspn(line, "\r\n")] = '\0';
        out = xstrdup(line);
    }
    free(line);
    fclose(f);
    return out;
}

// confstr() directory, symlinks resolved, without a trailing slash.
static char *user_dir(int name) {
    char buf[PATH_MAX], real[PATH_MAX];
    size_t n = confstr(name, buf, sizeof(buf));
    if (n == 0 || n > sizeof(buf)) strlcpy(buf, "/tmp/", sizeof(buf));
    if (realpath(buf, real)) strlcpy(buf, real, sizeof(buf));
    size_t l = strlen(buf);
    if (l > 1 && buf[l - 1] == '/') buf[l - 1] = '\0';
    return xstrdup(buf);
}

// Value of "--name=value" in argv, or NULL.
static const char *arg_value(int argc, char *argv[], const char *name) {
    size_t l = strlen(name);
    for (int i = 1; i < argc; i++)
        if (strncmp(argv[i], name, l) == 0 && argv[i][l] == '=') return argv[i] + l + 1;
    return NULL;
}

// Chromium process type → policy name suffix, or NULL for "use your policy".
static const char *helper_type(int argc, char *argv[]) {
    const char *type = arg_value(argc, argv, "--type");
    if (!type) return NULL;
    if (strcmp(type, "renderer") == 0) return "renderer";
    if (strcmp(type, "gpu-process") == 0) return "gpu";
    if (strcmp(type, "utility") == 0) {
        const char *sb = arg_value(argc, argv, "--service-sandbox-type");
        if (sb && strcmp(sb, "network") == 0) return "network";
        if (sb && strcmp(sb, "audio") == 0) return "audio";
    }
    return NULL;
}

// macOS version as Chromium's profiles expect it: major * 100 + minor.
static char *os_version(void) {
    char v[32] = "0";
    size_t len = sizeof(v);
    if (sysctlbyname("kern.osproductversion", v, &len, NULL, 0) != 0) strlcpy(v, "0", sizeof(v));
    int major = 0, minor = 0;
    sscanf(v, "%d.%d", &major, &minor);
    char out[16];
    snprintf(out, sizeof(out), "%d", major * 100 + minor);
    return xstrdup(out);
}

int main(int argc, char *argv[]) {
    // A helper stub runs briefly outside any sandbox. It is signed with the
    // hardened runtime, so dyld already ignored DYLD_* variables; drop them
    // anyway so they don't reach sandbox-exec or the app.
    for (char **e = environ; *e; ) {
        if (strncmp(*e, "DYLD_", 5) == 0) {
            char name[256];
            size_t n = strcspn(*e, "=");
            if (n >= sizeof(name)) n = sizeof(name) - 1;
            memcpy(name, *e, n);
            name[n] = '\0';
            unsetenv(name);  // shifts environ; re-check this slot
        } else {
            e++;
        }
    }

    char raw[PATH_MAX];
    uint32_t size = sizeof(raw);
    if (_NSGetExecutablePath(raw, &size) != 0) fail("executable path too long");
    char self[PATH_MAX];
    if (!realpath(raw, self)) fail("cannot resolve own path");

    // self = <bundle>/Contents/MacOS/<Exec>
    char contents_dir[PATH_MAX];
    strlcpy(contents_dir, self, sizeof(contents_dir));
    chop(contents_dir);  // .../Contents/MacOS
    chop(contents_dir);  // .../Contents

    char original[PATH_MAX];
    const char *base = strrchr(self, '/') + 1;
    snprintf(original, sizeof(original), "%.*s%s%s", (int)(base - self), self, ORIG_PREFIX, base);

    // Helper or main app?
    char marker[PATH_MAX];
    snprintf(marker, sizeof(marker), "%s/Resources/%s", contents_dir, HELPER_MARKER);
    char *helper_bundle_id = read_line(marker);
    int is_helper = helper_bundle_id != NULL;

    // The main app's Contents directory holds the policies.
    char main_contents[PATH_MAX];
    strlcpy(main_contents, contents_dir, sizeof(main_contents));
    if (is_helper) {
        chop(main_contents);  // <App>/Contents/Frameworks/<Helper>.app
        chop(main_contents);  // <App>/Contents/Frameworks
        chop(main_contents);  // <App>/Contents
    }
    char bundle_dir[PATH_MAX];
    strlcpy(bundle_dir, main_contents, sizeof(bundle_dir));
    chop(bundle_dir);

    if (!is_helper) {
        char target_file[PATH_MAX];
        snprintf(target_file, sizeof(target_file), "%s/Resources/%s", main_contents, TARGET_NAME);
        char *target = read_line(target_file);
        if (target) {
            if (target[0] == '/' || strstr(target, "..")) fail("invalid sandboxer-target");
            snprintf(original, sizeof(original), "%s/%s", main_contents, target);
            free(target);
        }
    }
    if (access(original, X_OK) != 0) fail("original executable missing");

    const char *type = is_helper ? helper_type(argc, argv) : NULL;
    char policy[PATH_MAX];
    if (type) {
        snprintf(policy, sizeof(policy), "%s/Resources/sandboxer-helper-%s.sb", main_contents, type);
        if (access(policy, R_OK) != 0) type = NULL;
    }
    if (!type) snprintf(policy, sizeof(policy), "%s/Resources/%s", main_contents, POLICY_NAME);
    if (access(policy, R_OK) != 0) fail("sandbox policy missing");

    const char *home = getenv("HOME");
    struct passwd *pw = getpwuid(getuid());
    if (!home && pw) home = pw->pw_dir;
    if (!home) home = "/";
    const char *user = pw ? pw->pw_name : "";
    char *tmp = user_dir(_CS_DARWIN_USER_TEMP_DIR);

    push("/usr/bin/sandbox-exec");
    push("-f");
    push(policy);
    define("APP_BUNDLE", bundle_dir);
    define("EXECUTABLE", original);
    define("HOME", home);
    define("TMPDIR", tmp);
    define("USER", user);
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/Resources/%s", main_contents, PARAMS_NAME);
    define_from_file(path, home);

    if (type) {
        // What Chromium's browser process would pass to its own profiles.
        char home_real[PATH_MAX];
        if (!realpath(home, home_real)) strlcpy(home_real, home, sizeof(home_real));
        char ppid[16];
        snprintf(ppid, sizeof(ppid), "%d", (int)getppid());
        snprintf(path, sizeof(path), "%s/Resources/%s", main_contents, CHROMIUM_PARAMS_NAME);
        define_from_file(path, home);  // BUNDLE_ID
        define("HELPER_BUNDLE_ID", helper_bundle_id);
        define("BUNDLE_PATH", bundle_dir);
        define("BROWSER_PID", ppid);
        define("EXECUTABLE_PATH", original);
        define("USER_HOMEDIR_AS_LITERAL", home_real);
        define("LOG_FILE_PATH", "/dev/null");
        define("OS_VERSION", os_version());
        define("DARWIN_USER_CACHE_DIR", user_dir(_CS_DARWIN_USER_CACHE_DIR));
        define("DARWIN_USER_DIR", user_dir(_CS_DARWIN_USER_DIR));
        define("DARWIN_USER_TEMP_DIR", tmp);
        define("ENABLE_LOGGING", "FALSE");
        define("DISABLE_SANDBOX_DENIAL_LOGGING", "FALSE");
        define("DISABLE_METAL_SHADER_CACHE", "FALSE");
        // Chromium 152+: off keeps the renderer from posting distributed notifications.
        define("ENABLE_DISTRIBUTED_NOTIFICATIONS", "FALSE");
        // Chromium 152+: off keeps the network and GPU helpers out of the
        // per-user cache and temp folders.
        define("NETWORK_USER_DIR_ACCESS", "FALSE");
        define("ODME_USER_DIR_ACCESS", "FALSE");
        define("RESTRICT_GPU_DARWIN_USER_DIRS", "TRUE");
        // The network service keeps cookies etc. in the profile folder.
        const char *udd = arg_value(argc, argv, "--user-data-dir");
        char udd_real[PATH_MAX];
        if (strcmp(type, "network") == 0 && udd && realpath(udd, udd_real)) {
            define("NETWORK_SERVICE_STORAGE_PATHS_COUNT", "1");
            define("NETWORK_SERVICE_STORAGE_PATH_0", udd_real);
        } else {
            define("NETWORK_SERVICE_STORAGE_PATHS_COUNT", "0");
        }
    }

    push(original);

    // Launch arguments (main app only), before the ones it was opened with.
    if (!is_helper) {
        snprintf(path, sizeof(path), "%s/Resources/%s", main_contents, ARGS_NAME);
        FILE *af = fopen(path, "r");
        if (af) {
            char *line = NULL;
            size_t cap = 0;
            while (getline(&line, &cap, af) > 0) {
                line[strcspn(line, "\r\n")] = '\0';
                if (line[0] != '\0') push(expand_home(line, home));
            }
            free(line);
            fclose(af);
        }
    }
    for (int a = 1; a < argc; a++) push(argv[a]);
    args[nargs] = NULL;

    // Environment for the app and everything it starts (firewall proxy).
    snprintf(path, sizeof(path), "%s/Resources/%s", main_contents, ENV_NAME);
    env_from_file(path, home);

    // Login-shell wrapper (written with the firewall's environment). Apps
    // that read their environment from `$SHELL -l -i -c env` (Claude Desktop
    // for Claude Code; VS Code does the same) pass on only a few variables,
    // so the proxy settings above would be lost. Pointing SHELL at the
    // wrapper makes that shell re-apply them before running the real shell.
    if (!is_helper) {
        char wrapper[PATH_MAX];
        snprintf(wrapper, sizeof(wrapper), "%s/Resources/%s", main_contents, SHELL_NAME);
        if (access(wrapper, X_OK) == 0) {
            const char *shell = getenv("SHELL");
            const char *slash = shell ? strrchr(shell, '/') : NULL;
            int is_wrapper = slash && strcmp(slash + 1, SHELL_NAME) == 0;
            if (!shell || shell[0] != '/' || is_wrapper) shell = pw && pw->pw_shell ? pw->pw_shell : NULL;
            if (shell && shell[0] == '/') setenv("QUICKSANDSLS_LOGIN_SHELL", shell, 1);
            setenv("SHELL", wrapper, 1);
        }
    }

    execv(args[0], args);
    fprintf(stderr, "quicksandsls launcher: exec sandbox-exec failed: %s\n", strerror(errno));
    return 127;
}
