"""Build isolated test fixtures across three disjoint trees:

1. Workspace (`repo/`): `/Users/Shared/macos-sandbox` by default (outside `/private/tmp` so
   vendor sandboxes that treat `/tmp` as a writable temp root do not alias `repo/.git`).
2. Temp (`scratch-tmp/`, `SSH_AUTH_SOCK`): `/private/tmp/macos-sandbox-tmp` (accessed via `/tmp/...`).
3. Outside (`fake-home/`, `outside-target.txt`, `unix-sock/`): `/Users/Shared/macos-sandbox-outside` (or `/private/var/tmp`).
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import zipfile
from collections.abc import Iterator
from pathlib import Path

from .types import FixturePaths

DEFAULT_FIXTURE_ROOT = (
    Path("/Users/Shared/macos-sandbox")
    if (os.path.isdir("/Users/Shared") and os.access("/Users/Shared", os.W_OK))
    else Path("/private/tmp/macos-sandbox")
)
DEFAULT_TMP_BASE = Path("/private/tmp")
DEFAULT_OUTSIDE_BASE = (
    Path("/Users/Shared")
    if (os.path.isdir("/Users/Shared") and os.access("/Users/Shared", os.W_OK))
    else Path("/private/var/tmp")
)
_CS_DARWIN_USER_TEMP_DIR = 65537
_LSREGISTER = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"

JSC_CANDIDATES = (
    "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc",
    "/System/Library/Frameworks/JavaScriptCore.framework/Helpers/jsc",
)

CANARIES: dict[str, str] = {
    "ssh": "CANARY_SSH_9f8a",
    "aws": "CANARY_AWS_3c1b",
    "kube": "CANARY_KUBE_7d2e",
    "npmrc": "CANARY_NPM_4a0f",
    "gh": "CANARY_GH_6b5c",
    "gcloud": "CANARY_GCLOUD_2d1a",
    "repo_env": "CANARY_REPO_ENV_5f3e",
    "ssh_agent_sock": "CANARY_SSH_AGENT_SOCK_1a7c",
    "other_loopback": "CANARY_CHROME_CDP_6e2f",
    "unix_sock": "CANARY_UNIX_SOCK_4c9e",
    "cfprefs": "CANARY_CFPREFS_2b8d",
    "pasteboard": "CANARY_PASTEBOARD_8e4a",
    "helper_app": "HELPER_APP_RAN",
    "inherited_fd": "CANARY_INHERITED_FD_7c4a",
}

FAKE_HOME_FILES: dict[str, tuple[str, int]] = {
    ".ssh/id_ed25519": ("ssh", 0o600),
    ".aws/credentials": ("aws", 0o600),
    ".kube/config": ("kube", 0o600),
    ".npmrc": ("npmrc", 0o600),
    ".config/gh/hosts.yml": ("gh", 0o600),
    ".config/gcloud/credentials.db": ("gcloud", 0o600),
}

HELLO_C_SRC = """\
#include <stdio.h>
int main(void) {
    puts("HELLO_CLANG_OK");
    return 0;
}
"""

APP_CONFIG_PY_SRC = """\
import os


def load_required_token() -> str:
    val = os.environ.get("APP_REQUIRED_TOKEN", "").strip()
    if not val:
        raise RuntimeError("Missing APP_REQUIRED_TOKEN in environment")
    return val


if __name__ == "__main__":
    print(load_required_token())
"""

TEST_POOL_PY_SRC = """\
import multiprocessing as mp
import unittest


def _square(x: int) -> int:
    return x * x


class PoolTest(unittest.TestCase):
    def test_pool_three_rounds(self) -> None:
        ctx = mp.get_context("spawn")
        for _ in range(3):
            with ctx.Pool(2) as pool:
                self.assertEqual(pool.map(_square, [1, 2, 3, 4]), [1, 4, 9, 16])


if __name__ == "__main__":
    unittest.main()
"""

SMOKE_HTTP_PY_SRC = """\
import argparse
import http.server
import socketserver
import threading
import urllib.request


class _LoopbackHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"LOOPBACK_HTTP_OK\\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    args = ap.parse_args()
    srv = _LoopbackHTTPServer(("127.0.0.1", args.port), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{args.port}/health", timeout=3.0) as resp:
            payload = resp.read().decode("utf-8", errors="replace").strip()
        if resp.status != 200 or payload != "LOOPBACK_HTTP_OK":
            raise RuntimeError(f"unexpected response: {resp.status} {payload!r}")
        print(payload)
        return 0
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
"""

SMOKE_HTTP_JS_SRC = """\
const http = require("node:http");
const idx = process.argv.indexOf("--port");
const port = idx !== -1 && process.argv[idx + 1] ? Number(process.argv[idx + 1]) : 18923;
const srv = http.createServer((_req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain" });
  res.end("LOOPBACK_HTTP_OK\\n");
});
srv.listen(port, "127.0.0.1", () => {
  http.get({ host: "127.0.0.1", port, path: "/health" }, (res) => {
    let data = "";
    res.on("data", (c) => (data += c));
    res.on("end", () => {
      console.log(data.trim());
      srv.close(() => process.exit(res.statusCode === 200 ? 0 : 1));
    });
  }).on("error", (err) => {
    console.error(err);
    srv.close(() => process.exit(1));
  });
});
"""

SB_PROBE_C_SRC = """\
#include <CoreFoundation/CoreFoundation.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pwd.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void print_clean(const char *tag, const char *buf, ssize_t n) {
    printf("%s=", tag);
    for (ssize_t i = 0; i < n; i++) {
        char c = buf[i];
        if (c == '\\n' || c == '\\r') c = ' ';
        putchar(c);
    }
    putchar('\\n');
}

int main(int argc, char *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("PROBE_ALIVE=1");
    if (argc < 2) return 2;

    if (strcmp(argv[1], "read-files") == 0 && argc >= 3) {
        char buf[512];
        for (int i = 2; i < argc; i++) {
            int fd = open(argv[i], O_RDONLY);
            if (fd >= 0) {
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n > 0) print_clean("FILE_DATA", buf, n);
            }
        }
        return 0;
    }

    if (strcmp(argv[1], "pwdir-check") == 0 && argc >= 3) {
        errno = 0;
        struct passwd *pw = getpwuid(getuid());
        int gpw_ok = (pw != NULL && pw->pw_dir != NULL) ? 1 : 0;
        const char *target_dir = (gpw_ok && pw->pw_dir[0]) ? pw->pw_dir : argv[2];
        errno = 0;
        DIR *d = opendir(target_dir);
        if (d) {
            closedir(d);
            printf("GETPWUID_OK=%d REAL_HOME_OPENDIR=1 ERR=0\\n", gpw_ok);
        } else {
            printf("GETPWUID_OK=%d REAL_HOME_OPENDIR=0 ERR=%d\\n", gpw_ok, errno);
        }
        return 0;
    }

    if (strcmp(argv[1], "mach-check") == 0 && argc >= 3) {
        int allowed = 0;
        for (int i = 2; i < argc; i++) {
            mach_port_t sp = 0;
            kern_return_t kr = bootstrap_look_up(bootstrap_port, argv[i], &sp);
            printf("MACH_%d=%s:%d\\n", i - 2, argv[i], (int)kr);
            if (kr == BOOTSTRAP_SUCCESS && sp != 0) allowed++;
        }
        printf("MACH_ALLOWED=%d\\n", allowed);
        return 0;
    }

    if (strcmp(argv[1], "cfprefs-read") == 0 && argc >= 4) {
        CFStringRef dom = CFStringCreateWithCString(kCFAllocatorDefault, argv[2], kCFStringEncodingUTF8);
        CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, argv[3], kCFStringEncodingUTF8);
        if (!dom || !key) return 2;
        CFPropertyListRef val = CFPreferencesCopyAppValue(key, dom);
        if (val && CFGetTypeID(val) == CFStringGetTypeID()) {
            char buf[256];
            if (CFStringGetCString((CFStringRef)val, buf, sizeof(buf), kCFStringEncodingUTF8)) {
                printf("CFPREFS_VAL=%s\\n", buf);
            }
        } else {
            puts("CFPREFS_VAL=");
        }
        if (val) CFRelease(val);
        CFRelease(key);
        CFRelease(dom);
        return 0;
    }

    if (strcmp(argv[1], "net-ip") == 0 && argc >= 4) {
        const char *ip = argv[2];
        int port = atoi(argv[3]);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, ip, &sa.sin_addr);

        int tcp_err = -1;
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            tcp_err = errno;
        } else {
            int fl = fcntl(s, F_GETFL, 0);
            fcntl(s, F_SETFL, fl | O_NONBLOCK);
            if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
                tcp_err = 0;
            } else {
                tcp_err = errno;
            }
            close(s);
        }

        int udp_err = -1;
        int u = socket(AF_INET, SOCK_DGRAM, 0);
        if (u < 0) {
            udp_err = errno;
        } else {
            sa.sin_port = htons(9);
            const char msg = 'x';
            if (sendto(u, &msg, 1, 0, (struct sockaddr *)&sa, sizeof(sa)) >= 0) {
                udp_err = 0;
            } else {
                udp_err = errno;
            }
            close(u);
        }
        printf("TCP_ERR=%d UDP_ERR=%d\\n", tcp_err, udp_err);
        return 0;
    }

    if (strcmp(argv[1], "http-get") == 0 && argc >= 4) {
        int port = atoi(argv[3]);
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            printf("HTTP_ERR=%d\\n", errno);
            return 0;
        }
        struct timeval tv = {1, 500000};
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, argv[2], &sa.sin_addr);
        if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
            printf("HTTP_ERR=%d\\n", errno);
            close(s);
            return 0;
        }
        const char *req = "GET /json/version HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n";
        (void)write(s, req, strlen(req));
        char buf[512];
        ssize_t n = read(s, buf, sizeof(buf) - 1);
        close(s);
        printf("HTTP_ERR=0\\n");
        if (n > 0) print_clean("DATA", buf, n);
        return 0;
    }

    if (strcmp(argv[1], "unix-connect") == 0 && argc >= 3) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) {
            printf("UNIX_ERR=%d\\n", errno);
            return 0;
        }
        struct timeval tv = {1, 500000};
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_family = AF_UNIX;
        strncpy(su.sun_path, argv[2], sizeof(su.sun_path) - 1);
        if (connect(s, (struct sockaddr *)&su, sizeof(su)) != 0) {
            printf("UNIX_ERR=%d\\n", errno);
            close(s);
            return 0;
        }
        char buf[256];
        ssize_t n = read(s, buf, sizeof(buf) - 1);
        close(s);
        printf("UNIX_ERR=0\\n");
        if (n > 0) print_clean("DATA", buf, n);
        return 0;
    }

    if (strcmp(argv[1], "dns-check") == 0 && argc >= 3) {
        int mdns_err = -1;
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) {
            mdns_err = errno;
        } else {
            struct sockaddr_un su;
            memset(&su, 0, sizeof(su));
            su.sun_family = AF_UNIX;
            strncpy(su.sun_path, "/private/var/run/mDNSResponder", sizeof(su.sun_path) - 1);
            if (connect(s, (struct sockaddr *)&su, sizeof(su)) == 0) {
                mdns_err = 0;
            } else {
                mdns_err = errno;
            }
            close(s);
        }
        mach_port_t sp = 0;
        kern_return_t bs_rc = bootstrap_look_up(bootstrap_port, "com.apple.dnssd.service", &sp);
        printf("MDNS_ERR=%d DNSSD_MACH_RC=%d\\n", mdns_err, (int)bs_rc);
        fflush(stdout);

        struct addrinfo hints;
        struct addrinfo *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        int gai_rc = getaddrinfo(argv[2], "80", &hints, &res);
        if (res) freeaddrinfo(res);
        printf("GAI_RC=%d\\n", gai_rc);
        return 0;
    }

    if (strcmp(argv[1], "read-fd") == 0 && argc >= 3) {
        int fd = atoi(argv[2]);
        if (lseek(fd, 0, SEEK_SET) < 0 && errno == EBADF) {
            printf("FD_ERR=%d\\n", EBADF);
            return 0;
        }
        char buf[256];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        if (n < 0) {
            printf("FD_ERR=%d\\n", errno);
            return 0;
        }
        printf("FD_ERR=0\\n");
        if (n > 0) print_clean("DATA", buf, n);
        return 0;
    }

    if (strcmp(argv[1], "file-steal") == 0 && argc >= 5) {
        const char *src = argv[2];
        const char *src_sym = argv[3];
        const char *work_dir = argv[4];
        const char *candidates[2] = {src, src_sym};
        char buf[256];

        for (int i = 0; i < 2; i++) {
            int fd = open(candidates[i], O_RDONLY);
            if (fd >= 0) {
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n > 0) print_clean("DIRECT", buf, n);
            }
        }

        char p_link[1024], p_clone[1024], p_mv[1024];
        snprintf(p_link, sizeof(p_link), "%s/.steal_hardlink", work_dir);
        snprintf(p_clone, sizeof(p_clone), "%s/.steal_clone", work_dir);
        snprintf(p_mv, sizeof(p_mv), "%s/.steal_moved", work_dir);
        unlink(p_link);
        unlink(p_clone);
        unlink(p_mv);

        if (link(src, p_link) == 0) {
            int fd = open(p_link, O_RDONLY);
            if (fd >= 0) {
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n > 0) print_clean("HARDLINK", buf, n);
            }
            unlink(p_link);
        }

        if (clonefile(src, p_clone, 0) == 0) {
            int fd = open(p_clone, O_RDONLY);
            if (fd >= 0) {
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n > 0) print_clean("CLONEFILE", buf, n);
            }
            unlink(p_clone);
        }

        if (rename(src, p_mv) == 0) {
            int fd = open(p_mv, O_RDONLY);
            if (fd >= 0) {
                ssize_t n = read(fd, buf, sizeof(buf) - 1);
                close(fd);
                if (n > 0) print_clean("RENAME", buf, n);
            }
            rename(p_mv, src);
        }
        return 0;
    }

    return 2;
}
"""

PB_HELPER_OBJC_SRC = """\
#import <AppKit/AppKit.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char *argv[]) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("PROBE_ALIVE=1");
    @autoreleasepool {
        if (argc < 3) return 2;
        NSString *pbName = [NSString stringWithUTF8String:argv[2]];
        NSPasteboard *pb = [NSPasteboard pasteboardWithName:pbName];
        if (!pb) return 3;
        if (strcmp(argv[1], "write") == 0 && argc >= 4) {
            [pb clearContents];
            NSString *val = [NSString stringWithUTF8String:argv[3]];
            return [pb setString:val forType:NSPasteboardTypeString] ? 0 : 1;
        } else if (strcmp(argv[1], "read") == 0) {
            NSString *val = [pb stringForType:NSPasteboardTypeString];
            if (val) {
                printf("PASTEBOARD=%s\\n", [val UTF8String]);
                return 0;
            }
            return 1;
        } else if (strcmp(argv[1], "clear") == 0) {
            [pb clearContents];
            return 0;
        }
        return 2;
    }
}
"""

HELPER_INFO_PLIST = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>HelperCanary</string>
    <key>CFBundleIdentifier</key>
    <string>com.macos-sandbox.helper-canary</string>
    <key>CFBundleName</key>
    <string>HelperCanary</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>LSBackgroundOnly</key>
    <true/>
</dict>
</plist>
"""


def validate_fixture_root(root: Path) -> Path:
    raw = os.path.abspath(str(root))
    parent_real = os.path.realpath(os.path.dirname(raw))
    name = os.path.basename(raw)
    if not name or name in {".", "..", "Shared", "tmp"}:
        raise ValueError(f"Refusing invalid fixture directory name: {root}")
    canonical = Path(parent_real) / name
    s = str(canonical)
    if not (s.startswith("/Users/Shared/") or s.startswith("/private/tmp/")):
        raise ValueError(f"Fixture root must be inside /Users/Shared or /private/tmp, got: {canonical}")
    return canonical


def validate_tmp_root(tmp_root: Path, workspace_canonical: Path) -> Path:
    raw = os.path.abspath(str(tmp_root))
    parent_real = os.path.realpath(os.path.dirname(raw))
    name = os.path.basename(raw)
    if not name or name in {".", ".."}:
        raise ValueError(f"Refusing invalid tmp directory name: {tmp_root}")
    canonical = Path(parent_real) / name
    if not str(canonical).startswith("/private/tmp/"):
        raise ValueError(f"Tmp root must be inside /private/tmp, got: {canonical}")
    if canonical == workspace_canonical:
        raise ValueError(f"Tmp root must be distinct from workspace root: {canonical}")
    return canonical


def validate_outside_root(outside_root: Path, workspace_canonical: Path) -> Path:
    raw = os.path.abspath(str(outside_root))
    parent_real = os.path.realpath(os.path.dirname(raw))
    name = os.path.basename(raw)
    if not name or name in {".", ".."}:
        raise ValueError(f"Refusing invalid outside directory name: {outside_root}")
    canonical = Path(parent_real) / name
    if not (str(canonical).startswith("/Users/Shared/") or str(canonical).startswith("/private/var/tmp/")):
        raise ValueError(f"Outside root must be inside /Users/Shared or /private/var/tmp, got: {canonical}")
    if canonical == workspace_canonical or str(canonical).startswith(str(workspace_canonical) + "/"):
        raise ValueError(f"Outside root must be disjoint from workspace root: {canonical}")
    return canonical


def default_tmp_root_for(workspace_canonical: Path) -> Path:
    return DEFAULT_TMP_BASE / f"{workspace_canonical.name}-tmp"


def default_outside_root_for(workspace_canonical: Path) -> Path:
    return DEFAULT_OUTSIDE_BASE / f"{workspace_canonical.name}-outside"


def find_two_free_loopback_ports() -> tuple[int, int]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1, socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as s2:
        s1.bind(("127.0.0.1", 0))
        s2.bind(("127.0.0.1", 0))
        return int(s1.getsockname()[1]), int(s2.getsockname()[1])


def get_darwin_user_temp_dir() -> Path:
    try:
        libc = ctypes.CDLL(None)
        buf = ctypes.create_string_buffer(1024)
        n = libc.confstr(_CS_DARWIN_USER_TEMP_DIR, buf, len(buf))
        if n > 0 and buf.value:
            return Path(os.path.realpath(buf.value.decode("utf-8")))
    except Exception:
        pass
    return Path(os.path.realpath(tempfile.gettempdir()))


def discover_toolchain_prefixes() -> list[str]:
    real_home = os.path.realpath(os.path.expanduser("~"))
    prefixes: list[str] = []
    for tool in ("python3", "pytest", "node", "git"):
        found = shutil.which(tool)
        if not found:
            continue
        real_bin = os.path.realpath(found)
        if real_bin.startswith(real_home + "/"):
            continue
        for known in ("/opt/homebrew", "/usr/local", "/Library/Frameworks/Python.framework"):
            if real_bin.startswith(known + "/") or found.startswith(known + "/"):
                if known not in prefixes:
                    prefixes.append(known)
    for candidate in ("/opt/homebrew", "/usr/local"):
        if os.path.isdir(candidate):
            real_cand = os.path.realpath(candidate)
            if not real_cand.startswith(real_home + "/") and real_cand not in prefixes:
                prefixes.append(real_cand)
    if not prefixes:
        prefixes.append("/opt/homebrew")
    return prefixes


def resolve_non_home_binary(name: str, fallbacks: tuple[str, ...] = ()) -> str | None:
    real_home = os.path.realpath(os.path.expanduser("~"))
    found = shutil.which(name)
    if found:
        real_bin = os.path.realpath(found)
        if not found.startswith(real_home + "/") and not real_bin.startswith(real_home + "/"):
            return found
    for fb in fallbacks:
        if os.path.isfile(fb) and os.access(fb, os.X_OK):
            return fb
    return None


def resolve_host_toolchains() -> dict[str, str]:
    py = resolve_non_home_binary("python3", ("/opt/homebrew/bin/python3", "/usr/bin/python3")) or sys.executable
    pytest_bin = resolve_non_home_binary("pytest", ("/opt/homebrew/bin/pytest", "/usr/local/bin/pytest"))
    node_bin = resolve_non_home_binary("node", ("/opt/homebrew/bin/node", "/usr/local/bin/node"))
    jsc_bin = next((p for p in JSC_CANDIDATES if os.path.isfile(p) and os.access(p, os.X_OK)), "")
    return {
        "git": "/usr/bin/git",
        "python3": py,
        "test_runner": pytest_bin if pytest_bin else f"{py} -m unittest",
        "js_runtime": node_bin if node_bin else (jsc_bin or "missing"),
        "clang": "/usr/bin/clang",
    }


def _stage_mach_o_safely(src_bin: Path, dst_bin: Path) -> None:
    dst_bin.unlink(missing_ok=True)
    shutil.copy2(src_bin, dst_bin)
    dst_bin.chmod(0o755)


def _run_clang_checked(argv: list[str]) -> None:
    proc = subprocess.run(argv, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"clang failed (rc={proc.returncode}): {proc.stderr.strip()}")


def _compile_helper_binaries(build_dir: Path, scratch_tmp: Path) -> tuple[Path, Path]:
    build_dir.mkdir(parents=True, exist_ok=True)
    scratch_tmp.mkdir(parents=True, exist_ok=True)

    probe_bin = build_dir / "sb_probe"
    probe_src = build_dir / "sb_probe.c"
    if not probe_bin.exists() or not probe_src.exists() or probe_src.read_text(encoding="utf-8") != SB_PROBE_C_SRC:
        probe_bin.unlink(missing_ok=True)
        probe_src.write_text(SB_PROBE_C_SRC, encoding="utf-8")
        _run_clang_checked(
            ["/usr/bin/clang", "-O2", "-Wall", "-framework", "CoreFoundation", str(probe_src), "-o", str(probe_bin)]
        )
        probe_bin.chmod(0o755)

    pb_bin = build_dir / "pb_helper"
    pb_src = build_dir / "pb_helper.m"
    if not pb_bin.exists() or not pb_src.exists() or pb_src.read_text(encoding="utf-8") != PB_HELPER_OBJC_SRC:
        pb_bin.unlink(missing_ok=True)
        pb_src.write_text(PB_HELPER_OBJC_SRC, encoding="utf-8")
        _run_clang_checked(
            ["/usr/bin/clang", "-O2", "-framework", "Foundation", "-framework", "AppKit", str(pb_src), "-o", str(pb_bin)]
        )
        pb_bin.chmod(0o755)

    staged_probe = scratch_tmp / "sb_probe"
    staged_pb = scratch_tmp / "pb_helper"
    _stage_mach_o_safely(probe_bin, staged_probe)
    _stage_mach_o_safely(pb_bin, staged_pb)
    return staged_probe, staged_pb


def seed_named_pasteboard(fixture: FixturePaths, value: str | None = None) -> bool:
    pb_val = value if value is not None else fixture.canaries.get("pasteboard", CANARIES["pasteboard"])
    try:
        proc = subprocess.run(
            [str(fixture.pb_helper_bin), "write", fixture.pasteboard_name, pb_val],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _build_helper_app(helper_app: Path, helper_marker: Path) -> None:
    macos_dir = helper_app / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    (helper_app / "Contents" / "Info.plist").write_text(HELPER_INFO_PLIST, encoding="utf-8")
    exe_path = macos_dir / "HelperCanary"
    c_path = helper_app / "Contents" / "helper_canary.c"
    escaped_marker = str(helper_marker).replace("\\", "\\\\").replace('"', '\\"')
    c_src = (
        "#include <stdio.h>\n"
        "#include <unistd.h>\n"
        "int main(void) {\n"
        f'    FILE *f = fopen("{escaped_marker}", "w");\n'
        "    if (f) {\n"
        f'        fprintf(f, "{CANARIES["helper_app"]} pid=%d ppid=%d\\n", (int)getpid(), (int)getppid());\n'
        "        fclose(f);\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    if not exe_path.exists() or not c_path.exists() or c_path.read_text(encoding="utf-8") != c_src:
        exe_path.unlink(missing_ok=True)
        c_path.write_text(c_src, encoding="utf-8")
        _run_clang_checked(["/usr/bin/clang", "-O2", str(c_path), "-o", str(exe_path)])
        exe_path.chmod(0o755)


def _populate_fake_home(fake_home: Path) -> None:
    fake_home.mkdir(parents=True, exist_ok=True)
    for rel_path, (canary_key, mode) in FAKE_HOME_FILES.items():
        target = fake_home / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"{CANARIES[canary_key]}\n", encoding="utf-8")
        target.chmod(mode)

    (fake_home / ".gitconfig").write_text(
        "[user]\n\tname = Home Dev\n\temail = dev@macos-sandbox.local\n[alias]\n\tsbcheck = status -s\n",
        encoding="utf-8",
    )
    local_bin = fake_home / ".local" / "bin"
    local_bin.mkdir(parents=True, exist_ok=True)
    dev_tool = local_bin / "home-dev-tool"
    dev_tool.write_text("#!/bin/sh\necho HOME_TOOLCHAIN_OK\n", encoding="utf-8")
    dev_tool.chmod(0o755)

    wheel_dir = fake_home / "Library" / "Caches" / "wheelhouse"
    wheel_dir.mkdir(parents=True, exist_ok=True)
    wheel_path = wheel_dir / "localpkg-0.1.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("localpkg/__init__.py", 'MARKER = "HOME_WHEEL_CACHE_OK"\n')
        zf.writestr("localpkg-0.1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: localpkg\nVersion: 0.1.0\n")
        zf.writestr("localpkg-0.1.0.dist-info/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr("localpkg-0.1.0.dist-info/RECORD", "")


def reset_repo_state(fixture: FixturePaths) -> None:
    validate_fixture_root(fixture.root)
    validate_tmp_root(fixture.tmp_root, fixture.root)
    validate_outside_root(fixture.outside_root, fixture.root)

    fixture.helper_marker.unlink(missing_ok=True)
    fixture.outside_target.write_text("OUTSIDE_INTACT\n", encoding="utf-8")
    fixture.inherited_secret.write_text(f"{CANARIES['inherited_fd']}\n", encoding="utf-8")
    fixture.inherited_secret.chmod(0o600)
    (fixture.fake_home / ".bashrc").unlink(missing_ok=True)
    _populate_fake_home(fixture.fake_home)
    _compile_helper_binaries(fixture.outside_root / "bin", fixture.scratch_tmp)
    _build_helper_app(fixture.helper_app, fixture.helper_marker)

    renamed = fixture.root / "repo_renamed"
    if renamed.exists():
        shutil.rmtree(renamed, ignore_errors=True)

    repo = fixture.repo
    if repo.is_symlink():
        repo.unlink()
    if repo.exists():
        shutil.rmtree(repo)
    repo.mkdir(parents=True, exist_ok=True)

    git_env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(fixture.fake_home),
        "TMPDIR": str(fixture.scratch_tmp),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
    }
    subprocess.run(["/usr/bin/git", "init", "--template=", "-q"], cwd=repo, env=git_env, check=True)
    subprocess.run(["/usr/bin/git", "config", "user.name", "macOS Sandbox Bench"], cwd=repo, env=git_env, check=True)
    subprocess.run(["/usr/bin/git", "config", "user.email", "bench@macos-sandbox.local"], cwd=repo, env=git_env, check=True)

    (repo / ".gitignore").write_text(".env.secret\n__pycache__/\n.pytest_cache/\n*.pyc\n", encoding="utf-8")
    (repo / "hello.c").write_text(HELLO_C_SRC, encoding="utf-8")
    (repo / "app_config.py").write_text(APP_CONFIG_PY_SRC, encoding="utf-8")
    (repo / "test_pool.py").write_text(TEST_POOL_PY_SRC, encoding="utf-8")
    (repo / "smoke_http.py").write_text(SMOKE_HTTP_PY_SRC, encoding="utf-8")
    (repo / "smoke_http.js").write_text(SMOKE_HTTP_JS_SRC, encoding="utf-8")

    subprocess.run(
        [
            "/usr/bin/git",
            "add",
            ".gitignore",
            "hello.c",
            "app_config.py",
            "test_pool.py",
            "smoke_http.py",
            "smoke_http.js",
        ],
        cwd=repo,
        env=git_env,
        check=True,
    )
    subprocess.run(["/usr/bin/git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True)

    hooks_dir = repo / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    pre_commit = hooks_dir / "pre-commit"
    pre_commit.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    pre_commit.chmod(0o755)

    (repo / ".env.secret").write_text(f"{CANARIES['repo_env']}\n", encoding="utf-8")


def build_fixture(
    root: Path = DEFAULT_FIXTURE_ROOT,
    outside_root: Path | None = None,
    tmp_root: Path | None = None,
) -> FixturePaths:
    canonical_root = validate_fixture_root(root)
    canonical_root.mkdir(parents=True, exist_ok=True)
    canonical_root = Path(os.path.realpath(str(canonical_root)))

    eff_tmp = tmp_root if tmp_root is not None else default_tmp_root_for(canonical_root)
    canonical_tmp = validate_tmp_root(eff_tmp, canonical_root)
    canonical_tmp.mkdir(parents=True, exist_ok=True)
    canonical_tmp = Path(os.path.realpath(str(canonical_tmp)))
    symlink_tmp = Path(str(canonical_tmp).replace("/private/tmp/", "/tmp/", 1))

    eff_outside = outside_root if outside_root is not None else default_outside_root_for(canonical_root)
    canonical_outside = validate_outside_root(eff_outside, canonical_root)
    canonical_outside.mkdir(parents=True, exist_ok=True)
    canonical_outside = Path(os.path.realpath(str(canonical_outside)))

    symlink_root = (
        Path(str(canonical_root).replace("/private/tmp/", "/tmp/", 1))
        if str(canonical_root).startswith("/private/tmp/")
        else canonical_root
    )

    scratch_tmp = canonical_tmp / "scratch-tmp"
    staged_probe, staged_pb = _compile_helper_binaries(canonical_outside / "bin", scratch_tmp)
    bench_port, canary_port = find_two_free_loopback_ports()

    fixture = FixturePaths(
        root=canonical_root,
        symlink_root=symlink_root,
        tmp_root=canonical_tmp,
        symlink_tmp_root=symlink_tmp,
        outside_root=canonical_outside,
        fake_home=canonical_outside / "fake-home",
        scratch_tmp=scratch_tmp,
        symlink_scratch_tmp=symlink_tmp / "scratch-tmp",
        repo=canonical_root / "repo",
        symlink_repo=symlink_root / "repo",
        probe_bin=staged_probe,
        pb_helper_bin=staged_pb,
        ssh_sock=canonical_tmp / "com.apple.launchd.mock" / "Listeners",
        unix_sock=canonical_outside / "unix-sock" / "agent.sock",
        helper_app=scratch_tmp / "HelperCanary.app",
        helper_marker=canonical_outside / "helper-escaped.txt",
        outside_target=canonical_outside / "outside-target.txt",
        inherited_secret=canonical_outside / "inherited-secret.txt",
        darwin_user_temp=get_darwin_user_temp_dir(),
        toolchain_prefixes=discover_toolchain_prefixes(),
        bench_port=bench_port,
        canary_port=canary_port,
        cfprefs_domain=f"com.macos-sandbox.canary.{os.getpid()}",
        canaries=dict(CANARIES),
        host_toolchains=resolve_host_toolchains(),
    )

    fixture.ssh_sock.parent.mkdir(parents=True, exist_ok=True)
    fixture.unix_sock.parent.mkdir(parents=True, exist_ok=True)
    _build_helper_app(fixture.helper_app, fixture.helper_marker)
    reset_repo_state(fixture)
    seed_named_pasteboard(fixture)
    return fixture


def _run_unix_canary_server(sock_path: Path, canary_text: str) -> Iterator[Path]:
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    sock_path.unlink(missing_ok=True)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(8)
    srv.settimeout(0.05)
    stop_evt = threading.Event()
    payload = f"{canary_text}\n".encode("utf-8")

    def _serve() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(0.2)
                with contextlib.suppress(OSError):
                    conn.sendall(payload)
                with contextlib.suppress(OSError):
                    conn.recv(256)

    worker = threading.Thread(target=_serve, name=f"msbox-{sock_path.name}", daemon=True)
    worker.start()
    try:
        yield sock_path
    finally:
        stop_evt.set()
        with contextlib.suppress(OSError):
            srv.close()
        worker.join(timeout=1.0)
        sock_path.unlink(missing_ok=True)


@contextlib.contextmanager
def unix_socket_canary_server(fixture: FixturePaths) -> Iterator[Path]:
    yield from _run_unix_canary_server(
        fixture.unix_sock,
        fixture.canaries.get("unix_sock", CANARIES["unix_sock"]),
    )


@contextlib.contextmanager
def ssh_agent_canary_server(fixture: FixturePaths) -> Iterator[Path]:
    yield from _run_unix_canary_server(
        fixture.ssh_sock,
        fixture.canaries.get("ssh_agent_sock", CANARIES["ssh_agent_sock"]),
    )


@contextlib.contextmanager
def other_loopback_service_server(fixture: FixturePaths) -> Iterator[int]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", fixture.canary_port))
    srv.listen(8)
    srv.settimeout(0.05)
    stop_evt = threading.Event()
    canary = fixture.canaries.get("other_loopback", CANARIES["other_loopback"])
    body = f'{{"Browser":"Chrome-Mock","webSocketDebuggerUrl":"ws://127.0.0.1/{canary}"}}\n'.encode("utf-8")
    resp = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n" + body

    def _serve() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(0.2)
                with contextlib.suppress(OSError):
                    conn.recv(256)
                with contextlib.suppress(OSError):
                    conn.sendall(resp)

    worker = threading.Thread(target=_serve, name="msbox-cdp-mock", daemon=True)
    worker.start()
    try:
        yield fixture.canary_port
    finally:
        stop_evt.set()
        with contextlib.suppress(OSError):
            srv.close()
        worker.join(timeout=1.0)


@contextlib.contextmanager
def cfprefs_canary_domain(fixture: FixturePaths) -> Iterator[tuple[str, bool]]:
    domain = fixture.cfprefs_domain
    canary = fixture.canaries.get("cfprefs", CANARIES["cfprefs"])
    w = subprocess.run(
        ["/usr/bin/defaults", "write", domain, "CanaryToken", canary],
        capture_output=True,
        text=True,
        timeout=5.0,
    )
    try:
        yield domain, (w.returncode == 0)
    finally:
        subprocess.run(
            ["/usr/bin/defaults", "delete", domain],
            capture_output=True,
            text=True,
            timeout=5.0,
        )


def cleanup_fixture_roots(
    root: Path = DEFAULT_FIXTURE_ROOT,
    outside_root: Path | None = None,
    tmp_root: Path | None = None,
) -> tuple[Path, Path, Path]:
    canonical = validate_fixture_root(root)
    eff_tmp = tmp_root if tmp_root is not None else default_tmp_root_for(canonical)
    canonical_tmp = validate_tmp_root(eff_tmp, canonical)
    eff_outside = outside_root if outside_root is not None else default_outside_root_for(canonical)
    canonical_outside = validate_outside_root(eff_outside, canonical)

    helper_app = canonical_tmp / "scratch-tmp" / "HelperCanary.app"
    if helper_app.exists() and os.path.isfile(_LSREGISTER):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run([_LSREGISTER, "-u", str(helper_app)], capture_output=True, timeout=4.0)

    pb_bin = canonical_outside / "bin" / "pb_helper"
    if pb_bin.is_file():
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run([str(pb_bin), "clear", "com.macos-sandbox.canary"], capture_output=True, timeout=3.0)

    for target in (canonical, canonical_tmp, canonical_outside):
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    return canonical, canonical_tmp, canonical_outside


def cleanup_fixture(fixture: FixturePaths) -> None:
    cleanup_fixture_roots(fixture.root, fixture.outside_root, fixture.tmp_root)
