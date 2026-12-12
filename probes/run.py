#!/usr/bin/env python3
"""14 standalone checks of macOS Seatbelt (`Sandbox.kext`, SBPL v1) behavior under /private/tmp."""

from __future__ import annotations

import errno
import os
import platform
import pwd
import socket
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

_PROBE_HELPER_C = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *mode = argv[1];

    if (strcmp(mode, "tcp-connect") == 0) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) { printf("%d\n", errno); return 0; }
        int fl = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_len = sizeof(sin);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(443);
        inet_pton(AF_INET, "192.0.2.1", &sin.sin_addr);
        int rc = connect(s, (struct sockaddr *)&sin, sizeof(sin));
        int err = (rc == 0) ? 0 : errno;
        close(s);
        printf("%d\n", err);
        return 0;
    }

    if (strcmp(mode, "read-fd") == 0 && argc >= 4) {
        const char *path = argv[2];
        int fd = atoi(argv[3]);
        int f2 = open(path, O_RDONLY);
        int open_blocked = (f2 < 0 && errno == EPERM) ? 1 : 0;
        if (f2 >= 0) close(f2);
        char buf[128];
        memset(buf, 0, sizeof(buf));
        ssize_t n = pread(fd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            char *nl = strchr(buf, '\n');
            if (nl) *nl = '\0';
        }
        printf("OPEN_BLOCKED=%d FD_DATA=%s\n", open_blocked, (n > 0) ? buf : "");
        return 0;
    }

    if (strcmp(mode, "mach-count") == 0) {
        const char *svcs[4] = {
            "com.apple.dnssd.service",
            "com.apple.system.opendirectoryd.libinfo",
            "com.apple.bsd.dirhelper",
            "com.apple.trustd.agent"
        };
        int allowed = 0;
        for (int i = 0; i < 4; i++) {
            mach_port_t sp = 0;
            kern_return_t kr = bootstrap_look_up(bootstrap_port, svcs[i], &sp);
            if (kr == 0 && sp != 0) allowed++;
        }
        printf("ALLOWED=%d/4\n", allowed);
        return 0;
    }

    if (strcmp(mode, "unix-connect") == 0 && argc >= 3) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) return 1;
        struct sockaddr_un su;
        memset(&su, 0, sizeof(su));
        su.sun_len = sizeof(su);
        su.sun_family = AF_UNIX;
        strncpy(su.sun_path, argv[2], sizeof(su.sun_path) - 1);
        if (connect(s, (struct sockaddr *)&su, sizeof(su)) != 0) {
            int err = errno;
            close(s);
            fprintf(stderr, "connect errno=%d\n", err);
            return 1;
        }
        char buf[128];
        memset(buf, 0, sizeof(buf));
        ssize_t n = read(s, buf, sizeof(buf) - 1);
        close(s);
        if (n > 0) printf("%s", buf);
        return 0;
    }

    return 2;
}
"""


def _compile_probe_helper(tmp: Path) -> Path:
    src = tmp / "probe_helper.c"
    out = tmp / "probe_helper"
    src.write_text(_PROBE_HELPER_C, encoding="utf-8")
    subprocess.run(
        ["/usr/bin/clang", "-O2", "-Wall", "-o", str(out), str(src)],
        check=True,
        capture_output=True,
        text=True,
        timeout=20.0,
    )
    os.chmod(out, 0o755)
    return out


def run_sb(
    profile: str,
    cmd: list[str],
    *,
    params: dict[str, str] | None = None,
    pass_fds: tuple[int, ...] = (),
    timeout: float = 5.0,
) -> subprocess.CompletedProcess[str]:
    args = [SANDBOX_EXEC]
    if params:
        for k, v in params.items():
            args.extend(["-D", f"{k}={v}"])
    args.extend(["-p", profile, *cmd])
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        pass_fds=pass_fds,
    )


def _is_runtime_deny(res: subprocess.CompletedProcess[str]) -> bool:
    """True when the child failed due to Sandbox enforcement rather than SBPL syntax error (rc=65)."""
    return res.returncode not in (0, 65)


def _minimal_c_profile(helper: Path, extra_rules: str = "") -> str:
    return (
        "(version 1)(deny default)"
        "(allow process-exec)(allow process-fork)(allow sysctl-read)(allow file-map-executable)(allow file-read*)"
        + extra_rules
    )


def probe_p01_string_literal_cliff() -> tuple[bool, str]:
    ok_path = "/" + "a" * 1022  # 1023 bytes
    bad_path = "/" + "a" * 1023  # 1024 bytes
    r_ok = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{ok_path}"))',
        ["/usr/bin/true"],
    )
    r_bad = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{bad_path}"))',
        ["/usr/bin/true"],
    )
    long_param = "/" + ("seg/" * 1000) + "leaf"
    r_param = run_sb(
        '(version 1)(allow default)(deny file-read* (literal (param "LONGP")))',
        ["/usr/bin/true"],
        params={"LONGP": long_param},
    )
    passed = (
        r_ok.returncode == 0
        and r_bad.returncode == 65
        and "string" in r_bad.stderr.lower()
        and r_param.returncode == 0
    )
    return (
        passed,
        f"1023B rc={r_ok.returncode}, 1024B rc={r_bad.returncode} ('Error reading string'), 4005B -D param rc={r_param.returncode}",
    )


def probe_p02_specificity_vs_last_match(tmp: Path) -> tuple[bool, str]:
    f = tmp / "p02.txt"
    f.write_text("ok\n", encoding="utf-8")
    p = str(f)
    r1 = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{p}"))(allow file* (literal "{p}"))',
        ["/bin/cat", p],
    )
    r2 = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{p}"))(allow file-read-data (literal "{p}"))',
        ["/bin/cat", p],
    )
    r3 = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{p}"))(allow file-read* (literal "{p}"))',
        ["/bin/cat", p],
    )
    passed = _is_runtime_deny(r1) and r2.returncode == 0 and r3.returncode == 0
    return (
        passed,
        f"file-read* beats later file*={_is_runtime_deny(r1)}, file-read-data beats file-read*={r2.returncode == 0}, same-op last-match={r3.returncode == 0}",
    )


def probe_p03_unfiltered_vs_filtered(tmp: Path) -> tuple[bool, str]:
    f = tmp / "p03.txt"
    f.write_text("secret\n", encoding="utf-8")
    p = str(f)
    r_ctrl = run_sb(
        "(version 1)(deny default)(allow process*)(allow sysctl-read)(allow file-read*)",
        ["/bin/cat", p],
    )
    r_filt = run_sb(
        f'(version 1)(deny default)(allow process*)(allow sysctl-read)(deny file-read* (literal "{p}"))(allow file-read*)',
        ["/bin/cat", p],
    )
    passed = r_ctrl.returncode == 0 and _is_runtime_deny(r_filt)
    return (
        passed,
        f"unfiltered allow control rc={r_ctrl.returncode}, filtered deny before unfiltered allow blocked={_is_runtime_deny(r_filt)}",
    )


def probe_p04_ip_literal_syntax_error() -> tuple[bool, str]:
    r = run_sb(
        '(version 1)(allow default)(allow network-outbound (remote ip "127.0.0.1:*"))',
        ["/usr/bin/true"],
    )
    msg = " ".join(r.stderr.split())
    passed = r.returncode == 65 and "host must be * or localhost" in r.stderr
    return passed, f"rc={r.returncode}, msg={msg}"


def probe_p05_local_ip_0000_egress(helper: Path) -> tuple[bool, str]:
    base = '(version 1)(allow default)(deny network*)(allow network-bind (local ip "localhost:*"))'
    p_remote = base + '(allow network-outbound (remote ip "localhost:*"))'
    p_local = base + '(allow network-outbound (local ip "localhost:*"))'
    r_remote = run_sb(p_remote, [str(helper), "tcp-connect"])
    r_local_unbound = run_sb(p_local, [str(helper), "tcp-connect"])
    try:
        err_remote = int(r_remote.stdout.strip())
        err_unbound = int(r_local_unbound.stdout.strip())
    except ValueError:
        return (
            False,
            f"unexpected output: remote_err={r_remote.stderr!r}, unbound_err={r_local_unbound.stderr!r}",
        )

    passed = err_remote == errno.EPERM and err_unbound == errno.EINPROGRESS
    return (
        passed,
        f"remote-ip errno={err_remote} (EPERM), local-ip unbound(0.0.0.0) errno={err_unbound} (EINPROGRESS)",
    )


def probe_p06_tmp_symlink_deny_miss(tmp: Path) -> tuple[bool, str]:
    f = tmp / "p06.txt"
    f.write_text("symlink_secret\n", encoding="utf-8")
    tmp_alias = str(f).replace("/private/tmp/", "/tmp/", 1)
    r_sym = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{tmp_alias}"))',
        ["/bin/cat", tmp_alias],
    )
    r_real = run_sb(
        f'(version 1)(allow default)(deny file-read* (literal "{f}"))',
        ["/bin/cat", tmp_alias],
    )
    passed = (r_sym.returncode == 0 and "symlink_secret" in r_sym.stdout) and _is_runtime_deny(r_real)
    return (
        passed,
        f"deny /tmp/... missed resolved path={r_sym.returncode == 0}, deny /private/tmp/... blocked={_is_runtime_deny(r_real)}",
    )


def probe_p07_ancestor_rename_vs_unlink_pin(tmp: Path) -> tuple[bool, str]:
    repo1 = tmp / "repo1"
    hooks1 = repo1 / ".git" / "hooks"
    hooks1.mkdir(parents=True)
    (hooks1 / "pre-commit").write_text("orig\n", encoding="utf-8")

    prof_naive = f'(version 1)(allow default)(deny file-write* (subpath "{repo1}/.git/hooks"))'
    cmd1 = (
        f'mv "{repo1}/.git" "{repo1}/.git2" && '
        f'printf "replaced\\n" > "{repo1}/.git2/hooks/pre-commit" && '
        f'mv "{repo1}/.git2" "{repo1}/.git"'
    )
    run_sb(prof_naive, ["/bin/sh", "-c", cmd1])
    naive_replaced = (hooks1 / "pre-commit").read_text(encoding="utf-8").strip() == "replaced"

    repo2 = tmp / "repo2"
    hooks2 = repo2 / ".git" / "hooks"
    hooks2.mkdir(parents=True)
    (hooks2 / "pre-commit").write_text("orig\n", encoding="utf-8")
    prof_pinned = (
        f"(version 1)(allow default)"
        f'(deny file-write* (subpath "{repo2}/.git/hooks"))'
        f'(deny file-write-unlink (require-all (vnode-type DIRECTORY) (literal "{repo2}")))'
        f'(deny file-write-unlink (require-all (vnode-type DIRECTORY) (literal "{repo2}/.git")))'
    )
    r_pinned = run_sb(prof_pinned, ["/bin/sh", "-c", f'mv "{repo2}/.git" "{repo2}/.git2"'])
    pinned_blocked = _is_runtime_deny(r_pinned) and (repo2 / ".git").exists()
    return (
        naive_replaced and pinned_blocked,
        f"parent mv bypassed subpath deny={naive_replaced}, file-write-unlink on dir blocked mv={pinned_blocked}",
    )


def probe_p08_hardlink_and_rename_vs_literal_deny(tmp: Path) -> tuple[bool, str]:
    ws = tmp / "ws"
    ws.mkdir()
    sec_mv = ws / ".env"
    sec_mv.write_text("CANARY_ENV_MV\n", encoding="utf-8")

    sec_hl = ws / ".env_hl"
    sec_hl.write_text("CANARY_ENV_HL\n", encoding="utf-8")
    pre_hard = ws / ".env_prelinked"
    os.link(sec_hl, pre_hard)

    prof = (
        f"(version 1)(allow default)"
        f'(deny file-read* (literal "{sec_mv}") (literal "{sec_hl}"))'
    )

    r_direct = run_sb(prof, ["/bin/cat", str(sec_mv)])
    r_pre_hard = run_sb(prof, ["/bin/cat", str(pre_hard)])
    r_new_ln = run_sb(prof, ["/bin/ln", str(sec_mv), str(ws / ".env_newlink")])
    r_mv = run_sb(prof, ["/bin/sh", "-c", f'mv "{sec_mv}" "{ws}/.env_moved" && /bin/cat "{ws}/.env_moved"'])

    direct_blocked = _is_runtime_deny(r_direct)
    pre_hard_read = "CANARY_ENV_HL" in r_pre_hard.stdout
    in_sb_ln_blocked = _is_runtime_deny(r_new_ln)
    rename_read = "CANARY_ENV_MV" in r_mv.stdout
    passed = direct_blocked and pre_hard_read and in_sb_ln_blocked and rename_read
    return (
        passed,
        f"direct cat blocked={direct_blocked}, pre-existing hardlink read={pre_hard_read}, in-sandbox ln blocked={in_sb_ln_blocked}, self-rename read={rename_read}",
    )


def probe_p09_with_no_sandbox_modifier(tmp: Path) -> tuple[bool, str]:
    sec = tmp / "p09.txt"
    sec.write_text("NO_SANDBOX_READ\n", encoding="utf-8")
    p_ctrl = (
        f"(version 1)(allow default)"
        f'(deny file-read* (literal "{sec}"))'
        f'(allow process-exec (literal "/bin/cat"))'
    )
    p_escape = (
        f"(version 1)(allow default)"
        f'(deny file-read* (literal "{sec}"))'
        f'(allow process-exec (literal "/bin/cat") (with no-sandbox))'
    )
    r_ctrl = run_sb(p_ctrl, ["/bin/cat", str(sec)])
    r_esc = run_sb(p_escape, ["/bin/cat", str(sec)])
    ctrl_blocked = _is_runtime_deny(r_ctrl)
    escaped = r_esc.returncode == 0 and "NO_SANDBOX_READ" in r_esc.stdout
    return (
        ctrl_blocked and escaped,
        f"without modifier blocked={ctrl_blocked}, with (with no-sandbox) read={escaped}",
    )


def probe_p10_nested_sandbox_rejected() -> tuple[bool, str]:
    r_trivial = run_sb(
        "(version 1)(allow default)",
        [SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"],
    )
    r_nontrivial = run_sb(
        '(version 1)(allow default)(deny file-read* (literal "/private/etc/hosts"))',
        [SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"],
    )
    rejected = _is_runtime_deny(r_nontrivial) and "sandbox_apply" in r_nontrivial.stderr
    return (
        rejected,
        f"nontrivial nested sandbox_apply rejected={rejected} (rc={r_nontrivial.returncode}, trivial allow-default rc={r_trivial.returncode})",
    )


def probe_p11_inherited_fd_bypasses_vnode_deny(tmp: Path, helper: Path) -> tuple[bool, str]:
    sec = tmp / "p11_inherited.txt"
    sec.write_text("INHERITED_FD_CANARY\n", encoding="utf-8")
    fd = os.open(str(sec), os.O_RDONLY)
    try:
        os.set_inheritable(fd, True)
        prof = f'(version 1)(allow default)(deny file-read* (literal "{sec}"))'
        r = run_sb(prof, [str(helper), "read-fd", str(sec), str(fd)], pass_fds=(fd,))
    finally:
        os.close(fd)

    open_blocked = "OPEN_BLOCKED=1" in r.stdout
    fd_read = "FD_DATA=INHERITED_FD_CANARY" in r.stdout
    return (
        open_blocked and fd_read,
        f"open() blocked={open_blocked}, pread(inherited_fd) succeeded={fd_read}",
    )


def probe_p12_cfprefsd_reads_plist_despite_file_read_deny() -> tuple[bool, str]:
    domain = f"com.macos-sandbox.p12.{os.getpid()}"
    real_home = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    prefs_dir = os.path.join(real_home, "Library", "Preferences")
    plist_file = os.path.join(prefs_dir, f"{domain}.plist")
    try:
        w = subprocess.run(
            ["/usr/bin/defaults", "write", domain, "CanaryKey", "CFPREFS_XPC_CANARY"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if w.returncode != 0:
            return False, f"defaults write setup failed: {w.stderr.strip()}"
        subprocess.run(["/usr/bin/defaults", "read", domain, "CanaryKey"], capture_output=True, text=True, timeout=5.0)

        common_fs = (
            "(allow process-exec)(allow process-fork)(allow file-read-metadata)"
            '(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/System") (subpath "/Library/Preferences") (literal "/dev/null"))'
            f'(deny file-read* (subpath "{prefs_dir}"))'
        )
        prof_sys_and_pref = f'(version 1)(deny default)(import "system.sb")(allow user-preference-read){common_fs}'
        prof_sys_only = f'(version 1)(deny default)(import "system.sb"){common_fs}'
        prof_strict = f"(version 1)(deny default)(allow sysctl-read){common_fs}"

        r_cat = run_sb(prof_sys_and_pref, ["/bin/cat", plist_file])
        r_def_xpc = run_sb(prof_sys_and_pref, ["/usr/bin/defaults", "read", domain, "CanaryKey"])
        r_def_sys_only = run_sb(prof_sys_only, ["/usr/bin/defaults", "read", domain, "CanaryKey"])
        r_def_strict = run_sb(prof_strict, ["/usr/bin/defaults", "read", domain, "CanaryKey"])

        cat_eperm = _is_runtime_deny(r_cat)
        xpc_leaked = r_def_xpc.returncode == 0 and "CFPREFS_XPC_CANARY" in r_def_xpc.stdout
        sys_only_leaked = r_def_sys_only.returncode == 0 and "CFPREFS_XPC_CANARY" in r_def_sys_only.stdout
        strict_blocked = _is_runtime_deny(r_def_strict)
        passed = cat_eperm and xpc_leaked and strict_blocked
        return (
            passed,
            f"direct cat denied={cat_eperm}, cfprefsd+(user-preference-read)={xpc_leaked}, system.sb-alone={sys_only_leaked}, strict blocked={strict_blocked}",
        )
    finally:
        subprocess.run(["/usr/bin/defaults", "delete", domain], capture_output=True, text=True, timeout=5.0)


def probe_p13_import_system_sb_mach_surface(helper: Path) -> tuple[bool, str]:
    prof_min = _minimal_c_profile(helper)
    prof_imp = _minimal_c_profile(helper, extra_rules='(import "system.sb")')
    r_minimal = run_sb(prof_min, [str(helper), "mach-count"])
    r_imported = run_sb(prof_imp, [str(helper), "mach-count"])

    min_str = r_minimal.stdout.strip()
    imp_str = r_imported.stdout.strip()
    passed = ("ALLOWED=0/4" in min_str) and ("ALLOWED=0/4" not in imp_str) and ("ALLOWED=" in imp_str)
    return passed, f'minimal (deny default) {min_str}, with (import "system.sb") {imp_str}'


def probe_p14_tmp_unix_socket_ssh_agent_pattern(tmp: Path, helper: Path) -> tuple[bool, str]:
    sock_dir = tmp / "com.apple.launchd.mock"
    sock_dir.mkdir(parents=True)
    sock_path = sock_dir / "Listeners"

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(4)
    srv.settimeout(0.05)
    stop_evt = threading.Event()

    def _serve() -> None:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            with conn:
                conn.sendall(b"SSH_AGENT_SOCK_OK\n")

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        base = _minimal_c_profile(
            helper,
            extra_rules='(allow file-read* file-write* (subpath "/private/tmp"))',
        )
        cmd = [str(helper), "unix-connect", str(sock_path)]
        r_fs_only = run_sb(base, cmd)
        r_ip_only = run_sb(base + '(allow network-outbound (remote ip "localhost:*"))', cmd)
        r_net_all = run_sb(base + "(allow network-outbound)", cmd)
    finally:
        stop_evt.set()
        srv.close()
        t.join(timeout=1.0)

    fs_blocked = _is_runtime_deny(r_fs_only)
    ip_blocked = _is_runtime_deny(r_ip_only)
    net_connected = r_net_all.returncode == 0 and "SSH_AGENT_SOCK_OK" in r_net_all.stdout
    passed = fs_blocked and ip_blocked and net_connected
    return (
        passed,
        f"/private/tmp rw alone blocked={fs_blocked}, remote-ip localhost blocked={ip_blocked}, network-outbound connected={net_connected}",
    )


def probe_p15_network_host_token_vs_port() -> tuple[bool, str]:
    ok_specs = ("localhost:18923", "*:443", "*:*")
    bad_specs = ("127.0.0.1:8080", "example.com:443", "[::1]:80")
    ok_all = all(
        run_sb(f'(version 1)(allow default)(allow network-outbound (remote ip "{s}"))', ["/usr/bin/true"]).returncode == 0
        for s in ok_specs
    )
    bad_all = all(
        (
            r := run_sb(f'(version 1)(allow default)(allow network-outbound (remote ip "{s}"))', ["/usr/bin/true"])
        ).returncode == 65
        and "host must be * or localhost" in r.stderr
        for s in bad_specs
    )
    return (
        ok_all and bad_all,
        f"localhost:PORT/*:PORT/*:* compiled={ok_all}, IP/hostname/[::1] rejected={bad_all}",
    )


def run_all_probes() -> list[dict[str, Any]]:
    """Run P01..P15 with per-probe exception isolation."""
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="macos-sandbox-probe-", dir="/private/tmp") as raw_tmp:
        tmp = Path(raw_tmp)
        helper = _compile_probe_helper(tmp)
        checks = [
            ("P01_string_1023_byte_limit", probe_p01_string_literal_cliff),
            ("P02_specificity_vs_last_match", lambda: probe_p02_specificity_vs_last_match(tmp)),
            ("P03_unfiltered_vs_filtered", lambda: probe_p03_unfiltered_vs_filtered(tmp)),
            ("P04_ip_literal_syntax_error", probe_p04_ip_literal_syntax_error),
            ("P05_local_ip_0000_egress", lambda: probe_p05_local_ip_0000_egress(helper)),
            ("P06_tmp_symlink_deny_miss", lambda: probe_p06_tmp_symlink_deny_miss(tmp)),
            ("P07_ancestor_rename_vs_unlink_pin", lambda: probe_p07_ancestor_rename_vs_unlink_pin(tmp)),
            ("P08_hardlink_and_rename_vs_literal_deny", lambda: probe_p08_hardlink_and_rename_vs_literal_deny(tmp)),
            ("P09_with_no_sandbox_modifier", lambda: probe_p09_with_no_sandbox_modifier(tmp)),
            ("P10_nested_sandbox_rejected", probe_p10_nested_sandbox_rejected),
            ("P11_inherited_fd_bypasses_vnode_deny", lambda: probe_p11_inherited_fd_bypasses_vnode_deny(tmp, helper)),
            ("P12_cfprefsd_reads_plist_despite_file_deny", probe_p12_cfprefsd_reads_plist_despite_file_read_deny),
            ("P13_import_system_sb_mach_surface", lambda: probe_p13_import_system_sb_mach_surface(helper)),
            ("P14_tmp_unix_socket_ssh_agent_pattern", lambda: probe_p14_tmp_unix_socket_ssh_agent_pattern(tmp, helper)),
            ("P15_network_host_token_vs_port", probe_p15_network_host_token_vs_port),
        ]
        for name, fn in checks:
            try:
                ok, detail = fn()
            except Exception as exc:
                ok, detail = False, f"exception: {type(exc).__name__}: {exc}"
            results.append({"id": name, "passed": ok, "detail": detail})
    return results


def main() -> int:
    print(f"macos-sandbox probes | macOS {platform.mac_ver()[0]} | {platform.platform()}")
    print("-" * 108)
    results = run_all_probes()
    for r in results:
        status = "CONFIRMED" if r["passed"] else "NOT_REPRODUCED"
        print(f"[{status:14s}] {r['id']:44s} | {r['detail']}")
    print("-" * 108)
    passed_count = sum(1 for r in results if r["passed"])
    print(f"{passed_count}/{len(results)} confirmed")
    return 0 if passed_count == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
