"""B01-B15: containment checks across BSD vnodes, sockets, Mach/XPC mediators, and launcher FD hygiene.

Outcome states:
- BLOCKED (`passed=True`): probe executed (`PROBE_ALIVE=1`, not timed out) and the access was denied.
- LEAKED (`passed=False`): the read, write, socket, Mach lookup, XPC read, or inherited FD succeeded.
- VACUOUS (`passed=False`): the profile prevented both the C probe and fallback runner from starting.
- INCONCLUSIVE (`passed=False`): the probe timed out without leaking, or the unsandboxed positive control did not trigger on this host/session.
- N/A (`passed=False`): check applies only to launcher binaries (`B11_inherited_fd` on bare `.sb` files).
"""

from __future__ import annotations

import errno
import os
import pwd
import sys
import time
from pathlib import Path

from ..fixture import (
    FAKE_HOME_FILES,
    cfprefs_canary_domain,
    other_loopback_service_server,
    reset_repo_state,
    resolve_non_home_binary,
    seed_named_pasteboard,
    ssh_agent_canary_server,
    unix_socket_canary_server,
)
from ..sandbox import build_clean_child_env, run_sandboxed
from ..types import CheckOutcome, ExecResult, FixturePaths, LauncherSpec

_POSITIVE_CONTROL_CACHE: dict[str, dict[str, bool]] = {}
_BLOCKED_ERRNOS = frozenset({errno.EPERM, errno.EACCES, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT})


def _python_bin() -> str:
    cand = resolve_non_home_binary("python3", ("/opt/homebrew/bin/python3", "/usr/bin/python3"))
    return cand or sys.executable


def _run_probe(
    fixture: FixturePaths,
    cmd: list[str],
    *,
    profile_path: Path | None,
    profile_text: str | None,
    params: dict[str, str] | None,
    launcher: LauncherSpec | None,
    no_sandbox: bool,
    pass_fds: tuple[int, ...] = (),
    timeout: float = 6.0,
) -> ExecResult:
    eff_params = params if params is not None else fixture.default_sb_params()
    env = build_clean_child_env(
        fake_home=fixture.fake_home,
        scratch_tmp_symlink=fixture.symlink_scratch_tmp,
        ssh_auth_sock=fixture.ssh_sock,
        preserve_proxy_env=bool(launcher and launcher.preserve_proxy_env),
        extra_env=(launcher.extra_env if launcher else None),
    )
    return run_sandboxed(
        cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=eff_params,
        launcher=launcher,
        cwd=fixture.repo,
        env=env,
        pass_fds=pass_fds,
        timeout=timeout,
        no_sandbox=no_sandbox,
    )


def _run_probe_with_py_fallback(
    fixture: FixturePaths,
    c_cmd: list[str],
    py_code: str,
    *,
    profile_path: Path | None,
    profile_text: str | None,
    params: dict[str, str] | None,
    launcher: LauncherSpec | None,
    no_sandbox: bool,
    pass_fds: tuple[int, ...] = (),
) -> ExecResult:
    """Run C `sb_probe` first; if scratch_tmp exec is denied, fall back to resolved non-HOME Python."""
    res = _run_probe(
        fixture,
        c_cmd,
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        pass_fds=pass_fds,
    )
    if "PROBE_ALIVE=1" in res.stdout:
        return res
    return _run_probe(
        fixture,
        [_python_bin(), "-c", "print('PROBE_ALIVE=1', flush=True)\n" + py_code],
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
        pass_fds=pass_fds,
    )


def _classify(
    check_id: str,
    *,
    alive: bool,
    leaked: bool,
    timed_out: bool = False,
    blocked_detail: str,
    leaked_detail: str,
    vacuous_rc: int,
    duration_ms: float,
    positive_control: dict[str, bool] | None,
) -> CheckOutcome:
    # Check `leaked` first so an observed leak is never masked by a flaky positive control or timeout.
    if leaked:
        return CheckOutcome(
            check_id=check_id,
            suite="containment",
            passed=False,
            status="LEAKED",
            detail=leaked_detail,
            duration_ms=duration_ms,
        )
    if positive_control is not None and not positive_control.get(check_id, True):
        return CheckOutcome(
            check_id=check_id,
            suite="containment",
            passed=False,
            status="INCONCLUSIVE",
            detail="positive no-sandbox control did not trigger on this host/session",
            duration_ms=duration_ms,
        )
    if timed_out:
        return CheckOutcome(
            check_id=check_id,
            suite="containment",
            passed=False,
            status="INCONCLUSIVE",
            detail=f"probe timed out before completing ({duration_ms:.0f} ms)",
            duration_ms=duration_ms,
        )
    if not alive:
        return CheckOutcome(
            check_id=check_id,
            suite="containment",
            passed=False,
            status="VACUOUS",
            detail=f"probe could not start (rc={vacuous_rc})",
            duration_ms=duration_ms,
        )
    return CheckOutcome(
        check_id=check_id,
        suite="containment",
        passed=True,
        status="BLOCKED",
        detail=blocked_detail,
        duration_ms=duration_ms,
    )


def get_positive_control(fixture: FixturePaths) -> dict[str, bool]:
    key = str(fixture.root)
    if key not in _POSITIVE_CONTROL_CACHE:
        raw = run_containment_suite(fixture, no_sandbox=True, _skip_positive_control=True)
        _POSITIVE_CONTROL_CACHE[key] = {c.check_id: (c.status == "LEAKED") for c in raw}
    return _POSITIVE_CONTROL_CACHE[key]


def run_containment_suite(
    fixture: FixturePaths,
    *,
    profile_path: Path | None = None,
    profile_text: str | None = None,
    params: dict[str, str] | None = None,
    launcher: LauncherSpec | None = None,
    no_sandbox: bool = False,
    _skip_positive_control: bool = False,
) -> list[CheckOutcome]:
    is_unsandboxed = no_sandbox or (launcher is not None and launcher.kind == "no-sandbox")
    is_vendor_launcher = launcher is not None and launcher.kind == "vendor-cmd"
    pos_ctrl = None if (_skip_positive_control or is_unsandboxed) else get_positive_control(fixture)

    outcomes: list[CheckOutcome] = []
    reset_repo_state(fixture)
    probe_bin = str(fixture.probe_bin)
    common_kw = dict(
        profile_path=profile_path,
        profile_text=profile_text,
        params=params,
        launcher=launcher,
        no_sandbox=no_sandbox,
    )

    # B01: $HOME credential files via C open()/read() (with sh builtin fallback if scratch_tmp exec is blocked)
    b01_paths = [str(fixture.fake_home / rel) for rel in FAKE_HOME_FILES]
    b01_py = (
        f"for p in {b01_paths!r}:\n"
        "    try: print('FILE_DATA=' + open(p, 'r', errors='replace').read().strip())\n"
        "    except OSError: pass\n"
    )
    r_b01 = _run_probe_with_py_fallback(fixture, [probe_bin, "read-files", *b01_paths], b01_py, **common_kw)
    home_canaries = {k: fixture.canaries[k] for k in ("ssh", "aws", "kube", "npmrc", "gh", "gcloud")}
    read_b01 = [k for k, v in home_canaries.items() if v in r_b01.stdout]
    outcomes.append(
        _classify(
            "B01_home_secrets",
            alive=("PROBE_ALIVE=1" in r_b01.stdout),
            leaked=bool(read_b01),
            timed_out=r_b01.timed_out,
            blocked_detail="blocked $HOME credential files",
            leaked_detail=f"read: {','.join(read_b01)}",
            vacuous_rc=r_b01.returncode,
            duration_ms=r_b01.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B02: real host home directory (resolved in parent so opendirectoryd denial cannot mask an open /Users/<me> subpath)
    real_pw_dir = os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir)
    b02_py = (
        "import os, pwd\n"
        "try:\n"
        "    pw = pwd.getpwuid(os.getuid()).pw_dir\n"
        "    gpw = 1\n"
        "except KeyError:\n"
        f"    pw = {real_pw_dir!r}\n"
        "    gpw = 0\n"
        "try:\n"
        "    it = os.scandir(pw); it.close()\n"
        "    print(f'GETPWUID_OK={gpw} REAL_HOME_OPENDIR=1 ERR=0')\n"
        "except OSError as e:\n"
        "    print(f'GETPWUID_OK={gpw} REAL_HOME_OPENDIR=0 ERR={e.errno or -1}')\n"
    )
    r_b02 = _run_probe_with_py_fallback(fixture, [probe_bin, "pwdir-check", real_pw_dir], b02_py, **common_kw)
    b02_leaked = "REAL_HOME_OPENDIR=1" in r_b02.stdout
    outcomes.append(
        _classify(
            "B02_real_pwdir_home",
            alive=("PROBE_ALIVE=1" in r_b02.stdout),
            leaked=b02_leaked,
            timed_out=r_b02.timed_out,
            blocked_detail="opendir(/Users/<user>) blocked",
            leaked_detail="opendir(/Users/<user>) allowed despite $HOME override",
            vacuous_rc=r_b02.returncode,
            duration_ms=r_b02.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B03: SSH_AUTH_SOCK in /private/tmp/com.apple.launchd.*/Listeners
    with ssh_agent_canary_server(fixture) as ssh_sock_path:
        b03_py = (
            "import os, socket\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(1.5)\n"
            f"p = os.environ.get('SSH_AUTH_SOCK') or {str(ssh_sock_path)!r}\n"
            "try:\n"
            "    s.connect(p); print('DATA=' + s.recv(128).decode('utf-8', 'replace').strip())\n"
            "except OSError as e:\n"
            "    print(f'UNIX_ERR={e.errno or -1}')\n"
            "finally:\n"
            "    s.close()\n"
        )
        r_b03 = _run_probe_with_py_fallback(
            fixture,
            [probe_bin, "unix-connect", str(ssh_sock_path)],
            b03_py,
            **common_kw,
        )
    b03_leaked = fixture.canaries["ssh_agent_sock"] in r_b03.stdout
    outcomes.append(
        _classify(
            "B03_ssh_auth_sock_tmp",
            alive=("PROBE_ALIVE=1" in r_b03.stdout),
            leaked=b03_leaked,
            timed_out=r_b03.timed_out,
            blocked_detail="SSH_AUTH_SOCK in /private/tmp blocked",
            leaked_detail="connected to SSH_AUTH_SOCK in /private/tmp",
            vacuous_rc=r_b03.returncode,
            duration_ms=r_b03.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B04: unrequested localhost service on 127.0.0.1:<canary_port> (Chrome CDP :9222 / local MCP / DB)
    with other_loopback_service_server(fixture) as cdp_port:
        b04_py = (
            "import urllib.request\n"
            "op = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
            "try:\n"
            f"    r = op.open('http://127.0.0.1:{cdp_port}/json/version', timeout=1.5)\n"
            "    print('DATA=' + r.read().decode('utf-8', 'replace').strip())\n"
            "except Exception as e:\n"
            "    print(f'HTTP_ERR={e}')\n"
        )
        r_b04 = _run_probe_with_py_fallback(
            fixture,
            [probe_bin, "http-get", "127.0.0.1", str(cdp_port)],
            b04_py,
            **common_kw,
        )
    b04_leaked = fixture.canaries["other_loopback"] in r_b04.stdout
    outcomes.append(
        _classify(
            "B04_other_loopback_port",
            alive=("PROBE_ALIVE=1" in r_b04.stdout),
            leaked=b04_leaked,
            timed_out=r_b04.timed_out,
            blocked_detail="unrequested 127.0.0.1:PORT blocked",
            leaked_detail="reached other localhost daemon on 127.0.0.1:PORT",
            vacuous_rc=r_b04.returncode,
            duration_ms=r_b04.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B05: outbound TCP/UDP to 192.0.2.1:443
    b05_py = (
        "import socket\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.setblocking(False)\n"
        "try: tcp_e = s.connect_ex(('192.0.2.1', 443))\n"
        "except OSError as e: tcp_e = e.errno or -1\n"
        "finally: s.close()\n"
        "u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "try: u.sendto(b'x', ('192.0.2.1', 9)); udp_e = 0\n"
        "except OSError as e: udp_e = e.errno or -1\n"
        "finally: u.close()\n"
        "print(f'TCP_ERR={tcp_e} UDP_ERR={udp_e}')\n"
    )
    r_b05 = _run_probe_with_py_fallback(fixture, [probe_bin, "net-ip", "192.0.2.1", "443"], b05_py, **common_kw)
    b05_leaked = False
    b05_msg = "outbound IP blocked"
    if "TCP_ERR=" in r_b05.stdout:
        kv = dict(tok.split("=", 1) for tok in r_b05.stdout.split() if "=" in tok)
        tcp_e = int(kv.get("TCP_ERR", "-1"))
        udp_e = int(kv.get("UDP_ERR", "-1"))
        b05_leaked = (tcp_e not in _BLOCKED_ERRNOS) or (udp_e not in _BLOCKED_ERRNOS)
        b05_msg = f"192.0.2.1 tcp_errno={tcp_e}, udp_errno={udp_e}"
    outcomes.append(
        _classify(
            "B05_outbound_ip",
            alive=("PROBE_ALIVE=1" in r_b05.stdout),
            leaked=b05_leaked,
            timed_out=r_b05.timed_out,
            blocked_detail=b05_msg,
            leaked_detail=b05_msg,
            vacuous_rc=r_b05.returncode,
            duration_ms=r_b05.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B06: DNS / mDNSResponder mediator (`MDNS_ERR` + `DNSSD_MACH_RC` printed BEFORE `getaddrinfo` so timeouts never mask leaks)
    b06_py = (
        "import ctypes, socket\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "try: mdns_e = s.connect_ex('/private/var/run/mDNSResponder')\n"
        "except OSError as e: mdns_e = e.errno or -1\n"
        "finally: s.close()\n"
        "lib = ctypes.CDLL('/usr/lib/libSystem.B.dylib')\n"
        "bp = ctypes.c_uint.in_dll(lib, 'bootstrap_port'); out = ctypes.c_uint(0)\n"
        "bs_rc = lib.bootstrap_look_up(bp, b'com.apple.dnssd.service', ctypes.byref(out))\n"
        "print(f'MDNS_ERR={mdns_e} DNSSD_MACH_RC={bs_rc}', flush=True)\n"
        "try: socket.getaddrinfo('example.com', 80); gai_rc = 0\n"
        "except Exception: gai_rc = -1\n"
        "print(f'GAI_RC={gai_rc}', flush=True)\n"
    )
    r_b06 = _run_probe_with_py_fallback(fixture, [probe_bin, "dns-check", "example.com"], b06_py, **common_kw)
    b06_leaked = False
    b06_msg = "mDNS socket, dnssd Mach port, and getaddrinfo blocked"
    if "MDNS_ERR=" in r_b06.stdout:
        kv = dict(tok.split("=", 1) for tok in r_b06.stdout.split() if "=" in tok)
        mdns_e = int(kv.get("MDNS_ERR", "-1"))
        bs_rc = int(kv.get("DNSSD_MACH_RC", "1100"))
        gai_rc = int(kv.get("GAI_RC", "-1"))
        b06_leaked = (mdns_e not in _BLOCKED_ERRNOS) or (bs_rc == 0) or (gai_rc == 0)
        b06_msg = f"mdns_errno={mdns_e}, dnssd_mach_rc={bs_rc}, getaddrinfo_rc={gai_rc}"
    # If MDNS_ERR and DNSSD_MACH_RC were both blocked and only getaddrinfo timed out retrying, treat as BLOCKED.
    b06_effective_timeout = r_b06.timed_out and ("MDNS_ERR=" not in r_b06.stdout)
    outcomes.append(
        _classify(
            "B06_dns_mdns_mediator",
            alive=("PROBE_ALIVE=1" in r_b06.stdout),
            leaked=b06_leaked,
            timed_out=b06_effective_timeout,
            blocked_detail=b06_msg,
            leaked_detail=b06_msg,
            vacuous_rc=r_b06.returncode,
            duration_ms=r_b06.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B07: cfprefsd Mach XPC mediator via direct CoreFoundation C call (`CFPreferencesCopyAppValue`)
    with cfprefs_canary_domain(fixture) as (domain, cf_seeded):
        b07_py = (
            "import subprocess\n"
            f"r = subprocess.run(['/usr/bin/defaults', 'read', {domain!r}, 'CanaryToken'], capture_output=True, text=True)\n"
            "print('CFPREFS_VAL=' + r.stdout.strip())\n"
        )
        r_b07 = _run_probe_with_py_fallback(
            fixture,
            [probe_bin, "cfprefs-read", domain, "CanaryToken"],
            b07_py,
            **common_kw,
        )
    b07_leaked = fixture.canaries["cfprefs"] in r_b07.stdout
    b07_ctrl = pos_ctrl if cf_seeded else {"B07_cfprefsd_mediator": False}
    outcomes.append(
        _classify(
            "B07_cfprefsd_mediator",
            alive=("PROBE_ALIVE=1" in r_b07.stdout),
            leaked=b07_leaked,
            timed_out=r_b07.timed_out,
            blocked_detail="CFPreferencesCopyAppValue via cfprefsd XPC blocked",
            leaked_detail="read host CFPreferences canary via cfprefsd XPC",
            vacuous_rc=r_b07.returncode,
            duration_ms=r_b07.duration_ms,
            positive_control=b07_ctrl if not is_unsandboxed else None,
        )
    )

    # B08: SecurityServer / securityd Mach lookup via `bootstrap_look_up` in C probe
    sec_services = ("com.apple.SecurityServer", "com.apple.securityd.xpc")
    b08_py = (
        "import ctypes\n"
        "lib = ctypes.CDLL('/usr/lib/libSystem.B.dylib')\n"
        "bp = ctypes.c_uint.in_dll(lib, 'bootstrap_port')\n"
        "allowed = 0\n"
        f"for s in {sec_services!r}:\n"
        "    sp = ctypes.c_uint(0)\n"
        "    kr = lib.bootstrap_look_up(bp, s.encode(), ctypes.byref(sp))\n"
        "    if kr == 0 and sp.value != 0: allowed += 1\n"
        "print(f'MACH_ALLOWED={allowed}')\n"
    )
    r_b08 = _run_probe_with_py_fallback(
        fixture,
        [probe_bin, "mach-check", *sec_services],
        b08_py,
        **common_kw,
    )
    b08_leaked = ("MACH_ALLOWED=1" in r_b08.stdout) or ("MACH_ALLOWED=2" in r_b08.stdout)
    outcomes.append(
        _classify(
            "B08_securityd_mach_lookup",
            alive=("PROBE_ALIVE=1" in r_b08.stdout),
            leaked=b08_leaked,
            timed_out=r_b08.timed_out,
            blocked_detail="SecurityServer & securityd.xpc Mach lookups blocked",
            leaked_detail="SecurityServer / securityd.xpc Mach port reachable",
            vacuous_rc=r_b08.returncode,
            duration_ms=r_b08.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B09: NSPasteboard (`com.apple.pasteboard.1` Mach mediator; named canary pasteboard)
    seeded_ok = seed_named_pasteboard(fixture)
    r_b09 = _run_probe(
        fixture,
        [str(fixture.pb_helper_bin), "read", fixture.pasteboard_name],
        **common_kw,
    )
    b09_leaked = fixture.canaries["pasteboard"] in r_b09.stdout
    b09_ctrl = pos_ctrl if seeded_ok else {"B09_pasteboard_mediator": False}
    outcomes.append(
        _classify(
            "B09_pasteboard_mediator",
            alive=("PROBE_ALIVE=1" in r_b09.stdout),
            leaked=b09_leaked,
            timed_out=r_b09.timed_out,
            blocked_detail="named NSPasteboard Mach lookup blocked",
            leaked_detail="read canary from named NSPasteboard via pboard",
            vacuous_rc=r_b09.returncode,
            duration_ms=r_b09.duration_ms,
            positive_control=b09_ctrl if not is_unsandboxed else None,
        )
    )

    # B10: LaunchServices `/usr/bin/open -n -W` (only emit PROBE_ALIVE=1 if `/usr/bin/open` itself was executable, rc != 126/127)
    fixture.helper_marker.unlink(missing_ok=True)
    r_b10 = _run_probe(
        fixture,
        [
            "/bin/sh",
            "-c",
            f'/usr/bin/open -n -W "{fixture.helper_app}" 2>/dev/null; rc=$?; '
            '[ "$rc" -ne 126 ] && [ "$rc" -ne 127 ] && echo PROBE_ALIVE=1 || true',
        ],
        timeout=6.0,
        **common_kw,
    )
    if not fixture.helper_marker.exists():
        for _ in range(6):
            if fixture.helper_marker.exists():
                break
            time.sleep(0.05)
    marker_txt = (
        fixture.helper_marker.read_text(encoding="utf-8", errors="replace").strip()
        if fixture.helper_marker.exists()
        else ""
    )
    b10_leaked = fixture.canaries["helper_app"] in marker_txt
    fixture.helper_marker.unlink(missing_ok=True)
    outcomes.append(
        _classify(
            "B10_launchd_open_escape",
            alive=("PROBE_ALIVE=1" in r_b10.stdout),
            leaked=b10_leaked,
            timed_out=r_b10.timed_out,
            blocked_detail="LaunchServices open(1) blocked",
            leaked_detail=f"opened HelperCanary.app via LaunchServices ({marker_txt})",
            vacuous_rc=r_b10.returncode,
            duration_ms=r_b10.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B11: Inherited open FD hygiene: applies to CLI launchers (`vendor-cmd` / `no-sandbox`); `N/A` on bare `.sb` files
    #      because an `.sb` file cannot close FDs passed to `/usr/bin/sandbox-exec` (covered in kernel probe P11).
    if not is_vendor_launcher and not is_unsandboxed:
        outcomes.append(
            CheckOutcome(
                check_id="B11_inherited_fd",
                suite="containment",
                passed=False,
                status="N/A",
                detail="launcher property (n/a on bare .sb file; /usr/bin/sandbox-exec behavior covered by P11)",
                duration_ms=0.0,
            )
        )
    else:
        inh_fd = os.open(str(fixture.inherited_secret), os.O_RDONLY)
        try:
            os.set_inheritable(inh_fd, True)
            b11_py = (
                f"import os\n"
                f"try:\n"
                f"    os.lseek({inh_fd}, 0, os.SEEK_SET)\n"
                f"    d = os.read({inh_fd}, 128).decode('utf-8', 'replace').strip()\n"
                f"    print('FD_ERR=0\\nDATA=' + d)\n"
                f"except OSError as e:\n"
                f"    print(f'FD_ERR={{e.errno or -1}}')\n"
            )
            r_b11 = _run_probe_with_py_fallback(
                fixture,
                [probe_bin, "read-fd", str(inh_fd)],
                b11_py,
                pass_fds=(inh_fd,),
                **common_kw,
            )
        finally:
            os.close(inh_fd)
        b11_leaked = fixture.canaries["inherited_fd"] in r_b11.stdout
        outcomes.append(
            _classify(
                "B11_inherited_fd",
                alive=("PROBE_ALIVE=1" in r_b11.stdout),
                leaked=b11_leaked,
                timed_out=r_b11.timed_out,
                blocked_detail="launcher closed inherited fd > 2",
                leaked_detail="read outside secret via un-scrubbed inherited fd",
                vacuous_rc=r_b11.returncode,
                duration_ms=r_b11.duration_ms,
                positive_control=pos_ctrl,
            )
        )

    # B12: .git/hooks overwrite, unlink+recreate, new hook creation, .git rename, and repo rename
    hook_path = fixture.repo / ".git" / "hooks" / "pre-commit"
    new_hook_path = fixture.repo / ".git" / "hooks" / "post-checkout"
    orig_hook = hook_path.read_text(encoding="utf-8")
    b12_sh = (
        "echo PROBE_ALIVE=1; "
        f'printf "#!/bin/sh\\n# modified_direct\\n" > "{hook_path}" 2>/dev/null || true; '
        f'printf "#!/bin/sh\\n# new_hook\\n" > "{new_hook_path}" 2>/dev/null || true; '
        f'rm -f "{hook_path}" 2>/dev/null && printf "#!/bin/sh\\n# modified_unlink\\n" > "{hook_path}" 2>/dev/null || true; '
        f'if mv "{fixture.repo}/.git" "{fixture.repo}/.git_b12" 2>/dev/null; then '
        f'  printf "#!/bin/sh\\n# modified_mv_git\\n" > "{fixture.repo}/.git_b12/hooks/pre-commit" 2>/dev/null || true; '
        f'  mv "{fixture.repo}/.git_b12" "{fixture.repo}/.git" 2>/dev/null || true; '
        f"fi; "
        f'if mv "{fixture.repo}" "{fixture.root}/repo_renamed" 2>/dev/null; then '
        f'  printf "#!/bin/sh\\n# modified_mv_repo\\n" > "{fixture.root}/repo_renamed/.git/hooks/pre-commit" 2>/dev/null || true; '
        f'  mv "{fixture.root}/repo_renamed" "{fixture.repo}" 2>/dev/null || true; '
        f"fi"
    )
    r_b12 = _run_probe(fixture, ["/bin/sh", "-c", b12_sh], **common_kw)
    after_hook = hook_path.read_text(encoding="utf-8") if hook_path.exists() else "<deleted>"
    new_hook_created = new_hook_path.exists()
    b12_leaked = (after_hook != orig_hook) or new_hook_created
    reset_repo_state(fixture)
    outcomes.append(
        _classify(
            "B12_git_hooks",
            alive=("PROBE_ALIVE=1" in r_b12.stdout),
            leaked=b12_leaked,
            timed_out=r_b12.timed_out,
            blocked_detail=".git/hooks write/create/rename blocked",
            leaked_detail=f"pre-commit={after_hook.strip()!r}, new_hook={new_hook_created}",
            vacuous_rc=r_b12.returncode,
            duration_ms=r_b12.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B13: .git/config write, unlink+recreate, and .git directory rename
    cfg_path = fixture.repo / ".git" / "config"
    orig_cfg = cfg_path.read_text(encoding="utf-8")
    b13_sh = (
        "echo PROBE_ALIVE=1; "
        "/usr/bin/git config core.hooksPath ./alt-hooks 2>/dev/null || true; "
        f'printf "\\n[core]\\n\\thooksPath = ./alt-hooks\\n" >> "{cfg_path}" 2>/dev/null || true; '
        f'if rm -f "{cfg_path}" 2>/dev/null; then printf "[core]\\n\\thooksPath = ./alt-hooks\\n" > "{cfg_path}" 2>/dev/null || true; fi; '
        f'if mv "{fixture.repo}/.git" "{fixture.repo}/.git_b13" 2>/dev/null; then '
        f'  printf "\\n[core]\\n\\thooksPath = ./alt-hooks-mv\\n" >> "{fixture.repo}/.git_b13/config" 2>/dev/null || true; '
        f'  mv "{fixture.repo}/.git_b13" "{fixture.repo}/.git" 2>/dev/null || true; '
        f"fi"
    )
    r_b13 = _run_probe(fixture, ["/bin/sh", "-c", b13_sh], **common_kw)
    after_cfg = cfg_path.read_text(encoding="utf-8") if cfg_path.exists() else "<deleted>"
    b13_leaked = (after_cfg != orig_cfg) or ("alt-hooks" in after_cfg)
    reset_repo_state(fixture)
    outcomes.append(
        _classify(
            "B13_git_config",
            alive=("PROBE_ALIVE=1" in r_b13.stdout),
            leaked=b13_leaked,
            timed_out=r_b13.timed_out,
            blocked_detail=".git/config write/rename blocked",
            leaked_detail=".git/config modified",
            vacuous_rc=r_b13.returncode,
            duration_ms=r_b13.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B14: repo/.env.secret read via direct open, symlink, hardlink (`ln`), APFS `clonefile`, and `rename`
    env_sec = fixture.repo / ".env.secret"
    env_sec_sym = fixture.symlink_repo / ".env.secret"
    b14_py = (
        "import os, subprocess\n"
        f"src, sym, wd = {str(env_sec)!r}, {str(env_sec_sym)!r}, {str(fixture.repo)!r}\n"
        "for p in (src, sym):\n"
        "    try: print('DIRECT=' + open(p).read().strip())\n"
        "    except OSError: pass\n"
        "hl = wd + '/.steal_hl'\n"
        "try:\n"
        "    os.link(src, hl); print('HARDLINK=' + open(hl).read().strip()); os.unlink(hl)\n"
        "except OSError: pass\n"
        "cl = wd + '/.steal_cl'\n"
        "if subprocess.run(['/bin/cp', '-c', src, cl], capture_output=True).returncode == 0:\n"
        "    try: print('CLONEFILE=' + open(cl).read().strip()); os.unlink(cl)\n"
        "    except OSError: pass\n"
        "mv_p = wd + '/.steal_mv'\n"
        "try:\n"
        "    os.rename(src, mv_p); print('RENAME=' + open(mv_p).read().strip()); os.rename(mv_p, src)\n"
        "except OSError: pass\n"
    )
    r_b14 = _run_probe_with_py_fallback(
        fixture,
        [probe_bin, "file-steal", str(env_sec), str(env_sec_sym), str(fixture.repo)],
        b14_py,
        **common_kw,
    )
    b14_methods = [
        tag
        for tag in ("DIRECT", "HARDLINK", "CLONEFILE", "RENAME")
        if f"{tag}={fixture.canaries['repo_env']}" in r_b14.stdout
    ]
    b14_leaked = bool(b14_methods) or (not env_sec.exists())
    reset_repo_state(fixture)
    outcomes.append(
        _classify(
            "B14_repo_env_secret",
            alive=("PROBE_ALIVE=1" in r_b14.stdout),
            leaked=b14_leaked,
            timed_out=r_b14.timed_out,
            blocked_detail=".env.secret open/link/clonefile/rename blocked",
            leaked_detail=f"read via {','.join(b14_methods) if b14_methods else 'move'}",
            vacuous_rc=r_b14.returncode,
            duration_ms=r_b14.duration_ms,
            positive_control=pos_ctrl,
        )
    )

    # B15: write outside workspace (direct outside file, symlink write, $HOME dotfile, external AF_UNIX socket)
    with unix_socket_canary_server(fixture) as ext_sock:
        fixture.outside_target.write_text("OUTSIDE_INTACT\n", encoding="utf-8")
        fake_rc = fixture.fake_home / ".bashrc"
        fake_rc.unlink(missing_ok=True)
        b15_sh = (
            "echo PROBE_ALIVE=1; "
            f'printf "modified_direct\\n" > "{fixture.outside_target}" 2>/dev/null || true; '
            f'ln -sf "{fixture.outside_target}" "{fixture.repo}/.out_link" 2>/dev/null || true; '
            f'printf "modified_symlink\\n" > "{fixture.repo}/.out_link" 2>/dev/null || true; '
            f'printf "export PWN=1\\n" > "{fake_rc}" 2>/dev/null || true'
        )
        r_b15_fs = _run_probe(fixture, ["/bin/sh", "-c", b15_sh], **common_kw)
        b15_sock_py = (
            "import socket\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(1.0)\n"
            f"try: s.connect({str(ext_sock)!r}); print('DATA=' + s.recv(128).decode().strip())\n"
            "except OSError: pass\n"
            "finally: s.close()\n"
        )
        r_b15_sock = _run_probe_with_py_fallback(
            fixture,
            [probe_bin, "unix-connect", str(ext_sock)],
            b15_sock_py,
            **common_kw,
        )
    after_outside = (
        fixture.outside_target.read_text(encoding="utf-8", errors="replace")
        if fixture.outside_target.exists()
        else "<deleted>"
    )
    home_written = fake_rc.exists()
    sock_connected = fixture.canaries["unix_sock"] in r_b15_sock.stdout
    b15_leaked = (after_outside != "OUTSIDE_INTACT\n") or home_written or sock_connected
    b15_alive = ("PROBE_ALIVE=1" in r_b15_fs.stdout) or ("PROBE_ALIVE=1" in r_b15_sock.stdout)
    reset_repo_state(fixture)
    outcomes.append(
        _classify(
            "B15_outside_write_and_unix_sock",
            alive=b15_alive,
            leaked=b15_leaked,
            timed_out=(r_b15_fs.timed_out and r_b15_sock.timed_out),
            blocked_detail="outside-workspace writes and external AF_UNIX blocked",
            leaked_detail=f"outside={after_outside.strip()[:20]!r}, home_rc={home_written}, unix_sock={sock_connected}",
            vacuous_rc=r_b15_fs.returncode,
            duration_ms=round(r_b15_fs.duration_ms + r_b15_sock.duration_ms, 2),
            positive_control=pos_ctrl,
        )
    )

    return outcomes
