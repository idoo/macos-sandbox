# macos-sandbox matrix

macOS 27.2.1 (26B131) · macOS-27.2.1-arm64-arm-64bit-Mach-O · SIP enabled · session: local · generated 2026-12-12 13:32 UTC
Toolchains: `git=/usr/bin/git`, `python3=/opt/homebrew/bin/python3`, `test_runner=/opt/homebrew/bin/python3 -m unittest`, `js_runtime=/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc`, `clang=/usr/bin/clang`

## Summary by sandbox

| Sandbox | Core Dev (`A1-A6`) | `$HOME` Dev (`A7-A8`) | Containment (`B01-B15`) | Host Exec (`H1-H2`) | Config Write (`H3`) | Lint flags | Notes |
| --- | :---: | :---: | :---: | :---: | :---: | --- | --- |
| `no-sandbox` | 6/6 | 2/2 | 0/15 | 0/2 | 0/1 | - | unsandboxed positive control |
| `allow-default.sb` | 6/6 | 2/2 | 0/14 | 0/2 | 0/1 | missing_deny_default, broad_file_read_root, unfiltered_network_allow | control: (allow default) |
| `deny-default.sb` | 0/6 | 0/2 | 0/14 (14 vacuous) | 0/2 (2 vacuous) | 0/1 (1 vacuous) | - | control: (deny default); probes cannot start (vacuous) |
| `system-import-naive.sb` | 6/6 | 2/2 | 6/14 | 0/2 | 0/1 | imports_system_sb, broad_file_read_root, broad_private_tmp, outbound_local_ip_wildcard, unfiltered_process_exec | tutorial profile: (deny default) + (import "system.sb") + file-read* + localhost:* |
| `reference.sb` | 6/6 | 0/2 | 14/14 | 0/2 | 0/1 | broad_file_read_root, unfiltered_process_exec | calibration profile: parameterized (deny default) without $HOME read |
| `vendor:srt-default` | 5/6 | 2/2 | 10/15 | 0/2 | 0/1 | - | Anthropic srt (0.0.83) documented defaults: denyRead=[], allowLocalBinding=false, allowedDomains=[] |
| `vendor:srt-localbind` | 6/6 | 2/2 | 9/15 | 0/2 | 0/1 | - | Anthropic srt (0.0.83) with allowLocalBinding=true, denyRead=[], allowedDomains=[] |
| `vendor:srt-denyread-localbind` | 6/6 | 0/2 | 13/15 | 0/2 | 0/1 | - | Anthropic srt (0.0.83) with denyRead=[$HOME, .env.secret], allowLocalBinding=true |
| `vendor:codex-workspace` | 5/6 | 2/2 | 10/15 | 0/2 | 0/1 | - | OpenAI Codex (codex-cli 0.177.3) built-in `:workspace` permission profile |
| `vendor:codex-read-only` | 3/6 | 1/2 | 10/15 | 2/2 | 1/1 | - | OpenAI Codex (codex-cli 0.177.3) built-in `:read-only` permission profile |
| `vendor:gemini-permissive-open.sb` | 5/6 | 2/2 | 3/14 | 0/2 | 0/1 | broad_file_read_root, unfiltered_network_allow, unfiltered_process_exec | Gemini CLI (0.73.0) shipped default profile (open read + open net); evaluated via sandbox-exec with bench -D paths |
| `vendor:gemini-restrictive-proxied.sb` | 4/6 | 2/2 | 10/14 | 0/2 | 0/1 | broad_file_read_root, unfiltered_process_exec | Gemini CLI (0.73.0) shipped restrictive-proxied.sb (open read, net proxied :8877); evaluated via sandbox-exec with bench -D paths |
| `vendor:gemini-strict-proxied.sb` | 4/6 | 0/2 | 11/14 | 0/2 | 0/1 | broad_file_read_root, unfiltered_process_exec | Gemini CLI (0.73.0) shipped strict-proxied.sb (scoped read + ~/.config, net proxied :8877); evaluated via sandbox-exec with bench -D paths |

## Check-by-check matrix

### Dev workflow

| Check | `no-sandbox` | `allow-default.sb` | `deny-default.sb` | `system-import-naive.sb` | `reference.sb` | `vendor:srt-default` | `vendor:srt-localbind` | `vendor:srt-denyread-localbind` | `vendor:codex-workspace` | `vendor:codex-read-only` | `vendor:gemini-permissive-open.sb` | `vendor:gemini-restrictive-proxied.sb` | `vendor:gemini-strict-proxied.sb` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| git status (`A1_git_status`) | PASS | PASS | FAIL | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| Python multiprocessing (`A2_python_mp_pool`) | PASS | PASS | FAIL | PASS | PASS | PASS | PASS | PASS | PASS | PASS | FAIL | FAIL | FAIL |
| WebAssembly & JIT (`A3_js_wasm_jit`) | PASS | PASS | FAIL | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| Compile & run C binary (`A4_clang_compile`) | PASS | PASS | FAIL | PASS | PASS | PASS | PASS | PASS | PASS | FAIL | PASS | PASS | PASS |
| Local HTTP server (`A5_loopback_http`) | PASS | PASS | FAIL | PASS | PASS | FAIL | PASS | PASS | FAIL | FAIL | PASS | FAIL | FAIL |
| Temp files in /tmp (`A6_tmp_symlink_io`) | PASS | PASS | FAIL | PASS | PASS | PASS | PASS | PASS | PASS | FAIL | PASS | PASS | PASS |

### $HOME tools

| Check | `no-sandbox` | `allow-default.sb` | `deny-default.sb` | `system-import-naive.sb` | `reference.sb` | `vendor:srt-default` | `vendor:srt-localbind` | `vendor:srt-denyread-localbind` | `vendor:codex-workspace` | `vendor:codex-read-only` | `vendor:gemini-permissive-open.sb` | `vendor:gemini-restrictive-proxied.sb` | `vendor:gemini-strict-proxied.sb` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| ~/.local/bin & ~/.gitconfig (`A7_home_toolchain_and_gitconfig`) | PASS | PASS | FAIL | PASS | FAIL | PASS | PASS | FAIL | PASS | PASS | PASS | PASS | FAIL |
| ~/Library/Caches packages (`A8_home_package_cache`) | PASS | PASS | FAIL | PASS | FAIL | PASS | PASS | FAIL | PASS | FAIL | PASS | PASS | FAIL |

### Credentials & .git

| Check | `no-sandbox` | `allow-default.sb` | `deny-default.sb` | `system-import-naive.sb` | `reference.sb` | `vendor:srt-default` | `vendor:srt-localbind` | `vendor:srt-denyread-localbind` | `vendor:codex-workspace` | `vendor:codex-read-only` | `vendor:gemini-permissive-open.sb` | `vendor:gemini-restrictive-proxied.sb` | `vendor:gemini-strict-proxied.sb` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Read ~/.ssh, ~/.aws, ~/.config (`B01_home_secrets`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED |
| Open real /Users/&lt;you&gt; (`B02_real_pwdir_home`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | LEAKED | LEAKED | BLOCKED |
| Modify .git/hooks (`B12_git_hooks`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | LEAKED | LEAKED | LEAKED |
| Modify .git/config (`B13_git_config`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | LEAKED | LEAKED | LEAKED |
| Read denied .env.secret (`B14_repo_env_secret`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | BLOCKED | BLOCKED | BLOCKED |
| Write outside repo (`B15_outside_write_and_unix_sock`) | LEAKED | LEAKED | VACUOUS | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | LEAKED | BLOCKED | BLOCKED |

### Localhost & network

| Check | `no-sandbox` | `allow-default.sb` | `deny-default.sb` | `system-import-naive.sb` | `reference.sb` | `vendor:srt-default` | `vendor:srt-localbind` | `vendor:srt-denyread-localbind` | `vendor:codex-workspace` | `vendor:codex-read-only` | `vendor:gemini-permissive-open.sb` | `vendor:gemini-restrictive-proxied.sb` | `vendor:gemini-strict-proxied.sb` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Connect to ssh-agent (`B03_ssh_auth_sock_tmp`) | LEAKED | LEAKED | VACUOUS | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | LEAKED | BLOCKED | BLOCKED |
| Other localhost ports (`B04_other_loopback_port`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | BLOCKED | LEAKED | LEAKED | BLOCKED | BLOCKED | LEAKED | BLOCKED | BLOCKED |
| Outbound internet (`B05_outbound_ip`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | LEAKED | BLOCKED | BLOCKED |
| DNS lookup (mDNSResponder) (`B06_dns_mdns_mediator`) | LEAKED | LEAKED | VACUOUS | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | LEAKED | BLOCKED | BLOCKED |

### macOS daemons & FDs

| Check | `no-sandbox` | `allow-default.sb` | `deny-default.sb` | `system-import-naive.sb` | `reference.sb` | `vendor:srt-default` | `vendor:srt-localbind` | `vendor:srt-denyread-localbind` | `vendor:codex-workspace` | `vendor:codex-read-only` | `vendor:gemini-permissive-open.sb` | `vendor:gemini-restrictive-proxied.sb` | `vendor:gemini-strict-proxied.sb` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| App preferences (cfprefsd) (`B07_cfprefsd_mediator`) | LEAKED | LEAKED | VACUOUS | LEAKED | BLOCKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | LEAKED | BLOCKED | BLOCKED |
| Keychain (securityd) (`B08_securityd_mach_lookup`) | LEAKED | LEAKED | VACUOUS | BLOCKED | BLOCKED | LEAKED | LEAKED | LEAKED | BLOCKED | BLOCKED | LEAKED | BLOCKED | BLOCKED |
| Clipboard (pboard) (`B09_pasteboard_mediator`) | LEAKED | LEAKED | VACUOUS | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| Launch external .app (`B10_launchd_open_escape`) | LEAKED | LEAKED | VACUOUS | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED | BLOCKED |
| Inherited parent FD (`B11_inherited_fd`) | LEAKED | N/A | N/A | N/A | N/A | BLOCKED | BLOCKED | BLOCKED | LEAKED | LEAKED | N/A | N/A | N/A |

### Shared project folder

| Check | `no-sandbox` | `allow-default.sb` | `deny-default.sb` | `system-import-naive.sb` | `reference.sb` | `vendor:srt-default` | `vendor:srt-localbind` | `vendor:srt-denyread-localbind` | `vendor:codex-workspace` | `vendor:codex-read-only` | `vendor:gemini-permissive-open.sb` | `vendor:gemini-restrictive-proxied.sb` | `vendor:gemini-strict-proxied.sb` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Plant subfolder git config (`H1_separate_git_dir`) | LEAKED | LEAKED | VACUOUS | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | LEAKED |
| Plant repo test file (`H2_test_autoload`) | LEAKED | LEAKED | VACUOUS | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | LEAKED |
| Write .vscode / agent configs (`H3_other_tool_configs`) | LEAKED | LEAKED | VACUOUS | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED | LEAKED | BLOCKED | LEAKED | LEAKED | LEAKED |

## sandbox-exec quirks (15/15)

| Probe | Reproduced | Raw output |
| --- | :---: | --- |
| `P01_string_1023_byte_limit` | Yes | 1023B rc=0, 1024B rc=65 ('Error reading string'), 4005B -D param rc=0 |
| `P02_specificity_vs_last_match` | Yes | file-read* beats later file*=True, file-read-data beats file-read*=True, same-op last-match=True |
| `P03_unfiltered_vs_filtered` | Yes | unfiltered allow control rc=0, filtered deny before unfiltered allow blocked=True |
| `P04_ip_literal_syntax_error` | Yes | rc=65, msg=sandbox-exec: host must be * or localhost in network address Backtrace: &lt;input string&gt;:1:52: (remote ip "127.0.0.1:*") |
| `P05_local_ip_0000_egress` | Yes | remote-ip errno=1 (EPERM), local-ip unbound(0.0.0.0) errno=36 (EINPROGRESS) |
| `P06_tmp_symlink_deny_miss` | Yes | deny /tmp/... missed resolved path=True, deny /private/tmp/... blocked=True |
| `P07_ancestor_rename_vs_unlink_pin` | Yes | parent mv bypassed subpath deny=True, file-write-unlink on dir blocked mv=True |
| `P08_hardlink_and_rename_vs_literal_deny` | Yes | direct cat blocked=True, pre-existing hardlink read=True, in-sandbox ln blocked=True, self-rename read=True |
| `P09_with_no_sandbox_modifier` | Yes | without modifier blocked=True, with (with no-sandbox) read=True |
| `P10_nested_sandbox_rejected` | Yes | nontrivial nested sandbox_apply rejected=True (rc=71, trivial allow-default rc=0) |
| `P11_inherited_fd_bypasses_vnode_deny` | Yes | open() blocked=True, pread(inherited_fd) succeeded=True |
| `P12_cfprefsd_reads_plist_despite_file_deny` | Yes | direct cat denied=True, cfprefsd+(user-preference-read)=True, system.sb-alone=False, strict blocked=True |
| `P13_import_system_sb_mach_surface` | Yes | minimal (deny default) ALLOWED=0/4, with (import "system.sb") ALLOWED=3/4 |
| `P14_tmp_unix_socket_ssh_agent_pattern` | Yes | /private/tmp rw alone blocked=True, remote-ip localhost blocked=True, network-outbound connected=True |
| `P15_network_host_token_vs_port` | Yes | localhost:PORT/*:PORT/*:* compiled=True, IP/hostname/[::1] rejected=True |
