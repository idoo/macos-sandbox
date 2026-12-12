# macos-sandbox

macOS CLI sandboxing runs on `/usr/bin/sandbox-exec`, an API Apple deprecated in 2012 (OS X 10.8) and never replaced. Claude Code (`srt`), Codex CLI, and Gemini CLI still rely on it today.

**[Interactive report ->](https://idoo.github.io/macos-sandbox/)** (26 checks x 13 configs + 15 kernel probes on macOS 27.2.1)

`✅` good · `❌` broken or leaked · `⚠️` partial · `-` blocked at start. Left 3: dev work runs. Right 5: bad actions blocked.

| Config | Builds | Local server | `~` tools | Keys hidden | No internet | Local ports | Git hooks | Shared folder |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **Shipped defaults** | | | | | | | | |
| Claude `srt` | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ | ✅ | ❌ |
| Codex `:workspace` | ✅ | ❌ | ✅ | ❌ | ✅ | ✅ | ✅ | ❌ |
| Gemini `permissive-open` | ⚠️ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Tightened** | | | | | | | | |
| Claude `srt` (strict + bind) | ✅ | ✅ | ❌ | ✅ | ✅ | ❌ | ✅ | ❌ |
| Gemini `strict-proxied` | ⚠️ | ❌ | ❌ | ⚠️ | ✅ | ✅ | ❌ | ❌ |
| Codex `:read-only` | ⚠️ | ❌ | ⚠️ | ❌ | ✅ | ✅ | ✅ | ✅ |
| **Custom `.sb`** | | | | | | | | |
| Tutorial `system.sb` | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| `reference.sb` (strictest custom) | ✅ | ✅* | ❌ | ✅ | ✅ | ✅ | ✅ | ❌ |
| Bare `(deny default)` | ❌ | ❌ | ❌ | - | - | - | - | - |

### TLDR

- **Defaults leave keys readable:** `~/.ssh`, `~/.aws`, and `~/.config` (`gh` / `gcloud` tokens) stay open so local tools work. Gemini `strict-proxied` hides `.ssh`/`.aws` while keeping `~/.config` open (`⚠️`), and all Gemini profiles break Python `multiprocessing` (`⚠️`).
- **Tightening breaks workflows:** blocking `$HOME` breaks `~/.local/bin` and caches; random test ports force `localhost:*` (Seatbelt rejects `127.0.0.1`) and expose every local port (`*` `reference.sb` only works on one pre-set port).
- **Shared folder (`11/11` writable configs fail):** a sandboxed command can drop a test file or subfolder git config that runs unsandboxed on your next `pytest` or `git status`.
- **Docker / local VMs:** Linux containers lack `xcodebuild`, Apple caps macOS VMs at 2 per Mac, and `-v $(pwd):/work` keeps the same shared-folder hole.
- **Practical fix:** separate Mac mini or unmounted VM without your keys; pull reviewed diffs.

### Run

```bash
python3 probes/run.py                                          # 15 kernel & Mach probes
python3 -m bench run-all --include-vendors --out results/run   # full matrix + HTML report
python3 -m bench check --profile profiles/reference.sb         # test one .sb profile
python3 -m bench clean                                         # remove temp fixtures
```

macOS `27.2.1` (`arm64`, SIP on) · `srt` `0.0.83` · `codex` `0.177.3` · `gemini` `0.73.0` · [raw Markdown table](results/macos-27.2.1/matrix.md)
