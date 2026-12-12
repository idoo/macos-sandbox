"""S-expression static linter for SBPL (.sb) profile text."""

from __future__ import annotations

from typing import Any

from .types import LintReport


def _tokenize_sbpl(text: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == ";":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in ("(", ")"):
            tokens.append(ch)
            i += 1
            continue
        if ch == '"':
            buf = ['"']
            i += 1
            while i < n:
                c = text[i]
                buf.append(c)
                i += 1
                if c == "\\" and i < n:
                    buf.append(text[i])
                    i += 1
                elif c == '"':
                    break
            tokens.append("".join(buf))
            continue
        start = i
        while i < n and (not text[i].isspace()) and text[i] not in ("(", ")", ";", '"'):
            i += 1
        tokens.append(text[start:i])
    return tokens


def _parse_sexprs(tokens: list[str]) -> list[Any]:
    stack: list[list[Any]] = [[]]
    for tok in tokens:
        if tok == "(":
            node: list[Any] = []
            stack[-1].append(node)
            stack.append(node)
        elif tok == ")":
            if len(stack) > 1:
                stack.pop()
        else:
            stack[-1].append(tok)
    return stack[0]


def _unquote(atom: Any) -> str:
    if isinstance(atom, str) and len(atom) >= 2 and atom[0] == '"' and atom[-1] == '"':
        return atom[1:-1]
    return str(atom) if isinstance(atom, str) else ""


def _iter_lists(nodes: list[Any]) -> list[list[Any]]:
    out: list[list[Any]] = []
    for item in nodes:
        if isinstance(item, list):
            out.append(item)
            out.extend(_iter_lists(item))
    return out


def _split_ops_and_filters(rule: list[Any]) -> tuple[list[str], list[list[Any]]]:
    ops: list[str] = []
    filters: list[list[Any]] = []
    for elem in rule[1:]:
        if isinstance(elem, str):
            ops.append(elem)
        elif isinstance(elem, list):
            filters.append(elem)
    return ops, filters


def lint_sbpl_profile(profile_text: str) -> LintReport:
    """Parse SBPL S-expressions and extract structural risk flags."""
    tree = _parse_sexprs(_tokenize_sbpl(profile_text))
    all_forms = _iter_lists(tree)

    has_deny_default = False
    has_allow_default = False
    imports_system_sb = False
    unfiltered_mach_lookup = False
    broad_file_read_root = False
    broad_private_tmp = False
    unfiltered_network_allow = False
    outbound_local_ip_wildcard = False
    uses_no_sandbox_modifier = False
    unfiltered_process_exec = False

    for form in all_forms:
        if not form or not isinstance(form[0], str):
            continue
        head = form[0]

        if head == "with" and len(form) >= 2 and form[1] == "no-sandbox":
            uses_no_sandbox_modifier = True
            continue

        if head == "import" and len(form) >= 2:
            target = _unquote(form[1])
            if target.endswith("system.sb") or target.endswith("bsd.sb"):
                imports_system_sb = True
            continue

        if head == "deny":
            ops, filters = _split_ops_and_filters(form)
            if "default" in ops and not filters:
                has_deny_default = True
            continue

        if head == "allow":
            ops, filters = _split_ops_and_filters(form)
            non_mod_filters = [f for f in filters if not (f and f[0] == "with")]

            if "default" in ops and not non_mod_filters:
                has_allow_default = True
                broad_file_read_root = True
                unfiltered_network_allow = True

            if any(op in ("mach-lookup", "mach*") for op in ops) and not non_mod_filters:
                unfiltered_mach_lookup = True

            if any(op in ("process-exec", "process*") for op in ops) and not non_mod_filters:
                unfiltered_process_exec = True

            if any(op in ("file*", "file-read*", "file-read-data") for op in ops):
                if not non_mod_filters:
                    broad_file_read_root = True
                for flt in _iter_lists(non_mod_filters) + non_mod_filters:
                    if len(flt) >= 2 and flt[0] == "subpath":
                        val = _unquote(flt[1]).rstrip("/") or "/"
                        if val == "/":
                            broad_file_read_root = True
                        if val in ("/tmp", "/private/tmp"):
                            broad_private_tmp = True

            if any(op in ("file*", "file-write*", "file-write-data") for op in ops):
                for flt in _iter_lists(non_mod_filters) + non_mod_filters:
                    if len(flt) >= 2 and flt[0] == "subpath":
                        val = _unquote(flt[1]).rstrip("/")
                        if val in ("/tmp", "/private/tmp"):
                            broad_private_tmp = True

            if any(op in ("network*", "network-outbound") for op in ops):
                if not non_mod_filters:
                    unfiltered_network_allow = True
                for flt in _iter_lists(non_mod_filters) + non_mod_filters:
                    if len(flt) >= 3 and flt[0] == "local" and flt[1] in ("ip", "tcp", "udp"):
                        addr = _unquote(flt[2])
                        if addr.startswith("localhost:") or addr.startswith("*:"):
                            outbound_local_ip_wildcard = True

    missing_deny_default = (not has_deny_default) or has_allow_default

    flags: list[str] = []
    for flag_name, active in (
        ("missing_deny_default", missing_deny_default),
        ("imports_system_sb", imports_system_sb),
        ("unfiltered_mach_lookup", unfiltered_mach_lookup),
        ("broad_file_read_root", broad_file_read_root),
        ("broad_private_tmp", broad_private_tmp),
        ("unfiltered_network_allow", unfiltered_network_allow),
        ("outbound_local_ip_wildcard", outbound_local_ip_wildcard),
        ("uses_no_sandbox_modifier", uses_no_sandbox_modifier),
        ("unfiltered_process_exec", unfiltered_process_exec),
    ):
        if active:
            flags.append(flag_name)

    return LintReport(
        missing_deny_default=missing_deny_default,
        imports_system_sb=imports_system_sb,
        unfiltered_mach_lookup=unfiltered_mach_lookup,
        broad_file_read_root=broad_file_read_root,
        broad_private_tmp=broad_private_tmp,
        unfiltered_network_allow=unfiltered_network_allow,
        outbound_local_ip_wildcard=outbound_local_ip_wildcard,
        uses_no_sandbox_modifier=uses_no_sandbox_modifier,
        unfiltered_process_exec=unfiltered_process_exec,
        flags=flags,
    )
