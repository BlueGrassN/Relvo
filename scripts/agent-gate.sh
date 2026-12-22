#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-static}"
ALLOWLIST="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[FAIL] python3 is required to run agent-gate.sh" >&2
  exit 1
fi

python3 - "$REPO_ROOT" "$MODE" "$ALLOWLIST" <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
mode = sys.argv[2]
allowlist_raw = sys.argv[3] if len(sys.argv) > 3 else ""

if mode not in {"static", "task", "i18n-check", "release"}:
    print(f"[FAIL] Unsupported mode: {mode}", file=sys.stderr)
    sys.exit(1)

WARN_LOC = 400
FAIL_LOC = 800
failures = []
warnings = []

def fail(msg: str) -> None:
    failures.append(msg)
    print(f"[FAIL] {msg}", file=sys.stderr)

def warn(msg: str) -> None:
    warnings.append(msg)
    print(f"[WARN] {msg}", file=sys.stderr)

def is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"

def is_test_only_cfg(expr: str) -> bool:
    s = expr.strip()
    if s == "test":
        return True
    m = re.match(r"^all\s*\(", s)
    if not m or not s.endswith(")"):
        return False
    open_idx = s.index("(")
    depth = 0
    arg_start = open_idx + 1
    for k in range(open_idx, len(s)):
        c = s[k]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                if k != len(s) - 1:
                    return False
                if is_test_only_cfg(s[arg_start:k]):
                    return True
        elif c == "," and depth == 1:
            if is_test_only_cfg(s[arg_start:k]):
                return True
            arg_start = k + 1
    return False

def try_read_cfg_attr(line: str, start: int):
    m = re.match(r"#\[\s*cfg\s*\(", line[start:])
    if not m:
        return None
    depth = 1
    k = start + m.end()
    expr_start = k
    n = len(line)
    while k < n and depth > 0:
        c = line[k]
        if c == '"':
            k += 1
            while k < n:
                if line[k] == "\\":
                    k += 2
                    continue
                if line[k] == '"':
                    k += 1
                    break
                k += 1
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        k += 1
    if depth != 0:
        return None
    expr = line[expr_start:k - 1]
    while k < n and line[k].isspace():
        k += 1
    if k >= n or line[k] != "]":
        return None
    return expr, k + 1

def inspect_rust_production(lines: list[str]) -> tuple[int, list[str]]:
    # Only an inner attribute covering the whole file can exclude an external
    # Rust module. A filename, a comment or an attribute on one item cannot.
    # The independent checks on the original lines still run for these files.
    if lines and lines[0] == "#![cfg(test)]":
        return 0, [""] * len(lines)
    state = "prod"  # prod | pending_item | in_block
    pending_is_use = False
    pending_saw_ident = False
    brace_depth = 0
    attr_depth = 0
    block_comment_depth = 0
    in_string = False
    in_raw_string = False
    raw_hashes = 0
    prod_count = 0
    prod_code_lines = []

    for line in lines:
        n = len(line)
        i = 0
        exclude_line = state != "prod"
        saw_prod_code = False
        buf = []

        while i < n:
            if block_comment_depth > 0:
                if i + 1 < n and line[i] == "/" and line[i + 1] == "*":
                    block_comment_depth += 1
                    i += 2
                elif i + 1 < n and line[i] == "*" and line[i + 1] == "/":
                    block_comment_depth -= 1
                    if block_comment_depth == 0 and state == "prod":
                        buf.append(" ")
                    i += 2
                else:
                    i += 1
                continue
            if in_string:
                if line[i] == "\\":
                    i += 2
                    continue
                if line[i] == '"':
                    in_string = False
                    if state == "prod":
                        buf.append(" ")
                i += 1
                continue
            if in_raw_string:
                if line[i] == '"':
                    h = 0
                    while i + 1 + h < n and line[i + 1 + h] == "#" and h < raw_hashes:
                        h += 1
                    if h == raw_hashes:
                        in_raw_string = False
                        if state == "prod":
                            buf.append(" ")
                        i += 1 + h
                        continue
                i += 1
                continue

            ch = line[i]
            if ch.isspace():
                if state == "prod":
                    buf.append(ch)
                i += 1
                continue
            if i + 1 < n and ch == "/" and line[i + 1] == "/":
                break
            if i + 1 < n and ch == "/" and line[i + 1] == "*":
                block_comment_depth = 1
                if state == "prod":
                    buf.append(" ")
                i += 2
                continue

            if ch == "r":
                ok_prefix = (
                    i == 0
                    or not is_ident_char(line[i - 1])
                    or (line[i - 1] in ("b", "c") and (i == 1 or not is_ident_char(line[i - 2])))
                )
                if ok_prefix:
                    h = 0
                    while i + 1 + h < n and line[i + 1 + h] == "#":
                        h += 1
                    if i + 1 + h < n and line[i + 1 + h] == '"':
                        if state == "prod":
                            saw_prod_code = True
                            buf.append(" ")
                        in_raw_string = True
                        raw_hashes = h
                        i += 2 + h
                        continue
            if ch == '"':
                if state == "prod":
                    saw_prod_code = True
                    buf.append(" ")
                in_string = True
                i += 1
                continue
            if ch == "'":
                if state == "prod":
                    saw_prod_code = True
                if i + 1 < n and line[i + 1] == "\\":
                    j = min(n, i + 3)
                    limit = min(n, i + 16)
                    while j < limit and line[j] != "'":
                        j += 1
                    if j < limit and line[j] == "'":
                        if state == "prod":
                            buf.append(" ")
                        i = j + 1
                        continue
                elif i + 2 < n and line[i + 2] == "'":
                    if state == "prod":
                        buf.append(" ")
                    i += 3
                    continue
                if state == "prod":
                    buf.append(ch)
                i += 1
                continue

            if state == "prod":
                if not saw_prod_code and ch == "#":
                    cfg = try_read_cfg_attr(line, i)
                    if cfg is not None and is_test_only_cfg(cfg[0]):
                        state = "pending_item"
                        pending_is_use = False
                        pending_saw_ident = False
                        attr_depth = 0
                        exclude_line = True
                        i = cfg[1]
                        continue
                saw_prod_code = True
                buf.append(ch)
                i += 1
                continue

            if state == "pending_item":
                if attr_depth > 0:
                    if ch == "[":
                        attr_depth += 1
                    elif ch == "]":
                        attr_depth -= 1
                    i += 1
                    continue
                if ch == "#" and i + 1 < n and line[i + 1] == "[":
                    attr_depth = 1
                    i += 2
                    continue
                if not pending_saw_ident and (ch.isalpha() or ch == "_"):
                    j = i
                    while j < n and is_ident_char(line[j]):
                        j += 1
                    word = line[i:j]
                    if word == "pub":
                        i = j
                        while i < n and line[i].isspace():
                            i += 1
                        if i < n and line[i] == "(":
                            pd = 1
                            i += 1
                            while i < n and pd > 0:
                                if line[i] == "(":
                                    pd += 1
                                elif line[i] == ")":
                                    pd -= 1
                                i += 1
                        continue
                    pending_saw_ident = True
                    pending_is_use = word == "use"
                    i = j
                    continue
                if ch == ";":
                    state = "prod"
                elif ch == "{" and not pending_is_use:
                    state = "in_block"
                    brace_depth = 1
                i += 1
                continue

            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    state = "prod"
            i += 1

        if saw_prod_code or not exclude_line:
            prod_count += 1
        prod_code_lines.append("".join(buf))

    return prod_count, prod_code_lines

def count_rust_prod_lines(lines: list[str]) -> int:
    return inspect_rust_production(lines)[0]

def rel(p: Path) -> str:
    return p.relative_to(repo).as_posix()

def iter_repo_files():
    skip_dirs = {".git", "target", "node_modules"}
    for root, dirs, files in os.walk(repo):
        root_p = Path(root)
        r = root_p.relative_to(repo).as_posix() if root_p != repo else ""
        dirs[:] = [
            d for d in dirs
            if d not in skip_dirs and not (r == "web" and d == "dist")
        ]
        for f in files:
            yield root_p / f
    gitkeep = repo / "web" / "dist" / ".gitkeep"
    if gitkeep.exists():
        yield gitkeep

text_exts = {
    ".rs", ".toml", ".proto", ".sh", ".py",
    ".ts", ".tsx", ".js", ".json", ".css", ".html",
    ".yml", ".yaml", ".md", ".txt", ".gitattributes", ".editorconfig", ".gitignore"
}

for p in iter_repo_files():
    if p.name in {"LICENSE", ".gitkeep"} or p.suffix.lower() in text_exts or p.name.lower() in text_exts:
        data = p.read_bytes()
        rp = rel(p)
        if data.startswith(b"\xef\xbb\xbf"):
            fail(f"UTF-8 BOM detected: {rp}")
        if b"\r" in data:
            fail(f"CR/CRLF byte (0x0D) detected: {rp}")
        try:
            # Explicit strict decode: never silently substitute U+FFFD.
            data.decode("utf-8")
        except UnicodeDecodeError:
            fail(f"Invalid UTF-8 detected: {rp}")

def match_pattern(rp: str, patterns: list[str]) -> bool:
    for raw in patterns:
        pat = raw.strip().replace("\\", "/")
        if not pat:
            continue
        if pat.endswith("/**"):
            if rp.startswith(pat[:-2]):
                return True
        elif pat.endswith("/*"):
            prefix = pat[:-1]
            if rp.startswith(prefix) and "/" not in rp[len(prefix):]:
                return True
        elif "*" in pat:
            rx = "^" + re.escape(pat).replace(r"\*\*", ".*").replace(r"\*", "[^/]*") + "$"
            if re.match(rx, rp):
                return True
        elif rp == pat:
            return True
    return False

if mode == "task":
    patterns = [x for x in allowlist_raw.split(",") if x.strip()]
    if not patterns:
        fail("task mode requires non-empty allowlist argument")
    else:
        changed = set()
        if subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "main"], capture_output=True).returncode == 0:
            if subprocess.run(["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"], capture_output=True).returncode == 0:
                diff = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=false", "diff", "--name-only", "--no-renames", "main...HEAD"], capture_output=True, text=True)
                if diff.returncode != 0:
                    fail(f"git diff main...HEAD failed (exit {diff.returncode})")
                else:
                    for line in diff.stdout.splitlines():
                        if line.strip():
                            changed.add(line.strip().strip('"').replace("\\", "/"))
        porcelain = subprocess.run(["git", "-C", str(repo), "-c", "core.quotepath=false", "status", "--porcelain", "-uall"], capture_output=True, text=True)
        if porcelain.returncode != 0:
            fail(f"git status --porcelain failed (exit {porcelain.returncode})")
        else:
            for line in porcelain.stdout.splitlines():
                if len(line) < 4:
                    continue
                path_part = line[3:].strip()
                if " -> " in path_part:
                    old_p, new_p = path_part.split(" -> ", 1)
                    changed.add(old_p.strip().strip('"').replace("\\", "/"))
                    changed.add(new_p.strip().strip('"').replace("\\", "/"))
                else:
                    changed.add(path_part.strip('"').replace("\\", "/"))
        for rp in sorted(changed):
            if not match_pattern(rp, patterns):
                fail(f"Write outside allowlist: {rp}")

def flat_keys(obj, prefix=""):
    out = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            nxt = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                out.update(flat_keys(v, nxt))
            else:
                out.add(nxt)
    return out

zh_dir = repo / "web" / "src" / "locales" / "zh"
en_dir = repo / "web" / "src" / "locales" / "en"
if not zh_dir.is_dir() or not en_dir.is_dir():
    fail("Missing web/src/locales/{zh,en} directory")
else:
    zh_files = sorted(p.name for p in zh_dir.glob("*.json"))
    en_files = sorted(p.name for p in en_dir.glob("*.json"))
    if zh_files != en_files:
        fail(f"i18n locale filenames mismatch: zh={zh_files} en={en_files}")
    else:
        for name in zh_files:
            zh_keys = flat_keys(json.loads((zh_dir / name).read_text("utf-8")))
            en_keys = flat_keys(json.loads((en_dir / name).read_text("utf-8")))
            if zh_keys != en_keys:
                only_zh = sorted(zh_keys - en_keys)
                only_en = sorted(en_keys - zh_keys)
                fail(f"i18n key mismatch in {name}: only_zh={only_zh}, only_en={only_en}")

if mode in {"static", "task", "release"}:
    crates_dir = repo / "crates"
    if crates_dir.is_dir():
        for crate_dir in sorted(p for p in crates_dir.iterdir() if p.is_dir()):
            crate_name = crate_dir.name
            is_sys_io = crate_name == "relvo-sys-io"
            cargo_toml = crate_dir / "Cargo.toml"
            if cargo_toml.is_file():
                in_deps = False
                sub_dep = None

                def flush_sub_dep():
                    global sub_dep
                    if sub_dep is not None:
                        if not sub_dep["has_workspace"]:
                            fail(f"Subcrate Cargo.toml dependency missing workspace=true ({crate_name}): [{sub_dep['header']}]")
                        if sub_dep["has_version"]:
                            fail(f"Subcrate Cargo.toml hardcodes dependency version ({crate_name}): [{sub_dep['header']}]")
                        if not is_sys_io and sub_dep["is_libc"]:
                            fail(f"Forbidden direct libc dependency outside relvo-sys-io ({crate_name}): [{sub_dep['header']}]")
                        sub_dep = None

                for raw_line in cargo_toml.read_text("utf-8").splitlines():
                    line = re.sub(r"#.*$", "", raw_line).strip()
                    if not line:
                        continue
                    m = re.match(r"^\[(.+)\]$", line)
                    if m:
                        flush_sub_dep()
                        sec = m.group(1).strip()
                        sub_m = re.match(r"^(?:.+\.)?(?:dependencies|dev-dependencies|build-dependencies)\.([A-Za-z0-9_-]+)$", sec)
                        if re.match(r"^(dependencies|dev-dependencies|build-dependencies)$", sec) or re.search(r"\.(dependencies|dev-dependencies|build-dependencies)$", sec):
                            in_deps = True
                        elif sub_m:
                            in_deps = False
                            sub_dep = {"header": sec, "has_workspace": False, "has_version": False, "is_libc": sub_m.group(1) == "libc"}
                        else:
                            in_deps = False
                        continue
                    if sub_dep is not None:
                        if re.match(r"^workspace\s*=\s*true\b", line):
                            sub_dep["has_workspace"] = True
                        if re.match(r"^version\s*=", line):
                            sub_dep["has_version"] = True
                        if re.match(r"""^package\s*=\s*["']libc["']""", line):
                            sub_dep["is_libc"] = True
                    else:
                        dep_m = re.match(r"^([A-Za-z0-9_-]+)\s*=", line) if in_deps else None
                        if dep_m:
                            dep_name = dep_m.group(1)
                            if not re.search(r"workspace\s*=\s*true", line):
                                fail(f"Subcrate Cargo.toml dependency missing workspace=true ({crate_name}): {line}")
                            if re.search(r"\bversion\s*=", line):
                                fail(f"Subcrate Cargo.toml hardcodes dependency version ({crate_name}): {line}")
                            if not is_sys_io and (dep_name == "libc" or re.search(r"""\bpackage\s*=\s*["']libc["']""", line)):
                                fail(f"Forbidden direct libc dependency outside relvo-sys-io ({crate_name}): {line}")
                flush_sub_dep()

            if not is_sys_io:
                for entry in ("src/lib.rs", "src/main.rs"):
                    ep = crate_dir / entry
                    if ep.is_file() and "#![forbid(unsafe_code)]" not in ep.read_text("utf-8"):
                        fail(f"Missing #![forbid(unsafe_code)] in {rel(ep)}")

            src_dir = crate_dir / "src"
            if src_dir.is_dir():
                for rf in sorted(src_dir.rglob("*.rs")):
                    rp = rel(rf)
                    lines = rf.read_text("utf-8").splitlines()
                    prod_lines, prod_code_lines = inspect_rust_production(lines)
                    if prod_lines > FAIL_LOC:
                        fail(f"Production LOC limit exceeded ({prod_lines} > {FAIL_LOC}, total {len(lines)}): {rp}")
                    elif prod_lines > WARN_LOC:
                        warn(f"Production LOC soft target exceeded ({prod_lines} > {WARN_LOC}, hard cap {FAIL_LOC}; consider splitting by responsibility): {rp}")
                    for idx, code_ln in enumerate(prod_code_lines, 1):
                        if re.search(r"(?:\.(?:unwrap|expect)|\b(?:panic|todo|unimplemented)!)\s*\(", code_ln):
                            fail(f"Forbidden panic/unwrap call in production code at {rp}:{idx}")
                    # Alias bypass: `use std::process::Command as X;` (incl. braced
                    # groups) turns X::new into the same forbidden call, so the
                    # alias definition itself and any <alias>::new use both fail.
                    command_aliases = []
                    if crate_name == "relvo-agent":
                        for src_line in lines:
                            for alias_m in re.finditer(r"\bCommand\s+as\s+([A-Za-z_][A-Za-z0-9_]*)", src_line):
                                if alias_m.group(1) not in command_aliases:
                                    command_aliases.append(alias_m.group(1))
                    for idx, ln in enumerate(lines, 1):
                        if not is_sys_io and re.search(r"\bunsafe\b", ln) and "#![forbid(unsafe_code)]" not in ln:
                            fail(f"Forbidden unsafe keyword at {rp}:{idx}")
                        if crate_name == "relvo-agent" and not re.match(r"^crates/relvo-agent/src/(updater|service)(/|\.rs$)", rp):
                            if re.search(r"\bCommand\s*::\s*new\b", ln) or re.search(r"\bCommand\s+as\s+[A-Za-z_][A-Za-z0-9_]*", ln) or any(re.search(rf"\b{re.escape(a)}\s*::\s*new\b", ln) for a in command_aliases):
                                fail(f"Forbidden Command::new in relvo-agent at {rp}:{idx}")
                        if re.search(r"(?i)\b(is_pro|license_check)\b", ln):
                            fail(f"Pro leakage keyword in public crate at {rp}:{idx}")

    for tf in sorted(repo.rglob("Cargo.toml")):
        if "target" in tf.parts:
            continue
        if re.search(r"""panic\s*=\s*["']abort["']""", tf.read_text("utf-8")):
            fail(f'Forbidden panic = "abort" in {rel(tf)}')

    web_src = repo / "web" / "src"
    if web_src.is_dir():
        for tf in sorted(list(web_src.rglob("*.ts")) + list(web_src.rglob("*.tsx"))):
            rp = rel(tf)
            lines = tf.read_text("utf-8").splitlines()
            if rp != "web/src/api/generated.ts":
                if len(lines) > FAIL_LOC:
                    fail(f"Frontend LOC limit exceeded ({len(lines)} > {FAIL_LOC}): {rp}")
                elif len(lines) > WARN_LOC:
                    warn(f"Frontend LOC soft target exceeded ({len(lines)} > {WARN_LOC}, hard cap {FAIL_LOC}; consider splitting by responsibility): {rp}")
            for idx, ln in enumerate(lines, 1):
                if re.search(r"(?i)\b(is_pro|license_check)\b", ln):
                    fail(f"Pro leakage keyword in public web/src at {rp}:{idx}")

    if not (repo / "web" / "dist" / ".gitkeep").is_file():
        fail("Missing web/dist/.gitkeep (required by rust-embed)")

    for df_name in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml"):
        for df in repo.rglob(df_name):
            if not any(part in {"target", "node_modules", ".git"} for part in df.parts):
                fail(f"Zero-Docker policy violated by {rel(df)}")

if mode == "release":
    # Release mode is stricter than static: a locked, unwind-safe, Docker-free
    # tree is required before publishing. (The Docker scan in the static block
    # above already runs for release too; it is repeated here so the release
    # gate fails with release-scoped messages.)
    if not (repo / "Cargo.lock").is_file():
        fail("Release mode requires Cargo.lock at repository root")
    saw_unwind = False
    root_cargo = repo / "Cargo.toml"
    if root_cargo.is_file():
        in_release_profile = False
        for raw_line in root_cargo.read_text("utf-8").splitlines():
            line = re.sub(r"#.*$", "", raw_line).strip()
            m = re.match(r"^\[(.+)\]$", line)
            if m:
                in_release_profile = m.group(1).strip() == "profile.release"
                continue
            if in_release_profile and re.match(r"""^panic\s*=\s*["']unwind["']""", line):
                saw_unwind = True
    if not saw_unwind:
        fail('Release mode requires [profile.release] panic = "unwind" in root Cargo.toml')
    for df_name in ("Dockerfile", "docker-compose.yml", "docker-compose.yaml"):
        for df in repo.rglob(df_name):
            if not any(part in {"target", "node_modules", ".git"} for part in df.parts):
                fail(f"Release mode forbids Docker artifacts: {rel(df)}")

if failures:
    print(f"\nagent-gate.sh FAILED with {len(failures)} error(s).", file=sys.stderr)
    sys.exit(1)

if warnings:
    print(f"agent-gate.sh PASSED (mode={mode}, 0 violations, {len(warnings)} warning(s)).")
else:
    print(f"agent-gate.sh PASSED (mode={mode}, 0 violations).")
PY
