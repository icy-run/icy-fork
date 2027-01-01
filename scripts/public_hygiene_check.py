#!/usr/bin/env python3
"""Public-safe repository hygiene, secret-backed denylist, and doc-code truth gate.

Intentionally contains ZERO hardcoded private repository names, internal codenames,
hostnames, personal handles, or evaluation filenames.

Implements:
- Gate 1: Lightweight secret/credential pattern scan (supplementing gitleaks).
- Gate 2 (pattern-agnostic): Secret-backed line-delimited denylist via `--denylist-env`
  (never prints matched denylist patterns).
- Gate 4: Calibrated personal filesystem paths, public IPv4 literals, private doc URLs,
  and non-RFC2606 email addresses.
- Gate 5: Cargo.toml / CHANGELOG.md / SECURITY.md version parity and repo-relative
  documentation path existence checks.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable, Sequence

# Directories skipped during recursive tree walks.
SKIP_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".turbo",
        ".venv",
        "__pycache__",
        "graphify-out",
        "fuzz",
    }
)

# Binary / non-text extensions skipped during content scanning.
BINARY_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".tar",
        ".gz",
        ".xz",
        ".wasm",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp4",
        ".mov",
    }
)

# Gate 1: Lightweight high-signal secret patterns (never print matched values).
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key-pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ),
    ("github-pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9]{10,}-[0-9]{10,}-[A-Za-z0-9]{20,}\b")),
    ("stripe-live-key", re.compile(r"\b(?:sk|pk)_live_[0-9A-Za-z]{20,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai-proj-key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,}\b")),
)
SYNTHETIC_TEST_TOKEN_RE = re.compile(
    r"(?:abcdefghijklmnopqrstuvwxyz|0123456789|sk-test-|EXAMPLE|placeholder|test-secret)",
    re.IGNORECASE,
)

# Gate 4: Calibrated personal path, IPv4, private URL, and non-RFC2606 email rules.
WIN_USER_PATH_RE = re.compile(
    r"C:\\Users\\(?!(?:alice|bob|dev|u|a|user|you|me|ubuntu|runner)\b)[A-Za-z0-9._-]+",
    re.IGNORECASE,
)
UNIX_USER_PATH_RE = re.compile(
    r"/(?:Users|home)/(?!(?:alice|bob|dev|u|a|user|you|me|ubuntu|runner)\b)[a-z0-9._-]+/",
    re.IGNORECASE,
)
PRIVATE_URL_RE = re.compile(
    r"https://(?:(?:drive|docs)\.google\.com/|claude\.ai/artifact/)",
    re.IGNORECASE,
)
SVG_D_ATTR_RE = re.compile(r'\bd=["\'][^"\']*["\']')
SVG_JS_PATH_RE = re.compile(r'(?:d[:=]\s*|=\s*)["\']M[0-9\s.,A-Za-z-]+["\']')
IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
URL_USERINFO_RE = re.compile(r'[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"\'<>]*@[^\s"\'<>]*')
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+(?:'[A-Za-z0-9._%+-]+)*)@((?:(?:[^\W_]|-)+\.)+[^\W\d_]{2,})(?!(?:[^\W_]|-)|\.(?:[^\W_]))"
)

ALLOWED_IPV4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
ALLOWED_DOC_IPV4S = frozenset({"93.184.216.34", "8.8.8.8", "1.1.1.1"})

ALLOWED_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.test",
        "icy.run",
        "users.noreply.github.com",
    }
)
ALLOWED_EMAIL_TLDS = (".example", ".test", ".invalid", ".localhost")

# Gate 5: Both backticked and unbackticked word-bounded repo-relative paths.
DOC_REPO_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])((?:crates|bins|tests|research|docs)/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+)(?![A-Za-z0-9_./-])"
)
HISTORICAL_MARKER_RE = re.compile(r"historical:\s*v0\.1", re.IGNORECASE)

# Narrow path-scoped test/fixture exemptions matching Appendix §B.3 Gate 1 & Gate 4.
GATE1_ALLOW_PATH_RE = re.compile(
    r"(?:^|/)(?:tests/|conformance/|packs/[^/]+/icy\.toml$|src/sections/controls/evaluator\.js$)"
)
GATE4_IPV4_FIXTURE_PATH_RE = re.compile(
    r"(?:^|/)(?:tests/|conformance/|crates/icy-canon/src/(?:url_guard|netcheck|ssrf)\.rs$|src/(?:netcheck|redact|target)\.rs$|bins/icy-local/src/held\.rs$)"
)
GATE4_EMAIL_ALLOW_PATH_RE = re.compile(
    r"(?:^|/)(?:LICENSE(?:-MIT|-APACHE)?$|CHANGELOG\.md$|public/\.well-known/security\.txt$|tests/|conformance/|src/(?:netcheck|redact|target)\.rs$|bins/icy-local/src/held\.rs$)"
)
GATE4_INLINE_ALLOW_RE = re.compile(r"#\s*oversharing-allow:\s*[a-z0-9_-]+", re.IGNORECASE)


def norm_posix(path: Path, root: Path) -> str:
    try:
        rel = path.resolve().relative_to(root.resolve())
    except ValueError:
        rel = path
    return rel.as_posix()


def is_allowed_ipv4(ip_str: str) -> bool:
    if ip_str in ALLOWED_DOC_IPV4S:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # Not a valid IPv4 (e.g. version string 1.2.3.400)
    if not isinstance(addr, ipaddress.IPv4Address):
        return True
    return any(addr in net for net in ALLOWED_IPV4_NETWORKS)


def is_allowed_email(local: str, domain: str) -> bool:
    low_dom = domain.lower()
    if local.lower() == "git" and low_dom == "github.com":
        return True
    if low_dom in ALLOWED_EMAIL_DOMAINS:
        return True
    if any(low_dom.endswith(tld) for tld in ALLOWED_EMAIL_TLDS):
        return True
    # Ignore Rust crate / npm version pins or numeric suffixes like pkg@1.2.3
    last_label = low_dom.rsplit(".", 1)[-1]
    if not last_label.isalpha() or len(last_label) < 2:
        return True
    return False


def load_secret_denylist(env_var: str | None, fail_closed: bool, skip_for_fork: bool) -> list[str]:
    if skip_for_fork or not env_var:
        return []
    raw = os.environ.get(env_var, "")
    patterns = [
        line.strip().lower()
        for line in raw.replace("\r", "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if fail_closed and not patterns:
        print(
            f"::error::FAIL-CLOSED: {env_var} is unset or contains zero active patterns.",
            file=sys.stderr,
        )
        sys.exit(1)
    return patterns


def iter_target_files(root: Path) -> Iterable[Path]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in BINARY_EXTS:
                continue
            if fname == "Cargo.lock":
                continue
            yield fpath


_RUST_CFG_TEST_RE = re.compile(r"^\s*#\[cfg\(test\)\]")
_RUST_CHAR_ESC_RE = re.compile(r"^'\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)'")


def is_cfg_test_line_map(lines: Sequence[str], is_rust: bool) -> list[bool]:
    """Marks lines inside inline `#[cfg(test)]` items/modules in Rust source files.

    Tracks Rust comments, normal/raw string literals, char literals, and brace depth so
    mid-file `#[cfg(test)]` helpers do not mask subsequent production code, while inline
    `#[cfg(test)] mod tests { ... }` blocks (including raw strings containing braces) are
    accurately scoped.
    """
    if not is_rust:
        return [False] * len(lines)

    in_test = [False] * len(lines)
    pending_cfg_test = False
    test_brace_depth = 0
    pending_bracket_depth = 0
    pending_paren_depth = 0
    in_string = False
    raw_hashes: int | None = None
    block_comment_depth = 0

    for idx, line in enumerate(lines):
        if (
            not in_string
            and raw_hashes is None
            and block_comment_depth == 0
            and test_brace_depth == 0
            and not pending_cfg_test
            and _RUST_CFG_TEST_RE.match(line)
        ):
            pending_cfg_test = True
            pending_bracket_depth = 0
            pending_paren_depth = 0

        if pending_cfg_test or test_brace_depth > 0:
            in_test[idx] = True

        i = 0
        n = len(line)
        while i < n:
            if block_comment_depth > 0:
                if line.startswith("/*", i):
                    block_comment_depth += 1
                    i += 2
                elif line.startswith("*/", i):
                    block_comment_depth -= 1
                    i += 2
                else:
                    i += 1
                continue

            if raw_hashes is not None:
                if line[i] == '"' and line[i + 1 : i + 1 + raw_hashes] == "#" * raw_hashes:
                    i += 1 + raw_hashes
                    raw_hashes = None
                else:
                    i += 1
                continue

            if in_string:
                if line[i] == "\\":
                    i += 2
                elif line[i] == '"':
                    in_string = False
                    i += 1
                else:
                    i += 1
                continue

            # Outside strings and block comments
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                block_comment_depth += 1
                i += 2
                continue

            ch = line[i]
            # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
            if ch == "r":
                prev_ok = (
                    i == 0
                    or not (line[i - 1].isalnum() or line[i - 1] == "_")
                    or (
                        line[i - 1] in ("b", "c")
                        and (i == 1 or not (line[i - 2].isalnum() or line[i - 2] == "_"))
                    )
                )
                if prev_ok:
                    j = i + 1
                    while j < n and line[j] == "#":
                        j += 1
                    if j < n and line[j] == '"':
                        raw_hashes = j - (i + 1)
                        i = j + 1
                        continue

            if ch == '"':
                in_string = True
                i += 1
                continue

            # Char literal (distinguished from Rust lifetimes like 'a / 'static)
            if ch == "'":
                m_esc = _RUST_CHAR_ESC_RE.match(line[i:])
                if m_esc:
                    i += m_esc.end()
                    continue
                if i + 2 < n and line[i + 2] == "'" and line[i + 1] != "'":
                    i += 3
                    continue
                i += 1
                continue

            if pending_cfg_test or test_brace_depth > 0:
                if ch == "{":
                    test_brace_depth += 1
                    pending_cfg_test = False
                elif ch == "}":
                    if test_brace_depth > 0:
                        test_brace_depth -= 1
                elif pending_cfg_test:
                    if ch == "[":
                        pending_bracket_depth += 1
                    elif ch == "]" and pending_bracket_depth > 0:
                        pending_bracket_depth -= 1
                    elif ch == "(":
                        pending_paren_depth += 1
                    elif ch == ")" and pending_paren_depth > 0:
                        pending_paren_depth -= 1
                    elif ch == ";" and pending_bracket_depth == 0 and pending_paren_depth == 0:
                        pending_cfg_test = False

            i += 1

    return in_test


def scan_file(
    fpath: Path,
    root: Path,
    secret_patterns: Sequence[str],
    check_rust_docstrings: bool,
) -> list[str]:
    rel = norm_posix(fpath, root)
    # Never self-trigger Gate 1 regex definitions inside this script itself.
    is_self = rel == "scripts/public_hygiene_check.py"

    try:
        raw = fpath.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return []

    findings: list[str] = []
    lines = raw.splitlines()
    is_rust = fpath.suffix == ".rs"
    in_cfg_test = is_cfg_test_line_map(lines, is_rust)

    # Track whether we are inside a multiline comment/docstring vs code for Gate 4 calibration.
    for lineno, line in enumerate(lines, start=1):
        # Gate 1: Secrets
        if not is_self and not GATE1_ALLOW_PATH_RE.search(rel):
            for rule_id, pat in SECRET_PATTERNS:
                m = pat.search(line)
                if m:
                    if in_cfg_test[lineno - 1] and SYNTHETIC_TEST_TOKEN_RE.search(m.group(0)):
                        continue
                    findings.append(f"{rel}:{lineno} [gate1:{rule_id}]")

        # Gate 2: Pattern-agnostic secret denylist (never prints matched text!)
        if secret_patterns:
            low_line = line.lower()
            for pat in secret_patterns:
                if pat in low_line:
                    findings.append(f"{rel}:{lineno} [gate2:secret-denylist-hit]")
                    break

        # Gate 4: Personal paths, public IPv4s, private URLs, non-RFC2606 emails
        if is_self or GATE4_INLINE_ALLOW_RE.search(line):
            continue

        is_docstring = is_rust and bool(re.match(r"^\s*///|^\s*//!", line))
        # Scan all lines in non-Rust files, plus docstrings (when enabled) and non-test Rust lines.
        if is_rust and not is_docstring and not check_rust_docstrings:
            continue

        # 4a. Personal Windows / Unix paths
        if WIN_USER_PATH_RE.search(line) or UNIX_USER_PATH_RE.search(line):
            findings.append(f"{rel}:{lineno} [gate4:pii-path-url-ip] personal filesystem path")

        # 4b. Private Google Drive / Docs / Claude artifact URLs
        if PRIVATE_URL_RE.search(line):
            findings.append(f"{rel}:{lineno} [gate4:pii-path-url-ip] private document URL")

        # 4c. Public IPv4 literals (after stripping SVG path strings)
        if not in_cfg_test[lineno - 1] and not GATE4_IPV4_FIXTURE_PATH_RE.search(rel):
            cleaned_ip_line = SVG_D_ATTR_RE.sub("", SVG_JS_PATH_RE.sub("", line))
            for m in IPV4_RE.finditer(cleaned_ip_line):
                ip_str = m.group(1)
                # Ignore Cargo/semver/OID-like version contexts when preceded by v/version/oid
                prefix = cleaned_ip_line[max(0, m.start() - 16) : m.start()].lower()
                if re.search(r"(?:version|oid|v|rust|edition|msrv|rfc)\s*[:=/-]?\s*$", prefix):
                    continue
                if not is_allowed_ipv4(ip_str):
                    findings.append(
                        f"{rel}:{lineno} [gate4:pii-path-url-ip] non-RFC1918/public IPv4 ({ip_str})"
                    )

        # 4d. Non-RFC2606 emails (after stripping URL userinfo)
        if not in_cfg_test[lineno - 1] and not GATE4_EMAIL_ALLOW_PATH_RE.search(rel):
            cleaned_email_line = URL_USERINFO_RE.sub("", line)
            for m in EMAIL_RE.finditer(cleaned_email_line):
                local, domain = m.group(1), m.group(2)
                if not is_allowed_email(local, domain):
                    findings.append(
                        f"{rel}:{lineno} [gate4:pii-path-url-ip] non-RFC2606 email domain (@{domain})"
                    )

    return findings


def parse_semver(ver: str) -> tuple[int, int, int] | None:
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)$", ver.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def check_doc_code_truth(repo_root: Path) -> list[str]:
    findings: list[str] = []

    # 5.1 Version parity: Cargo.toml [workspace.package].version vs CHANGELOG.md and SECURITY.md
    cargo_toml = repo_root / "Cargo.toml"
    if cargo_toml.is_file():
        cargo_text = cargo_toml.read_text(encoding="utf-8")
        ws_pkg = re.search(r"\[workspace\.package\](.*?)(?:\n\[|\Z)", cargo_text, re.DOTALL)
        ver_match = re.search(r'^\s*version\s*=\s*"(\d+\.\d+\.\d+)"', ws_pkg.group(1), re.MULTILINE) if ws_pkg else None
        if ver_match:
            cargo_ver = ver_match.group(1)
            cargo_tuple = parse_semver(cargo_ver)
            major_minor_x = f"{cargo_tuple[0]}.{cargo_tuple[1]}.x" if cargo_tuple else ""

            changelog = repo_root / "CHANGELOG.md"
            if changelog.is_file():
                cl_text = changelog.read_text(encoding="utf-8")
                headings = re.findall(r"^##\s+\[([^\]]+)\]", cl_text, re.MULTILINE)
                released = [h for h in headings if parse_semver(h) is not None]
                if cargo_ver not in released:
                    findings.append(
                        f"CHANGELOG.md:1 [gate5:version-parity] missing heading `## [{cargo_ver}]` matching Cargo.toml"
                    )
                if cargo_tuple and released:
                    top_ver = released[0]
                    top_tuple = parse_semver(top_ver)
                    if top_tuple and top_tuple > cargo_tuple:
                        findings.append(
                            f"CHANGELOG.md:1 [gate5:version-parity] latest released heading `## [{top_ver}]` exceeds Cargo.toml `{cargo_ver}`"
                        )

            security_md = repo_root / "SECURITY.md"
            if security_md.is_file() and major_minor_x:
                sec_text = security_md.read_text(encoding="utf-8")
                if f"`{major_minor_x}`" not in sec_text and major_minor_x not in sec_text:
                    findings.append(
                        f"SECURITY.md:1 [gate5:version-parity] supported versions table missing `{major_minor_x}` for Cargo.toml `{cargo_ver}`"
                    )

    # 5.2 Backticked AND unbackticked repo-relative path existence checks
    doc_candidates: list[Path] = []
    for rel_name in ("README.md", "SPEC.md"):
        p = repo_root / rel_name
        if p.is_file():
            doc_candidates.append(p)
    docs_dir = repo_root / "docs"
    if docs_dir.is_dir():
        for p in sorted(docs_dir.rglob("*.md")):
            doc_candidates.append(p)
    research_dir = repo_root / "src" / "research" / "pieces"
    if research_dir.is_dir():
        for ext in ("*.ts", "*.tsx"):
            for p in sorted(research_dir.glob(ext)):
                doc_candidates.append(p)

    for doc_path in doc_candidates:
        rel_doc = norm_posix(doc_path, repo_root)
        text = doc_path.read_text(encoding="utf-8", errors="ignore")
        if HISTORICAL_MARKER_RE.search(text):
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for m in DOC_REPO_PATH_RE.finditer(line):
                cited = m.group(1)
                # Skip wildcard or template placeholders like crates/*/tests/
                if "*" in cited or "<" in cited or "{" in cited:
                    continue
                if not (repo_root / cited).exists():
                    findings.append(
                        f"{rel_doc}:{lineno} [gate5:missing-path] cited path `{cited}` does not exist"
                    )

    return findings


def check_git_commits(repo_root: Path, mode: str, secret_patterns: Sequence[str]) -> list[str]:
    if mode == "none":
        return []
    cmd = ["git", "-C", str(repo_root), "log", "--format=%H %B%x00"]
    if mode == "pr":
        cmd.extend(["-n", "50"])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return []

    findings: list[str] = []
    for entry in proc.stdout.split("\x00"):
        entry = entry.strip()
        if not entry:
            continue
        sha = entry.split(" ", 1)[0][:12]
        for rule_id, pat in SECRET_PATTERNS:
            if pat.search(entry):
                findings.append(f"git-commit:{sha} [gate1:{rule_id}]")
        if secret_patterns:
            low_entry = entry.lower()
            for pat in secret_patterns:
                if pat in low_entry:
                    findings.append(f"git-commit:{sha} [gate2:secret-denylist-hit]")
                    break
    return findings


def get_staged_files(repo_root: Path) -> list[Path]:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [
        repo_root / line.strip()
        for line in proc.stdout.splitlines()
        if line.strip() and (repo_root / line.strip()).is_file()
    ]


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Public-safe hygiene and doc-truth gate")
    parser.add_argument(
        "--targets",
        action="append",
        default=[],
        help="Space-separated '<path>::<tier>' scan targets (e.g. '.::public_oss')",
    )
    parser.add_argument(
        "--denylist-env",
        default=None,
        help="Environment variable holding line-delimited secret denylist patterns",
    )
    parser.add_argument(
        "--fail-closed",
        action="store_true",
        help="Fail closed when --denylist-env is unset or empty",
    )
    parser.add_argument(
        "--skip-secret-denylist-for-fork-pr",
        action="store_true",
        help="Skip secret-backed denylist on external fork PRs where secrets are unavailable",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan staged files (or explicit positional filenames from pre-commit)",
    )
    parser.add_argument(
        "--check-git-commits",
        choices=("none", "pr", "all"),
        default="none",
        help="Scan commit messages for secret patterns / denylist hits",
    )
    parser.add_argument(
        "--check-rust-docstrings",
        action="store_true",
        help="Include Rust /// and //! docstrings in hygiene scanning",
    )
    parser.add_argument(
        "--check-doc-code-truth",
        action="store_true",
        help="Verify Cargo.toml/CHANGELOG.md/SECURITY.md version parity and cited doc paths",
    )
    parser.add_argument("files", nargs="*", help="Optional explicit file paths (e.g. pre-commit)")
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    secret_patterns = load_secret_denylist(
        args.denylist_env,
        fail_closed=args.fail_closed,
        skip_for_fork=args.skip_secret_denylist_for_fork_pr,
    )

    repo_root = Path.cwd()
    findings: list[str] = []
    scanned_roots: list[Path] = []

    if args.staged or args.files:
        file_list = (
            [Path(f) for f in args.files if Path(f).is_file()]
            if args.files
            else get_staged_files(repo_root)
        )
        scanned_roots.append(repo_root)
        for fpath in file_list:
            if fpath.suffix.lower() in BINARY_EXTS or fpath.name == "Cargo.lock":
                continue
            findings.extend(
                scan_file(fpath, repo_root, secret_patterns, args.check_rust_docstrings)
            )
    else:
        target_specs: list[str] = []
        for raw in args.targets:
            target_specs.extend(raw.split())
        if not target_specs:
            target_specs = [".::public_oss"]

        for spec in target_specs:
            path_part = spec.split("::", 1)[0]
            troot = Path(path_part).resolve()
            if not troot.exists():
                findings.append(f"{path_part}:0 [gate0:missing-target] target path does not exist")
                continue
            scanned_roots.append(troot)
            for fpath in iter_target_files(troot):
                findings.extend(
                    scan_file(fpath, troot, secret_patterns, args.check_rust_docstrings)
                )

    if args.check_doc_code_truth:
        for troot in scanned_roots:
            findings.extend(check_doc_code_truth(troot))

    if args.check_git_commits != "none":
        findings.extend(check_git_commits(repo_root, args.check_git_commits, secret_patterns))

    if findings:
        for item in findings:
            print(f"FAIL: {item}", file=sys.stderr)
        print(f"\nPublic hygiene gate FAILED with {len(findings)} violation(s).", file=sys.stderr)
        return 1

    print("Public hygiene gate PASSED (0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
