"""Permissioned Code & Supply-Chain Audit inside ephemeral --network none Docker containers."""

from __future__ import annotations

import io
import json
import logging
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

import httpx

from .finding_quality import (
    format_finding_title,
    get_plain_english_impact,
    is_placeholder_evidence,
)
from .redactor import redact_snippet, redact_text

logger = logging.getLogger(__name__)

MAX_FILE_COUNT = 5000
MAX_ZIP_EXPANSION_RATIO = 50
SANDBOX_TIMEOUT_SECONDS = 180
DEFAULT_SCANNER_IMAGE = "vibeshield-scanner:latest"

_REQ_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]{0,127})")
_SEMGREP_SEVERITY_MAP = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}
_OSV_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MODERATE": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
}


class CodeScanError(ValueError):
    """Raised when a repository or archive fails validation or safety checks."""


@dataclass
class CodeAuditResult:
    findings: list[dict] = field(default_factory=list)
    dependencies: dict[str, list[str]] = field(default_factory=dict)
    sandbox_status: str = "not_run"
    error: str = ""
    temp_cleaned: bool = False
    no_package_sources: bool = False


def parse_github_owner_repo(repo_url: str) -> tuple[str, str]:
    parsed = urlparse((repo_url or "").strip())
    if parsed.scheme.lower() not in {"http", "https"} or parsed.netloc.lower() not in {
        "github.com",
        "www.github.com",
    }:
        raise CodeScanError("Only public github.com repository URLs are supported.")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        raise CodeScanError("GitHub URL must be formatted as https://github.com/owner/repo.")
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if not re.match(r"^[A-Za-z0-9_.-]+$", owner) or not re.match(r"^[A-Za-z0-9_.-]+$", repo):
        raise CodeScanError("Invalid characters in GitHub owner or repository name.")
    return owner, repo


def check_github_repo_size_mb(
    repo_url: str,
    *,
    max_mb: int,
    transport: httpx.BaseTransport | None = None,
) -> float:
    """Pre-check GitHub repo size via REST API before downloading any archive."""
    owner, repo = parse_github_owner_repo(repo_url)
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "VibeShield-AI/1.0"}
    with httpx.Client(timeout=15.0, transport=transport, follow_redirects=False) as client:
        resp = client.get(api_url, headers=headers)
    if resp.status_code == 404:
        raise CodeScanError(f"Repository '{owner}/{repo}' not found or is private.")
    if resp.status_code == 403:
        raise CodeScanError("GitHub API rate limit reached while checking repository size.")
    if resp.status_code != 200:
        raise CodeScanError(f"GitHub API returned HTTP {resp.status_code}.")

    meta = resp.json()
    if meta.get("private"):
        raise CodeScanError("Private GitHub repositories are not supported in public-URL mode.")
    size_kb = float(meta.get("size", 0))
    size_mb = size_kb / 1024.0
    if size_mb > max_mb:
        raise CodeScanError(
            f"Repository size ({size_mb:.1f} MB) exceeds the {max_mb} MB limit."
        )
    return size_mb


def _is_safe_member_path(member_name: str) -> bool:
    """Reject absolute paths, Windows drive letters, and parent-dir traversal."""
    normalized = member_name.replace("\\", "/")
    if not normalized or normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        return False
    posix = PurePosixPath(normalized)
    if ".." in posix.parts:
        return False
    return True


def safe_extract_zip(zip_path: Path, dest_dir: Path, *, max_uncompressed_mb: int) -> int:
    """Safely extract a user-uploaded ZIP while blocking zip-slip, symlinks, and zip-bombs."""
    if not zipfile.is_zipfile(zip_path):
        raise CodeScanError("Uploaded file is not a valid ZIP archive.")

    archive_size = max(1, zip_path.stat().st_size)
    max_bytes = max_uncompressed_mb * 1024 * 1024
    extracted_total = 0
    file_count = 0
    dest_resolved = dest_dir.resolve()

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.flag_bits & 0x1:
                raise CodeScanError("Encrypted ZIP archives are not supported.")
            if not _is_safe_member_path(info.filename):
                raise CodeScanError(f"Unsafe archive path detected (zip-slip blocked): {info.filename}")

            # Reject symlinks encoded in POSIX external_attr
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise CodeScanError(f"Symbolic links are blocked in archives: {info.filename}")

            if info.is_dir():
                continue

            file_count += 1
            if file_count > MAX_FILE_COUNT:
                raise CodeScanError(f"Archive contains too many files (>{MAX_FILE_COUNT}).")

            extracted_total += info.file_size
            if extracted_total > max_bytes:
                raise CodeScanError(
                    f"Extracted archive exceeds maximum allowed size ({max_uncompressed_mb} MB)."
                )
            if extracted_total > archive_size * MAX_ZIP_EXPANSION_RATIO and extracted_total > 10 * 1024 * 1024:
                raise CodeScanError("Archive rejected due to suspicious zip-bomb compression ratio.")

            target_path = (dest_resolved / info.filename).resolve()
            if not str(target_path).startswith(str(dest_resolved) + os.sep):
                raise CodeScanError(f"Path escape detected during extraction: {info.filename}")

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst)

    return file_count


def safe_extract_tarball_bytes(data: bytes, dest_dir: Path, *, max_uncompressed_mb: int) -> int:
    """Safely extract a GitHub tarball archive, blocking traversal, symlinks, and bombs."""
    max_bytes = max_uncompressed_mb * 1024 * 1024
    extracted_total = 0
    file_count = 0
    dest_resolved = dest_dir.resolve()

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        for member in tf.getmembers():
            # Strip GitHub's single top-level "<owner>-<repo>-<sha>/" directory prefix
            parts = PurePosixPath(member.name.replace("\\", "/")).parts
            if len(parts) <= 1:
                continue
            rel_name = "/".join(parts[1:])
            if not _is_safe_member_path(rel_name):
                raise CodeScanError(f"Unsafe tarball path blocked: {member.name}")
            if member.issym() or member.islnk() or member.isdev():
                continue
            if not member.isfile():
                continue

            file_count += 1
            if file_count > MAX_FILE_COUNT:
                raise CodeScanError(f"Repository exceeds maximum file limit ({MAX_FILE_COUNT}).")

            extracted_total += member.size
            if extracted_total > max_bytes:
                raise CodeScanError(
                    f"Extracted repository exceeds maximum allowed size ({max_uncompressed_mb} MB)."
                )

            target_path = (dest_resolved / rel_name).resolve()
            if not str(target_path).startswith(str(dest_resolved) + os.sep):
                raise CodeScanError(f"Path escape detected: {rel_name}")

            target_path.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst)

    return file_count


def download_github_tarball(
    repo_url: str,
    dest_dir: Path,
    *,
    max_mb: int,
    transport: httpx.BaseTransport | None = None,
) -> int:
    """Download public GitHub tarball safely (no git clone, no submodules, no script execution)."""
    check_github_repo_size_mb(repo_url, max_mb=max_mb, transport=transport)
    owner, repo = parse_github_owner_repo(repo_url)
    tarball_url = f"https://api.github.com/repos/{owner}/{repo}/tarball"
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "VibeShield-AI/1.0"}
    max_bytes = max_mb * 1024 * 1024

    with httpx.Client(timeout=60.0, transport=transport, follow_redirects=True) as client:
        with client.stream("GET", tarball_url, headers=headers) as resp:
            if resp.status_code != 200:
                raise CodeScanError(f"Failed to download repository archive (HTTP {resp.status_code}).")
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise CodeScanError(f"Downloaded archive exceeded {max_mb} MB cap.")
                chunks.append(chunk)

    return safe_extract_tarball_bytes(b"".join(chunks), dest_dir, max_uncompressed_mb=max_mb * 4)


def parse_dependency_manifests(root_dir: Path) -> dict[str, list[str]]:
    """Extract package names from package.json and requirements.txt manifests."""
    deps: dict[str, set[str]] = {"npm": set(), "pypi": set()}

    for pkg_json in root_dir.rglob("package.json"):
        if "node_modules" in pkg_json.parts:
            continue
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for section in ("dependencies", "devDependencies"):
            entries = data.get(section)
            if isinstance(entries, dict):
                for name in entries.keys():
                    if isinstance(name, str) and name.strip():
                        deps["npm"].add(name.strip())

    for req_file in root_dir.rglob("requirements*.txt"):
        if ".venv" in req_file.parts or "venv" in req_file.parts:
            continue
        try:
            lines = req_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        for line in lines:
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            match = _REQ_NAME_RE.match(stripped)
            if match:
                deps["pypi"].add(match.group(1).lower())

    return {k: sorted(v) for k, v in deps.items()}


def _build_tar_bytes_from_dir(source_dir: Path, root_arcname: str = "target") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for file_path in source_dir.rglob("*"):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(source_dir).as_posix()
            info = tarfile.TarInfo(name=f"{root_arcname}/{rel}")
            data = file_path.read_bytes()
            info.size = len(data)
            info.mode = 0o444  # readable only inside container
            tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    return buf.getvalue()


def _normalize_rel_path(raw_path: str, prefix_strip: str = "/tmp/target/") -> str:
    cleaned = (raw_path or "").replace("\\", "/")
    for prefix in (prefix_strip, "/target/"):
        if cleaned.startswith(prefix):
            return cleaned[len(prefix) :]
    return cleaned.lstrip("/")


def extract_code_snippet(
    workspace_root: Path | None,
    rel_path: str,
    start_line: int | None,
    end_line: int | None = None,
    *,
    context_lines: int = 1,
    max_lines: int = 12,
    max_line_chars: int = 220,
    max_total_chars: int = 800,
) -> str:
    """Safely extract matched lines (+1 line context) from the workspace before cleanup.

    Blocks path traversal and symlinks pointing outside `workspace_root`, caps minified
    lines, and always passes extracted source through `redact_snippet()`.
    """
    if workspace_root is None or not rel_path or not start_line or start_line < 1:
        return ""
    if not _is_safe_member_path(rel_path):
        return ""

    try:
        root_resolved = workspace_root.resolve()
        candidate = root_resolved / rel_path
        # Reject symlinks anywhere along the target path relative to workspace root
        cur = root_resolved
        for part in PurePosixPath(rel_path.replace("\\", "/")).parts:
            cur = cur / part
            if cur.is_symlink():
                return ""
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root_resolved) or not resolved.is_file():
            return ""

        s_line = max(1, int(start_line) - context_lines)
        e_line = max(int(end_line or start_line), int(start_line)) + context_lines
        e_line = min(e_line, s_line + max_lines - 1)

        with open(resolved, "r", encoding="utf-8", errors="replace") as fh:
            extracted: list[str] = []
            for idx, raw_line in enumerate(fh, start=1):
                if idx < s_line:
                    continue
                if idx > e_line:
                    break
                line_text = raw_line.rstrip("\r\n")
                if len(line_text) > max_line_chars:
                    line_text = line_text[: max_line_chars - 12] + " …[truncated]"
                extracted.append(f"{idx:>4} | {line_text}")

        if not extracted:
            return ""
        return redact_snippet("\n".join(extracted), max_len=max_total_chars)
    except (OSError, ValueError):
        return ""


def parse_semgrep_json(raw_json: str, workspace_root: Path | None = None) -> list[dict]:
    if not raw_json or not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except ValueError:
        return []

    findings: list[dict] = []
    for item in data.get("results", []):
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        raw_sev = str(extra.get("severity", "WARNING")).upper()
        cwe_val = meta.get("cwe", "")
        if isinstance(cwe_val, list):
            cwe_val = cwe_val[0] if cwe_val else ""
        owasp_val = meta.get("owasp", "")
        if isinstance(owasp_val, list):
            owasp_val = owasp_val[0] if owasp_val else ""

        check_id = str(item.get("check_id", "semgrep-rule"))
        rel_path = _normalize_rel_path(str(item.get("path", "")))
        start_line = (item.get("start") or {}).get("line")
        end_line = (item.get("end") or {}).get("line") or start_line

        raw_lines = str(extra.get("lines", "") or "")
        if is_placeholder_evidence(raw_lines):
            snippet = extract_code_snippet(workspace_root, rel_path, start_line, end_line)
        else:
            snippet = redact_snippet(raw_lines)

        meta_title = str(meta.get("title") or meta.get("short_title") or "")
        clean_title = format_finding_title(check_id, metadata_title=meta_title)
        raw_message = redact_text(str(extra.get("message", "")))
        plain_english, _tech = get_plain_english_impact(
            rule_id=check_id,
            source="SAST",
            title=clean_title,
            raw_summary=raw_message,
            metadata_plain_english=str(meta.get("plain_english") or ""),
        )

        findings.append(
            {
                "source": "SAST",
                "rule_id": check_id,
                "title": clean_title,
                "severity": _SEMGREP_SEVERITY_MAP.get(raw_sev, "MEDIUM"),
                "owasp_category": str(owasp_val)[:120],
                "cwe_id": str(cwe_val).split(":", 1)[0].strip()[:32],
                "file_path": rel_path,
                "line_number": start_line,
                "redacted_snippet": snippet,
                "plain_english_summary": raw_message or plain_english,
                "status": "OPEN",
            }
        )
    return findings


def parse_gitleaks_json(raw_json: str) -> list[dict]:
    if not raw_json or not raw_json.strip():
        return []
    try:
        items = json.loads(raw_json)
    except ValueError:
        return []
    if not isinstance(items, list):
        return []

    findings: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID", "gitleaks-secret"))
        desc = redact_text(str(item.get("Description", f"Exposed secret ({rule_id})")))
        match_text = redact_snippet(str(item.get("Match", item.get("Secret", "****"))))
        findings.append(
            {
                "source": "SECRET",
                "rule_id": f"gitleaks-{rule_id}",
                "title": desc[:250],
                "severity": "CRITICAL",
                "owasp_category": "A07:2021 - Identification and Authentication Failures",
                "cwe_id": "CWE-798",
                "file_path": _normalize_rel_path(str(item.get("File", ""))),
                "line_number": item.get("StartLine"),
                "redacted_snippet": match_text,
                "plain_english_summary": "A hardcoded credential or token was detected. Revoke/rotate it immediately and load it from environment variables.",
                "status": "OPEN",
            }
        )
    return findings


def parse_osv_json(raw_json: str) -> list[dict]:
    if not raw_json or not raw_json.strip():
        return []
    try:
        data = json.loads(raw_json)
    except ValueError:
        return []

    findings: list[dict] = []
    for res in data.get("results", []) or []:
        source_path = _normalize_rel_path(str((res.get("source") or {}).get("path", "")))
        for pkg in res.get("packages", []) or []:
            pkg_info = pkg.get("package") or {}
            pkg_name = str(pkg_info.get("name", "unknown"))
            pkg_ver = str(pkg_info.get("version", ""))
            for vuln in pkg.get("vulnerabilities", []) or []:
                vuln_id = str(vuln.get("id", "OSV-VULN"))
                summary = redact_text(str(vuln.get("summary", vuln.get("details", "")))[:400])
                sev = "HIGH"
                db_spec = vuln.get("database_specific") or {}
                if isinstance(db_spec, dict) and db_spec.get("severity"):
                    sev = _OSV_SEVERITY_MAP.get(str(db_spec["severity"]).upper(), "HIGH")
                findings.append(
                    {
                        "source": "DEP",
                        "rule_id": vuln_id,
                        "title": f"{pkg_name}@{pkg_ver}: {vuln_id}"[:250],
                        "severity": sev,
                        "owasp_category": "A06:2021 - Vulnerable and Outdated Components",
                        "cwe_id": "CWE-1035",
                        "file_path": source_path,
                        "line_number": None,
                        "redacted_snippet": f"{pkg_name}=={pkg_ver}",
                        "plain_english_summary": summary or f"Known vulnerability {vuln_id} affects {pkg_name}@{pkg_ver}. Upgrade to a patched release.",
                        "status": "OPEN",
                    }
                )
    return findings


def run_sandbox_container(
    source_dir: Path,
    *,
    image: str | None = None,
    timeout_seconds: int = SANDBOX_TIMEOUT_SECONDS,
) -> tuple[dict[str, str], str]:
    """Run Semgrep CE, Gitleaks, and OSV-Scanner inside an ephemeral --network none container."""
    from scanner_runner import execute

    socket = os.getenv("SCANNER_SOCKET")
    try:
        payload = _build_tar_bytes_from_dir(source_dir, root_arcname="target")
        if not socket:  # Local CLI / integration tests outside Compose
            return execute(payload, image, timeout_seconds)
        transport = httpx.HTTPTransport(uds=socket)
        with httpx.Client(transport=transport, timeout=timeout_seconds + 15) as client:
            response = client.post("http://scanner/scan", content=payload)
            response.raise_for_status()
            body = response.json()
            return body["reports"], body["status"]
    except Exception:
        logger.exception("Scanner request failed")
        return {}, "Scanner service unavailable."


def _validate_reports(reports: dict[str, str]) -> None:
    def rows(value, required):
        return isinstance(value, list) and all(
            isinstance(row, dict) and all(row.get(key) for key in required) for row in value
        )

    semgrep = json.loads(reports["semgrep.json"])
    leaks = json.loads(reports["gitleaks.json"])
    osv = json.loads(reports["osv.json"])
    if semgrep["errors"] != [] or not rows(semgrep["results"], ("check_id", "path")):
        raise CodeScanError("Incomplete Semgrep report")
    if not rows(leaks, ("RuleID", "File")):
        raise CodeScanError("Incomplete Gitleaks report")
    if not rows(osv["results"], ("source", "packages")):
        raise CodeScanError("Incomplete OSV report")
    for result in osv["results"]:
        if not rows(result["packages"], ("package", "vulnerabilities")):
            raise CodeScanError("Invalid OSV package")
        for package in result["packages"]:
            if not rows(package["vulnerabilities"], ("id",)):
                raise CodeScanError("Invalid OSV advisory")


def scan_local_directory(
    source_dir: Path,
    *,
    image: str | None = None,
    cleanup_dir: bool = False,
    on_stage: Callable[[str], None] | None = None,
) -> CodeAuditResult:
    """Scan an extracted local code directory in the ephemeral sandbox and clean up."""
    result = CodeAuditResult()
    try:
        result.dependencies = parse_dependency_manifests(source_dir)
        if on_stage:
            on_stage("Code checks")
        reports, status = run_sandbox_container(source_dir, image=image)
        result.sandbox_status = status
        if status == "completed":
            if on_stage:
                on_stage("Read reports")
            _validate_reports(reports)
            result.no_package_sources = bool(json.loads(reports["osv.json"]).get("no_package_sources"))
            result.findings.extend(parse_semgrep_json(reports.get("semgrep.json", ""), workspace_root=source_dir))
            result.findings.extend(parse_gitleaks_json(reports.get("gitleaks.json", "")))
            result.findings.extend(parse_osv_json(reports.get("osv.json", "")))
        else:
            result.error = status or "Incomplete sandbox scan."
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        result.findings.clear()
        result.sandbox_status = "failed"
        result.error = "Incomplete or invalid scanner reports. No score issued."
    finally:
        if cleanup_dir and source_dir.exists():
            shutil.rmtree(source_dir, ignore_errors=True)
            result.temp_cleaned = not source_dir.exists()
    return result


def scan_github_repo(
    repo_url: str,
    *,
    max_mb: int = 20,
    image: str | None = None,
    transport: httpx.BaseTransport | None = None,
    on_stage: Callable[[str], None] | None = None,
) -> CodeAuditResult:
    """Download public GitHub tarball to temp dir, scan offline, and delete temp dir."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="vibeshield_gh_"))
    result = CodeAuditResult()
    try:
        download_github_tarball(repo_url, tmp_dir, max_mb=max_mb, transport=transport)
        inner = scan_local_directory(tmp_dir, image=image, cleanup_dir=False, on_stage=on_stage)
        result.findings = inner.findings
        result.dependencies = inner.dependencies
        result.sandbox_status = inner.sandbox_status
        result.error = inner.error
        result.no_package_sources = inner.no_package_sources
    except CodeScanError as exc:
        result.sandbox_status = "rejected"
        result.error = str(exc)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        result.temp_cleaned = not tmp_dir.exists()
    return result


def scan_zip_file(
    zip_path: Path,
    *,
    max_mb: int = 50,
    image: str | None = None,
    delete_zip: bool = True,
    on_stage: Callable[[str], None] | None = None,
) -> CodeAuditResult:
    """Extract uploaded ZIP safely, scan offline, and delete all temp files."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="vibeshield_zip_"))
    result = CodeAuditResult()
    try:
        safe_extract_zip(zip_path, tmp_dir, max_uncompressed_mb=max_mb * 4)
        inner = scan_local_directory(tmp_dir, image=image, cleanup_dir=False, on_stage=on_stage)
        result.findings = inner.findings
        result.dependencies = inner.dependencies
        result.sandbox_status = inner.sandbox_status
        result.error = inner.error
        result.no_package_sources = inner.no_package_sources
    except CodeScanError as exc:
        result.sandbox_status = "rejected"
        result.error = str(exc)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        result.temp_cleaned = not tmp_dir.exists()
        if delete_zip and zip_path.exists():
            try:
                zip_path.unlink()
            except OSError:
                pass
    return result
