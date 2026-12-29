import io
import tarfile
from unittest.mock import patch

import pytest

from apps.scans import code_scanner
from apps.scans.models import Scan
from apps.scans.tasks import run_code_scan_task
from scanner_broker import sanitize
from scanner_runner import execute

CLEAN = {
    "semgrep.json": '{"errors":[],"results":[]}',
    "gitleaks.json": '[]',
    "osv.json": '{"results":[]}',
}


@pytest.mark.parametrize("reports", [
    {},
    *[{key: val for key, val in CLEAN.items() if key != missing} for missing in CLEAN],
    {**CLEAN, "semgrep.json": '{"errors":[{}],"results":[]}'},
    {**CLEAN, "gitleaks.json": "null"},
    {**CLEAN, "osv.json": "{invalid"},
    {**CLEAN, "osv.json": '{"results":[{}]}'},
])
def test_bad_reports_fail_closed(tmp_path, reports):
    with patch.object(code_scanner, "run_sandbox_container", return_value=(reports, "completed")):
        audit = code_scanner.scan_local_directory(tmp_path)
    assert audit.error and audit.sandbox_status == "failed"


def test_clean_reports(tmp_path):
    with patch.object(code_scanner, "run_sandbox_container", return_value=(CLEAN, "completed")):
        audit = code_scanner.scan_local_directory(tmp_path)
    assert not audit.error and audit.sandbox_status == "completed"


def test_scanner_exit_status():
    with patch("docker.from_env") as docker:
        container = docker.return_value.containers.create.return_value
        container.wait.return_value = {"StatusCode": 127}
        reports, status = execute(b"test")
        assert not reports and status != "completed"
        container.get_archive.assert_not_called()
        container.remove.assert_called_once_with(force=True)


@pytest.mark.parametrize("name,kind", [
    ("target/../outside", tarfile.REGTYPE),
    ("target/link", tarfile.SYMTYPE),
    ("/absolute", tarfile.REGTYPE),
])
def test_broker_rejects_unsafe_inputs(name, kind):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        member = tarfile.TarInfo(name)
        member.type = kind
        archive.addfile(member)
    with pytest.raises(ValueError):
        sanitize(buf.getvalue())


@pytest.mark.django_db
def test_missing_reports_cannot_award_score(tmp_path):
    scan = Scan.objects.create(guest_session_key="test", readiness_score=100)
    with patch.object(code_scanner, "run_sandbox_container", return_value=({}, "completed")):
        audit = code_scanner.scan_local_directory(tmp_path)
    with patch("apps.scans.tasks.scan_github_repo", return_value=audit):
        run_code_scan_task(str(scan.pk))
    scan.refresh_from_db()
    assert scan.status == Scan.Status.FAILED
    assert scan.readiness_score is None
