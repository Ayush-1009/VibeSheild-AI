"""Fixed sandbox configuration shared by the broker and local CLI."""
import io
import logging
import os
import tarfile
from pathlib import Path

logger = logging.getLogger(__name__)
DEFAULT_SCANNER_IMAGE = "vibeshield-scanner:latest"


def _extract_json_files_from_tar(raw_stream, wanted: set[str]) -> dict[str, str]:
    payload = bytearray()
    for chunk in raw_stream:
        if len(payload) + len(chunk) > 64 * 1024 * 1024:
            raise ValueError("Scanner output exceeds limit")
        payload.extend(chunk)
    results: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
        for member in tf.getmembers():
            base = Path(member.name).name
            if member.isfile() and base in wanted:
                f = tf.extractfile(member)
                if f is not None:
                    if base in results or member.issparse():
                        raise ValueError("Ambiguous scanner output")
                    results[base] = f.read().decode("utf-8")
    return results


def execute(tar_bytes, image=None, timeout_seconds=180):
    import docker

    cache = os.getenv("OSV_VOLUME")
    volumes = {cache: {"bind": "/home/scanner/.cache/osv-scalibr", "mode": "ro"}} if cache else {}
    scanner_image = image or os.getenv("SCANNER_IMAGE", DEFAULT_SCANNER_IMAGE)
    client = None
    container = None
    try:
        client = docker.from_env()
        container = client.containers.create(
            scanner_image,
            environment={
                "TARGET_DIR": "/tmp/target",
                "OUTPUT_DIR": "/tmp/output",
            },
            volumes=volumes,
            network_mode="none",
            mem_limit="2g",
            nano_cpus=2_000_000_000,
            pids_limit=256,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            detach=True,
        )

        if not container.put_archive("/tmp", tar_bytes):
            return {}, "Scanner input transfer failed."

        container.start()
        result = container.wait(timeout=timeout_seconds)
        if result.get("StatusCode") != 0:
            return {}, "Scanner execution failed. Check scanner logs and database freshness."

        raw_stream, _stat = container.get_archive("/tmp/output")
        reports = _extract_json_files_from_tar(
            raw_stream, {"semgrep.json", "gitleaks.json", "osv.json"}
        )
        return reports, "completed"
    except Exception:
        logger.exception("Sandbox execution failed")
        return {}, "Scanner unavailable or timed out."
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception:
                logger.warning("Failed to remove ephemeral container %s", container.id)
        if client is not None:
            client.close()
