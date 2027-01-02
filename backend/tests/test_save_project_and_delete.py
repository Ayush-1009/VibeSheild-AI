import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from apps.projects.models import Project
from apps.scans.models import Finding, Scan

User = get_user_model()


@pytest.fixture
def owner(db):
    return User.objects.create_user(username="spd_o", email="spd_o@example.com", password="Pw!123456")


@pytest.fixture
def stranger(db):
    return User.objects.create_user(username="spd_s", email="spd_s@example.com", password="Pw!123456")


@pytest.mark.django_db
def test_unlinked_guest_scan_can_be_saved_as_project_without_rescan(client, owner):
    scan = Scan.objects.create(
        user=owner,
        project=None,
        target_url="https://github.com/Ayush-1009/Vendor-Bridge",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=76,
    )
    Finding.objects.create(
        scan=scan,
        source=Finding.Source.SAST,
        rule_id="vibeshield-js-innerhtml-assignment",
        title="JS innerHTML Assignment",
        severity=Finding.Severity.MEDIUM,
    )

    client.force_login(owner)

    # Dashboard shows Save as Project button with smart suggested name
    dash = client.get(reverse("dashboard"))
    assert dash.status_code == 200
    dash_html = dash.content.decode("utf-8")
    assert "Save as Project" in dash_html
    assert 'data-suggested-name="Vendor Bridge"' in dash_html
    assert 'id="vs-save-project-modal"' in dash_html

    # Scan detail page also shows inline Save as Project form
    detail = client.get(reverse("scan_detail", args=[scan.id]))
    assert detail.status_code == 200
    detail_html = detail.content.decode("utf-8")
    assert "Save this scan as a project" in detail_html
    assert 'value="Vendor Bridge"' in detail_html

    # Saving links existing scan & findings without creating a duplicate scan
    resp = client.post(
        reverse("scan_save_as_project", args=[scan.id]),
        {
            "name": "Vendor Bridge App",
            "website_url": "https://vendorbridge.example.com",
            "next": "dashboard",
        },
        follow=False,
    )
    assert resp.status_code == 302
    scan.refresh_from_db()
    assert scan.project is not None
    assert scan.project.name == "Vendor Bridge App"
    assert scan.project.github_repo_url == "https://github.com/Ayush-1009/Vendor-Bridge"
    assert scan.project.website_url == "https://vendorbridge.example.com"
    assert scan.readiness_score == 76
    assert Scan.objects.filter(user=owner).count() == 1
    assert Finding.objects.filter(scan=scan).count() == 1

    # Duplicate website_url for a second unlinked scan handled cleanly without 500
    scan2 = Scan.objects.create(
        user=owner,
        project=None,
        target_url="https://github.com/Ayush-1009/Other-Repo",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
    )
    dup_resp = client.post(
        reverse("scan_save_as_project", args=[scan2.id]),
        {"name": "Dup", "website_url": "https://vendorbridge.example.com"},
        follow=True,
    )
    assert dup_resp.status_code == 200
    assert b"already have a project registered" in dup_resp.content
    scan2.refresh_from_db()
    assert scan2.project is None


@pytest.mark.django_db
def test_delete_scan_and_delete_project_and_strict_isolation(client, owner, stranger):
    project = Project.objects.create(
        user=owner,
        name="DeleteMe",
        github_repo_url="https://github.com/octocat/Hello-World",
        repo_source_type=Project.RepoSourceType.GITHUB_PUBLIC,
    )
    s1 = Scan.objects.create(
        project=project,
        user=owner,
        target_url=project.github_repo_url,
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=90,
    )
    s2 = Scan.objects.create(
        project=project,
        user=owner,
        target_url=project.github_repo_url,
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
        readiness_score=95,
    )
    Finding.objects.create(scan=s1, source=Finding.Source.SAST, title="Sample", severity=Finding.Severity.LOW)

    # Stranger blocked with 404 on every endpoint
    client.force_login(stranger)
    assert client.post(reverse("scan_delete", args=[s1.id])).status_code == 404
    assert client.post(reverse("project_delete", args=[project.id])).status_code == 404
    assert client.post(reverse("scan_save_as_project", args=[s1.id]), {"name": "Hack"}).status_code == 404

    # GET requests rejected (405)
    client.force_login(owner)
    assert client.get(reverse("scan_delete", args=[s1.id])).status_code == 405
    assert client.get(reverse("project_delete", args=[project.id])).status_code == 405
    assert client.get(reverse("scan_save_as_project", args=[s1.id])).status_code == 405

    # Dashboard renders Delete buttons for project and scans (no inline onsubmit!)
    dash_html = client.get(reverse("dashboard")).content.decode("utf-8")
    assert f'/projects/{project.id}/delete/' in dash_html
    assert f'/scans/{s1.id}/delete/' in dash_html
    assert "onsubmit=" not in dash_html.lower()
    assert 'id="vs-delete"' in dash_html
    assert 'data-project-name="DeleteMe"' in dash_html
    assert 'data-vs-confirm' not in dash_html

    # Deleting a linked scan from Recent Scans removes the entire Project AND all its scans/findings
    r_del_scan = client.post(reverse("scan_delete", args=[s1.id]), follow=False)
    assert r_del_scan.status_code == 302
    assert not Scan.objects.filter(pk=s1.id).exists()
    assert not Scan.objects.filter(pk=s2.id).exists()
    assert not Project.objects.filter(pk=project.id).exists()
    assert not Finding.objects.filter(scan_id=s1.id).exists()

    # Unlinked scan deletes cleanly on its own; standalone project delete also cascades cleanly
    unlinked = Scan.objects.create(
        user=owner,
        project=None,
        target_url="https://github.com/octocat/Spoon-Knife",
        scan_type=Scan.ScanType.GITHUB,
        status=Scan.Status.COMPLETED,
    )
    assert client.post(reverse("scan_delete", args=[unlinked.id]), follow=False).status_code == 302
    assert not Scan.objects.filter(pk=unlinked.id).exists()

    project2 = Project.objects.create(user=owner, name="DeleteCard")
    s3 = Scan.objects.create(project=project2, user=owner, target_url="https://example.com", scan_type=Scan.ScanType.URL)
    assert client.post(reverse("project_delete", args=[project2.id]), follow=False).status_code == 302
    assert not Project.objects.filter(pk=project2.id).exists()
    assert not Scan.objects.filter(pk=s3.id).exists()
