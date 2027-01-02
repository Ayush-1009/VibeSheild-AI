import pytest


def test_healthz_endpoint(client):
    response = client.get("/healthz/")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "service": "vibeshield-web"}


@pytest.mark.django_db
def test_external_scripts_have_integrity_and_cors(client):
    from bs4 import BeautifulSoup
    from base64 import b64decode

    page = BeautifulSoup(client.get("/").content, "html.parser")
    assets = page.select('script[src^="https://"], link[href^="https://cdn.jsdelivr.net"]')
    assert len(assets) == 9
    assert not page.select('script[src*="chart.js@"]')
    for tag in assets:
        assert tag["crossorigin"] == "anonymous"
        algorithm, digest = tag["integrity"].split("-", 1)
        assert algorithm == "sha384"
        assert len(b64decode(digest, validate=True)) == 48
    assert "dompurify@3.5.2/" in str(page)
