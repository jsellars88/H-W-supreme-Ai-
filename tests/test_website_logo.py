"""The Render site's page shows the H&WS shield logo and serves its icons."""

from app.main import app


def test_home_page_shows_shield_logo_and_icons():
    client = app.test_client()
    page = client.get("/")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert '/static/hws-logo.webp' in html
    assert 'alt="Holmes &amp; Watson Supreme AI Ecosystem"' in html
    for name in ("favicon.ico", "favicon-32.png", "apple-touch-icon.png"):
        assert f"/static/{name}" in html


def test_logo_and_icon_files_are_served():
    client = app.test_client()
    for name, kind in (
        ("hws-logo.webp", "image/webp"),
        ("favicon-32.png", "image/png"),
        ("apple-touch-icon.png", "image/png"),
        ("favicon.ico", "image/"),
    ):
        response = client.get(f"/static/{name}")
        assert response.status_code == 200, name
        assert response.mimetype.startswith(kind), (name, response.mimetype)
        assert len(response.get_data()) > 0
        response.close()
