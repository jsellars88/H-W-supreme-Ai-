"""The Render site's page ends with a contact section that links to LinkedIn only."""

import re

from app.main import app

LINKEDIN = "https://www.linkedin.com/in/jake-sellars-739b49374"


def _home_html() -> str:
    page = app.test_client().get("/")
    assert page.status_code == 200
    return page.get_data(as_text=True)


def _contact_section(html: str) -> str:
    start = html.index('id="contact"')
    return html[start : html.index("</section>", start)]


def test_contact_section_comes_after_the_demo_and_archive():
    html = _home_html()
    contact = html.index('id="contact"')
    assert html.index('id="proof-title"') < contact
    assert html.index('id="assurance-archive"') < contact
    assert contact < html.index("</main>")


def test_contact_section_wording_and_linkedin_link():
    section = _contact_section(_home_html())
    assert "Get in touch" in section
    assert "Interested in a pilot? Reach out on LinkedIn." in section
    assert "is the company building WhiteSwan OS" in section
    assert "in development" in section
    assert f'href="{LINKEDIN}"' in section
    assert 'rel="noopener noreferrer"' in section


def test_top_of_page_links_to_contact():
    html = _home_html()
    link = html.index('href="#contact"')
    assert link < html.index('id="how-it-works"')


def test_contact_section_shows_no_email_phone_or_tracking():
    section = _contact_section(_home_html())
    assert "mailto:" not in section
    assert "tel:" not in section
    assert "@" not in section
    assert "utm_" not in section
    assert not re.search(r"\d{3}[-. )]\d{3}[-. ]\d{4}", section)
