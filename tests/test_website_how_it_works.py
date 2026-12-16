"""The Render site's page explains how WhiteSwan OS works, above the A.R.T. demo."""

from app.main import app


def _home_html() -> str:
    page = app.test_client().get("/")
    assert page.status_code == 200
    return page.get_data(as_text=True)


def test_how_it_works_section_comes_before_the_art_demo():
    html = _home_html()
    how = html.index('id="how-it-works"')
    demo = html.index('id="proof-title"')
    assert how < demo
    for heading in (
        "How WhiteSwan OS works",
        "Safe Arrest",
        "The risk levels",
        "What every request must pass",
        "How decisions are recorded",
    ):
        assert heading in html[how:demo], heading
    assert "one demo built on top" in html[how:demo]


def test_demo_disclaimers_are_kept():
    html = _home_html()
    assert (
        "The units are simulated. No physical robots or live rescue deployment." in html
    )
    assert "not evidence of current release coverage" in html
