import json
import tempfile
import unittest
from pathlib import Path
from hws_patent_harvester import PatentVault, clean_record, parse_ops_xml

def observation(**overrides):
    return dict(publication_id="US20260049614A1", title="Tapered rotary disc pump",
                source="google_patents",
                source_url="https://patents.google.com/patent/US20260049614A1/en",
                observed_date="2026-12-26", reported_status="pending",
                topic="rotary/disc pumps", **overrides) if not overrides else {
                    **observation(), **overrides}

class PatentTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.vault = PatentVault(str(Path(self.directory.name)/"data.sqlite"))

    def tearDown(self):
        self.vault.close()
        self.directory.cleanup()

    def test_duplicate(self):
        self.assertEqual(self.vault.ingest(observation()), "new")
        self.assertEqual(self.vault.ingest(observation()), "duplicate")
        self.assertEqual(len(self.vault.history("US20260049614A1")), 1)

    def test_status_change_preserves_original(self):
        self.vault.ingest(observation())
        self.assertEqual(self.vault.ingest(observation(observed_date="2026-12-27",
                             reported_status="granted")), "changed")
        self.assertEqual(self.vault.report("granted")[0]["reported_status"], "granted")
        self.assertEqual(len(self.vault.report("pending")), 0)
        self.assertEqual([r["reported_status"] for r in self.vault.history("US20260049614A1")],
                         ["pending", "granted"])

    def test_family_claim_and_citation_changes(self):
        self.vault.ingest(observation())
        self.vault.ingest(observation(claims_text="Test fixture claim text",
                                      family_publications=["WO2026102517A2"], cited_publications=["US1061142A"]))
        self.assertTrue({"claims_text", "family_publications", "cited_publications"} <= set(
            self.vault.history("US20260049614A1")[-1]["change_fields"]))

    def test_conflicting_source_observations_retained(self):
        self.vault.ingest(observation())
        self.vault.ingest(observation(source="epo_ops", source_url="https://ops.epo.org/test",
                                      reported_status="unknown"))
        self.assertEqual(len(self.vault.report()), 2)

    def test_older_import_does_not_replace_latest(self):
        self.vault.ingest(observation(observed_date="2026-12-28", reported_status="granted"))
        self.vault.ingest(observation())
        self.assertEqual(self.vault.report()[0]["reported_status"], "granted")

    def test_url_allowlist(self):
        for url in ["http://patents.google.com/patent/test", "https://patents.google.com.evil.test/",
                    "https://host.example/", "https://user@patents.google.com/"]:
            with self.assertRaises(ValueError):
                clean_record(observation(source_url=url))

    def test_status_and_date_validation(self):
        for changes in [{"reported_status":"probably pending"}, {"observed_date":"yesterday"},
                        {"publication_id":"US20260049614"}, {"topic":"fake"}]:
            with self.assertRaises(ValueError):
                clean_record(observation(**changes))

    def test_hash_check(self):
        self.vault.ingest(observation())
        self.assertEqual(self.vault.verify(), [])
        self.vault.db.execute("UPDATE evidence SET bytes=?", (b"corrupted",))
        self.assertEqual(len(self.vault.verify()), 1)

    def test_recheck_updates_date(self):
        self.vault.ingest(observation())
        self.assertEqual(self.vault.ingest(observation(observed_date="2026-12-27")), "rechecked")
        self.assertEqual(self.vault.report()[0]["observed_date"], "2026-12-27")

    def test_ops_parser_never_inferrs_pending(self):
        xml = b'''<ops:world-patent-data xmlns:ops="http://ops.epo.org" xmlns="http://www.epo.org/exchange">
          <exchange-document country="US" doc-number="20260049614" kind="A1" family-id="123">
           <bibliographic-data><publication-reference><document-id document-id-type="docdb">
            <country>US</country><doc-number>20260049614</doc-number><kind>A1</kind><date>20260219</date>
           </document-id></publication-reference><invention-title lang="en">Fixture title</invention-title>
           </bibliographic-data></exchange-document></ops:world-patent-data>'''
        items = parse_ops_xml(xml, "https://ops.epo.org/search", "rotary/disc pumps", "2026-12-26")
        self.assertEqual(items[0]["reported_status"], "unknown")
        self.assertEqual(items[0]["publication_date"], "2026-02-19")
        self.assertEqual(items[0]["family_id"], "123")
        self.vault.ingest(items[0], xml, "live_epo_ops", "xml")
        self.assertEqual(self.vault.verify(), [])

    def test_xml_entities_rejected(self):
        with self.assertRaises(ValueError):
            parse_ops_xml(b'<!DOCTYPE x [<!ENTITY xx "no">]><x/>',
                          "https://ops.epo.org/search","other","2026-12-26")

if __name__ == "__main__":
    unittest.main()
