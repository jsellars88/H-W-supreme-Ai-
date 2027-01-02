# Research Harvester — patent intelligence (v1 draft)

**WOS-CONST-3.2 · Plane II (Knowledge & Reality) · IN DEVELOPMENT**

This is an additive lane, not a new Plane, a constitutional amendment, a
Guardian Vault X integration, or a promoted physical implementation.
Original academic and regulatory research flags remain unchanged.

## Run

From the repository root (Python 3.10+):

```sh
python hws_research_harvester_pro.py patents ingest research/patent_seed_2026-12-26.json
python hws_research_harvester_pro.py patents report --status pending
python hws_research_harvester_pro.py patents history US20260049614A1
python hws_research_harvester_pro.py patents verify
```

The standalone equivalent is `python hws_patent_harvester.py`. Put
`--db PATH` before the subcommand for a distinct database. The default
`guardian_vault_x/patent_intelligence.sqlite` is a local Plane II store,
not a signed constitutional audit ledger. It must not be committed.

### Official worldwide discovery

Register an application at https://developers.epo.org/ and provide its
credentials as environment variables `EPO_OPS_KEY` and `EPO_OPS_SECRET`.
Never commit or paste credentials into output. Install `requests`
if it is not already available.

```sh
python hws_patent_harvester.py search 'ti="Tesla valve"' --topic "passive fluidics" --limit 10
```

The adapter requests a single bounded OPS v3.2 bibliographic search using
OAuth; it stores response bytes, source URL, publication identifier,
available public metadata and an **unknown** legal status. It does not
infer pending from an A-kind code. The access path follows the EPO
developer documentation:
- https://www.epo.org/en/searching-for-patents/data/web-services/ops
- https://link.epo.org/web/web-services/ops/June2024_%20ops_swagger.pdf

**Not yet tested against a live authenticated API.** The parser was tested
against a synthetic XML fixture. No scheduled job, multi-page scanning, or
automatic legal-event/family/claim retrieval is active. Respect OPS terms
and rate limits when running repeated searches:
https://www.epo.org/en/service-support/faq/searching-patents/open-patent-services/general-information/are-there-any

### Status and claim monitoring

Capture a JSON array with dated observations from supported sources
(Google Patents, EPO OPS/register, USPTO, WIPO, CNIPA). Example fields:
```json
[{
  "publication_id": "US20260049614A1",
  "title": "Tapered rotary disc pump",
  "source": "google_patents",
  "source_url": "https://patents.google.com/patent/US20260049614A1/en",
  "observed_date": "2026-12-26",
  "reported_status": "pending",
  "topic": "rotary/disc pumps"
}]
```
Optional fields: publication_date, priority_date, applicant, family_id,
family_publications, cited_publications, claims_text, claim_note, legal_events.
The importer tracks pending, granted, expired, abandoned, withdrawn, lapsed,
unknown. Permitted topics include governance, pumps, propulsion, robotics and
verification. A changed record is a new observation, not an overwrite;
conflicting sources coexist. The latest per publication/source is selected by
observation date and insertion order. Re-import unchanged observations on a
new date to capture rechecks.

A source label and URL are attribution only. Local imports hash the input
record, not the remote document; independent check required. The seed six
records are secondary-index candidate observations from December 26, 2026,
not status certificates or copies of patent claims. Related publications
listed in the seed are research leads, not complete family coverage.
Jurisdiction and patent family need review before commercial use.

Claims may change; do not treat descriptions as claim scope. No patentability,
freedom-to-operate, ownership, or enforceability advice is generated.
Publication does not prove performance. Unpublished applications may be
unavailable. No design is auto-adopted from a patent.

## Tests

```sh
python -m unittest discover -s tests -p test_patent_harvester.py -v
```

Local execution: 11 tests passed (duplicate, status change, claims/family/citation
change, conflict retention, out-of-order data, HTTPS allowlist, validation,
hash alteration detection, rechecks, XML parse and entity rejection).
Seed import: six pending candidates; evidence hash check returned no failures.
Hashes verify consistency of stored bytes/fingerprints, not authenticity,
completeness, signing, truncation resistance or independent reproduction.

## Next engineering gates

1. Live OPS credentialed smoke test; handle response variants, throttles and errors.
2. Official legal-status/family/claim adapters; independent reviewer and evidence binding.
3. Add record refresh cadence and source failure logs; measure recall and false matches.
4. Human-reviewed export to Guardian Vault X as evidence, separately from knowledge state.
5. Only then consider integrations with OmniSim and existing Friday briefings.

Physical hardware remains ASPIRATIONAL. No constitutional or deployment change.
