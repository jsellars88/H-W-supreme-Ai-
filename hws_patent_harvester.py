#!/usr/bin/env python3
"""WhiteSwan Research Harvester: public patent intelligence (IN DEVELOPMENT).

Additive Plane II implementation. No patentability, freedom-to-operate,
performance, or authorization conclusion is produced. Data is advisory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

SCHEMA = "wos-patent-observation-1"
EPO_BASE = "https://ops.epo.org/3.2/rest-services"
EPO_TOKEN = "https://ops.epo.org/3.2/auth/accesstoken"
MAX_BYTES = 5 * 1024 * 1024
STATUSES = {"pending", "granted", "expired", "abandoned", "withdrawn", "lapsed", "unknown"}
SOURCES = {
    "google_patents": {"patents.google.com"},
    "epo_ops": {"ops.epo.org"},
    "epo_register": {"register.epo.org", "worldwide.espacenet.com"},
    "uspto": {"patentcenter.uspto.gov", "data.uspto.gov", "ppubs.uspto.gov"},
    "wipo": {"patentscope.wipo.int"},
    "cnipa": {"www.cnipa.gov.cn", "epub.cnipa.gov.cn"},
}
TOPICS = ("dual-medium propulsion", "rotary/disc pumps", "passive fluidics",
          "magnetic drives", "variable geometry", "buoyancy", "thermal circulation",
          "AI governance", "audit and verification", "robotics", "other")

def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()

def encoded(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")

def pub_id(value: str) -> str:
    value = re.sub(r"[ .-]", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{3,16}[A-Z][0-9]{0,2}", value):
        raise ValueError("Publication number must include country and kind code")
    return value

def as_date(value: str) -> str:
    return date.fromisoformat(value).isoformat()

def clean_record(raw: dict) -> dict:
    required = {"publication_id", "title", "source", "source_url", "observed_date",
                "reported_status", "topic"}
    missing = required - raw.keys()
    if missing:
        raise ValueError(f"Missing fields: {sorted(missing)}")
    source, url = raw["source"], urlsplit(raw["source_url"])
    if (source not in SOURCES or url.scheme != "https" or
        url.hostname not in SOURCES[source] or url.username or url.password or
        url.port not in (None, 443)):
        raise ValueError("Unsupported source or URL outside exact HTTPS allowlist")
    status = raw["reported_status"].lower()
    if status not in STATUSES or raw["topic"] not in TOPICS:
        raise ValueError("Unknown status or research topic")
    checked = as_date(raw["observed_date"])
    if not raw["title"].strip():
        raise ValueError("Empty title")
    # Kind codes identify publications, not current enforceability.
    # A pending label is an observation from a source, never our legal determination.
    return {
        "schema": SCHEMA,
        "publication_id": pub_id(raw["publication_id"]),
        "title": raw["title"].strip(),
        "source": source,
        "source_url": raw["source_url"],
        "observed_date": checked,
        "reported_status": status,
        "topic": raw["topic"],
        "publication_date": as_date(raw["publication_date"]) if raw.get("publication_date") else None,
        "priority_date": as_date(raw["priority_date"]) if raw.get("priority_date") else None,
        "applicant": raw.get("applicant", ""),
        "family_id": raw.get("family_id", ""),
        "family_publications": sorted(set(pub_id(x) for x in raw.get("family_publications", []))),
        "cited_publications": sorted(set(pub_id(x) for x in raw.get("cited_publications", []))),
        "claims_text": raw.get("claims_text", ""),
        "claim_note": raw.get("claim_note", ""),
        "legal_events": raw.get("legal_events", []),
        "evidence_grade": "SECONDARY_INDEX" if source == "google_patents" else "OFFICIAL_SOURCE_ATTRIBUTED",
        "review_required": True,
        "maturity": "IN DEVELOPMENT",
        "use_limit": "Research candidate; no legal, physical-performance, or deployment conclusion."
    }

def fingerprint(record: dict) -> str:
    return digest(encoded({k: v for k, v in record.items() if k != "observed_date"}))

class PatentVault:
    """Transactions retain evidence bytes, observations, and changes per publication/source."""
    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS evidence(
            sha256 TEXT PRIMARY KEY, format TEXT NOT NULL, bytes BLOB NOT NULL
          );
          CREATE TABLE IF NOT EXISTS observations(
            id INTEGER PRIMARY KEY, publication_id TEXT NOT NULL,
            source TEXT NOT NULL, observed_date TEXT NOT NULL, recorded_at TEXT NOT NULL,
            fingerprint TEXT NOT NULL, evidence_sha TEXT NOT NULL REFERENCES evidence(sha256),
            payload TEXT NOT NULL, change_fields TEXT NOT NULL,
            acquisition TEXT NOT NULL,
            UNIQUE(publication_id, source, observed_date, fingerprint, evidence_sha)
          );
          CREATE INDEX IF NOT EXISTS idx_patent ON observations(publication_id, source, observed_date, id);
        """)

    def close(self):
        self.db.close()

    def ingest(self, item: dict, evidence: bytes | None = None, acquisition="local_import",
               evidence_format="json") -> str:
        rec = clean_record(item)
        # Local imports hash the supplied record, not a remote webpage.
        evidence = encoded(item) if evidence is None else evidence
        if len(evidence) > MAX_BYTES:
            raise ValueError("Evidence too large")
        evidence_sha = digest(evidence)
        fp = fingerprint(rec)
        with self.db:
            exact = self.db.execute(
                """SELECT id FROM observations WHERE publication_id=? AND source=?
                   AND observed_date=? AND fingerprint=? AND evidence_sha=?""",
                (rec["publication_id"], rec["source"], rec["observed_date"], fp, evidence_sha)
            ).fetchone()
            if exact:
                return "duplicate"
            previous = self.db.execute(
                """SELECT payload FROM observations WHERE publication_id=? AND source=?
                   AND observed_date<=? ORDER BY observed_date DESC,id DESC LIMIT 1""",
                (rec["publication_id"], rec["source"], rec["observed_date"])
            ).fetchone()
            old = json.loads(previous[0]) if previous else {}
            changed = sorted(k for k, v in rec.items()
                             if k != "observed_date" and old.get(k) != v)
            self.db.execute("INSERT OR IGNORE INTO evidence VALUES(?,?,?)",
                            (evidence_sha, evidence_format, evidence))
            self.db.execute("""
              INSERT INTO observations(publication_id,source,observed_date,recorded_at,
                fingerprint,evidence_sha,payload,change_fields,acquisition)
              VALUES(?,?,?,?,?,?,?,?,?)
            """, (rec["publication_id"], rec["source"], rec["observed_date"], now(),
                  fp, evidence_sha, encoded(rec).decode(), json.dumps(changed), acquisition))
        return "new" if not previous else ("changed" if changed else "rechecked")

    def _unpack(self, row):
        result = json.loads(row["payload"])
        result.update(evidence_sha256=row["evidence_sha"],
                      change_fields=json.loads(row["change_fields"]),
                      acquisition=row["acquisition"], recorded_at=row["recorded_at"])
        return result

    def report(self, status=None, query=None):
        rows = self.db.execute("""
          SELECT o.* FROM observations o WHERE o.id=(
            SELECT i.id FROM observations i WHERE i.publication_id=o.publication_id
            AND i.source=o.source ORDER BY i.observed_date DESC,i.id DESC LIMIT 1
          ) ORDER BY o.publication_id,o.source
        """)
        results = [self._unpack(r) for r in rows]
        return [r for r in results if (status is None or r["reported_status"] == status)
                and (not query or query.casefold() in json.dumps(r, ensure_ascii=False).casefold())]

    def history(self, publication):
        return [self._unpack(r) for r in self.db.execute(
            "SELECT * FROM observations WHERE publication_id=? ORDER BY observed_date,id",
            (pub_id(publication),))]

    def verify(self):
        failures = []
        for row in self.db.execute("SELECT * FROM evidence"):
            if digest(row["bytes"]) != row["sha256"]:
                failures.append(row["sha256"])
        for row in self.db.execute("SELECT * FROM observations"):
            if fingerprint(json.loads(row["payload"])) != row["fingerprint"]:
                failures.append(f"observation:{row['id']}")
        return failures

def local_name(element):
    return element.tag.rsplit("}", 1)[-1]

def child(element, name):
    return next((x for x in element if local_name(x) == name), None)

def element_text(element):
    return "".join(element.itertext()).strip() if element is not None else ""

def parse_ops_xml(data: bytes, source_url: str, topic: str, observed_date: str):
    """Parse bibliographic search exchange documents; never infer current legal status."""
    if len(data) > MAX_BYTES or re.search(br"<!DOCTYPE|<!ENTITY", data, re.I):
        raise ValueError("Unsafe or oversized XML")
    root = ET.fromstring(data)
    items = []
    # OPS biblio responses use exchange-document attributes for publication identity.
    for doc in root.iter():
        if local_name(doc) != "exchange-document":
            continue
        country, number, kind = (doc.get(k, "") for k in ("country", "doc-number", "kind"))
        if not all((country, number, kind)):
            continue
        try:
            publication = pub_id(country + number + kind)
        except ValueError:
            continue
        titles = [x for x in doc.iter() if local_name(x) == "invention-title"]
        title = next((element_text(x) for x in titles if x.get("lang") == "en"),
                     element_text(titles[0]) if titles else "")
        if not title:
            continue
        date_raw = ""
        for el in doc.iter():
            if local_name(el) == "publication-reference":
                for ident in el:
                    if ident.get("document-id-type") == "docdb":
                        date_raw = element_text(child(ident, "date"))
                        break
        published = None
        if re.fullmatch(r"[0-9]{8}", date_raw):
            published = as_date(f"{date_raw[:4]}-{date_raw[4:6]}-{date_raw[6:]}")
        items.append({"publication_id": publication, "title": title,
                      "source": "epo_ops", "source_url": source_url,
                      "observed_date": observed_date, "reported_status": "unknown",
                      "topic": topic, "publication_date": published,
                      "family_id": doc.get("family-id", ""),
                      "claim_note": "Bibliographic discovery only; retrieve claims and verify status separately."})
    return items

def epo_search(query, limit, topic, vault):
    """One bounded authenticated OPS CQL search; no redirects, no credential logging."""
    import requests
    key, secret = os.getenv("EPO_OPS_KEY"), os.getenv("EPO_OPS_SECRET")
    if not key or not secret:
        raise ValueError("Set EPO_OPS_KEY and EPO_OPS_SECRET in your environment.")
    if not 1 <= limit <= 25 or not query.strip():
        raise ValueError("Provide CQL query and limit from 1 to 25.")
    token = requests.post(EPO_TOKEN, auth=(key, secret),
                          data={"grant_type": "client_credentials"}, timeout=20,
                          allow_redirects=False)
    if token.status_code != 200:
        raise RuntimeError(f"OPS authentication failed: HTTP {token.status_code}")
    access = token.json()["access_token"]
    url = EPO_BASE + "/published-data/search/biblio"
    with requests.get(url, params={"q": query, "Range": f"1-{limit}"},
                      headers={"Authorization": "Bearer " + access,
                               "Accept": "application/xml"}, timeout=30,
                      stream=True, allow_redirects=False) as response:
        if response.status_code != 200:
            raise RuntimeError(f"OPS search failed: HTTP {response.status_code}")
        chunks, size = [], 0
        for chunk in response.iter_content(65536):
            size += len(chunk)
            if size > MAX_BYTES:
                raise ValueError("OPS response exceeds limit")
            chunks.append(chunk)
        raw = b"".join(chunks)
        records = parse_ops_xml(raw, response.url, topic, date.today().isoformat())
        if not records:
            raise ValueError("No bibliographic exchange documents parsed; inspect query/response format.")
        return [vault.ingest(r, raw, "live_epo_ops", "xml") for r in records]

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="guardian_vault_x/patent_intelligence.sqlite")
    sub = parser.add_subparsers(dest="cmd", required=True)
    ingest = sub.add_parser("ingest", help="Import a JSON list of dated source observations")
    ingest.add_argument("file")
    report = sub.add_parser("report", help="Latest per publication and source")
    report.add_argument("--status", choices=sorted(STATUSES))
    report.add_argument("--query")
    history = sub.add_parser("history")
    history.add_argument("publication")
    sub.add_parser("verify", help="Check stored bytes and observation fingerprints")
    search = sub.add_parser("search", help="Authenticated EPO OPS CQL discovery")
    search.add_argument("cql")
    search.add_argument("--limit", type=int, default=10)
    search.add_argument("--topic", choices=TOPICS, required=True)
    args = parser.parse_args(argv)
    vault = PatentVault(args.db)
    try:
        if args.cmd == "ingest":
            raw = Path(args.file).read_bytes()
            if len(raw) > MAX_BYTES:
                raise ValueError("Import exceeds limit")
            records = json.loads(raw)
            if not isinstance(records, list):
                raise ValueError("Expected a JSON array")
            # Validate everything first; each saved observation is transactional.
            for item in records:
                clean_record(item)
            out = [vault.ingest(item) for item in records]
        elif args.cmd == "report":
            out = vault.report(args.status, args.query)
        elif args.cmd == "history":
            out = vault.history(args.publication)
        elif args.cmd == "verify":
            out = {"integrity_failures": vault.verify(),
                   "warning": "Local hashes are not signatures or proof of source authenticity."}
            print(json.dumps(out, indent=2))
            return int(bool(out["integrity_failures"]))
        else:
            out = epo_search(args.cql, args.limit, args.topic, vault)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, RuntimeError, OSError, KeyError, ET.ParseError, sqlite3.Error) as exc:
        parser.exit(2, f"Patent Harvester: {exc}\n")
    finally:
        vault.close()

if __name__ == "__main__":
    raise SystemExit(main())
