from urllib.parse import urlparse

from app.normalizers.schema import NormalizedIOC
from app.utils.file_io import read_jsonl, write_jsonl


INPUT_PATH = "data/raw/urlhaus_recent.jsonl"
OUTPUT_PATH = "data/normalized/urlhaus_normalized.jsonl"


def parse_tags(raw_tags: str | None) -> list[str]:
    if not raw_tags:
        return []

    return [
        tag.strip().lower()
        for tag in raw_tags.replace(",", " ").split()
        if tag.strip()
    ]


def normalize_urlhaus() -> None:
    raw_records = read_jsonl(INPUT_PATH)
    normalized = []

    for item in raw_records:
        url = item.get("url")

        if not url:
            continue

        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        tags = parse_tags(item.get("tags"))
        threat = item.get("threat") or "malware_url"

        url_record = NormalizedIOC(
            source="urlhaus",
            ioc_type="url",
            ioc_value=url,
            first_seen=item.get("dateadded"),
            confidence=80,
            risk_score=75,
            tags=tags + ["urlhaus", threat],
            malware_family=None,
            threat_type=threat,
            raw=item,
        )
        normalized.append(url_record.model_dump())

        if domain:
            domain_record = NormalizedIOC(
                source="urlhaus",
                ioc_type="domain",
                ioc_value=domain,
                first_seen=item.get("dateadded"),
                confidence=75,
                risk_score=70,
                tags=tags + ["urlhaus", "extracted_domain"],
                threat_type=threat,
                raw=item,
            )
            normalized.append(domain_record.model_dump())

    write_jsonl(OUTPUT_PATH, normalized)

    print(f"[+] Normalized {len(normalized)} URLhaus URL/domain records to {OUTPUT_PATH}")


if __name__ == "__main__":
    normalize_urlhaus()
