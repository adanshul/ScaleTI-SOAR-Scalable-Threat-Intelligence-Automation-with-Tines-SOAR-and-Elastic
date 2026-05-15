from app.normalizers.schema import NormalizedIOC
from app.utils.file_io import read_json, write_jsonl


INPUT_PATH = "data/raw/cisa_kev.json"
OUTPUT_PATH = "data/normalized/cisa_kev_normalized.jsonl"


def normalize_cisa_kev() -> None:
    data = read_json(INPUT_PATH)
    vulnerabilities = data.get("vulnerabilities", [])

    normalized = []

    for item in vulnerabilities:
        cve_id = item.get("cveID")

        if not cve_id:
            continue

        record = NormalizedIOC(
            source="cisa_kev",
            ioc_type="cve",
            ioc_value=cve_id,
            first_seen=item.get("dateAdded"),
            confidence=95,
            risk_score=90,
            tags=[
                "known_exploited",
                "cisa_kev",
                item.get("vendorProject", "unknown_vendor"),
                item.get("product", "unknown_product"),
            ],
            cve=cve_id,
            kev_match=True,
            threat_type="known_exploited_vulnerability",
            raw=item,
        )

        normalized.append(record.model_dump())

    write_jsonl(OUTPUT_PATH, normalized)

    print(f"[+] Normalized {len(normalized)} CISA KEV records to {OUTPUT_PATH}")


if __name__ == "__main__":
    normalize_cisa_kev()
