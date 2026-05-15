import csv
import io
import zipfile

import requests

from app.utils.file_io import write_jsonl


URLHAUS_CSV = "https://urlhaus.abuse.ch/downloads/csv_recent/"
OUTPUT_PATH = "data/raw/urlhaus_recent.jsonl"


def collect_urlhaus_recent() -> None:
    print("[+] Downloading URLhaus recent malicious URL feed...")

    response = requests.get(URLHAUS_CSV, timeout=60)
    response.raise_for_status()

    decoded = response.text.splitlines()

    lines = [line for line in decoded if not line.startswith("#")]

    reader = csv.DictReader(lines)
    records = []

    for row in reader:
        records.append(
            {
                "id": row.get("id"),
                "dateadded": row.get("dateadded"),
                "url": row.get("url"),
                "url_status": row.get("url_status"),
                "threat": row.get("threat"),
                "tags": row.get("tags"),
                "urlhaus_link": row.get("urlhaus_link"),
                "reporter": row.get("reporter"),
                "source": "urlhaus",
            }
        )

    write_jsonl(OUTPUT_PATH, records)

    print(f"[+] Saved {len(records)} URLhaus records to {OUTPUT_PATH}")


if __name__ == "__main__":
    collect_urlhaus_recent()
