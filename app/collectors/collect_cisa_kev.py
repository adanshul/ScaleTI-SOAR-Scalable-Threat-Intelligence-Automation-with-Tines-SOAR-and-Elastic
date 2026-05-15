import requests
from app.utils.file_io import write_json


CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OUTPUT_PATH = "data/raw/cisa_kev.json"


def collect_cisa_kev() -> None:
    print("[+] Downloading CISA KEV catalog...")

    response = requests.get(CISA_KEV_URL, timeout=30)
    response.raise_for_status()

    data = response.json()

    write_json(OUTPUT_PATH, data)

    vulnerabilities = data.get("vulnerabilities", [])
    print(f"[+] Saved {len(vulnerabilities)} CISA KEV records to {OUTPUT_PATH}")


if __name__ == "__main__":
    collect_cisa_kev()
