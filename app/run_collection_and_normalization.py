from app.collectors.collect_cisa_kev import collect_cisa_kev
from app.collectors.collect_urlhaus import collect_urlhaus_recent
from app.normalizers.normalize_cisa_kev import normalize_cisa_kev
from app.normalizers.normalize_urlhaus import normalize_urlhaus


def main() -> None:
    collect_cisa_kev()
    collect_urlhaus_recent()
    normalize_cisa_kev()
    normalize_urlhaus()

    print("[+] Collection and normalization completed.")


if __name__ == "__main__":
    main()
