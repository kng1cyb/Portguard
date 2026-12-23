#!/usr/bin/env python3
"""Port Guard tarayıcısı. Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sunucuları tarayın."""
import argparse, ipaddress, json, socket, sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone


def portlari_coz(metin):
    portlar = set()
    for parca in metin.split(","):
        bas, _, son = parca.strip().partition("-")
        bas, son = int(bas), int(son or bas)
        if not 1 <= bas <= son <= 65535:
            raise ValueError(f"geçersiz port aralığı: {parca}")
        portlar.update(range(bas, son + 1))
    return sorted(portlar)


def acik_mi(ip, port, sure):
    try:
        with socket.create_connection((ip, port), timeout=sure):
            return True
    except OSError:
        return False


def main():
    a = argparse.ArgumentParser(description="Port Guard TCP port tarayıcısı")
    a.add_argument("hedef", nargs="?", default="127.0.0.1")
    a.add_argument("-p", "--portlar", default="1-1024,1433,2375,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017")
    a.add_argument("-t", "--sure", type=float, default=1.0, help="port başına bekleme (saniye)")
    a.add_argument("-o", "--cikti", default="scan.json")
    a.add_argument("--izinliyim", action="store_true", help="uzak hedef için tarama iznim var")
    s = a.parse_args()

    try:
        portlar = portlari_coz(s.portlar)
        ip = socket.gethostbyname(s.hedef)
    except (ValueError, OSError) as hata:
        sys.exit(f"Hata: {hata}")
    if not ipaddress.ip_address(ip).is_loopback and not s.izinliyim:
        sys.exit("Uzak hedef: sunucu sizinse veya yazılı izniniz varsa --izinliyim ekleyin.")

    with ThreadPoolExecutor(max_workers=100) as havuz:
        sonuc = havuz.map(lambda p: (p, acik_mi(ip, p, s.sure)), portlar)
        acik = [p for p, durum in sonuc if durum]

    rapor = {
        "target": s.hedef,
        "ip": ip,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scanned_count": len(portlar),
        "open_ports": [{"port": p, "protocol": "tcp"} for p in acik],
    }
    with open(s.cikti, "w", encoding="utf-8") as f:
        json.dump(rapor, f, indent=2, ensure_ascii=False)
    print(f"{len(portlar)} port tarandı, açık: {acik or 'yok'} -> {s.cikti}")


if __name__ == "__main__":
    main()
