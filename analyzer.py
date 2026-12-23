#!/usr/bin/env python3
"""Analyze Port Guard scanner output against an allowlist and port risk database."""
import argparse
import json
import sys
from pathlib import Path


class AnalyzerError(Exception):
    """Raised for invalid input files or schemas."""


def load_json(path, label):
    path = Path(path)
    if not path.is_file():
        raise AnalyzerError(f"{label} dosyası bulunamadı: {path}")
    try:
        with path.open("r", encoding="utf-8-sig") as handle:
            return json.load(handle)
    except json.JSONDecodeError as exc:
        raise AnalyzerError(
            f"{label} JSON biçimi bozuk ({path}, satır {exc.lineno}, sütun {exc.colno}): {exc.msg}"
        ) from exc
    except OSError as exc:
        raise AnalyzerError(f"{label} dosyası okunamadı ({path}): {exc}") from exc


def validate_scan(scan):
    if not isinstance(scan, dict):
        raise AnalyzerError("scan.json kök değeri bir JSON nesnesi olmalıdır.")
    for key in ("target", "scanned_at", "open_ports"):
        if key not in scan:
            raise AnalyzerError(f"scan.json içinde zorunlu alan eksik: {key}")
    if not isinstance(scan["target"], str) or not isinstance(scan["scanned_at"], str):
        raise AnalyzerError("scan.json target ve scanned_at alanları metin olmalıdır.")
    if not isinstance(scan["open_ports"], list):
        raise AnalyzerError("scan.json open_ports alanı liste olmalıdır.")
    for index, item in enumerate(scan["open_ports"]):
        if not isinstance(item, dict) or "port" not in item:
            raise AnalyzerError(f"open_ports[{index}] geçerli bir port nesnesi değil.")
        port = item["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise AnalyzerError(f"open_ports[{index}].port 1-65535 aralığında tam sayı olmalıdır.")


def validate_config(config):
    if not isinstance(config, dict) or not isinstance(config.get("allowed_ports"), list):
        raise AnalyzerError("config.json biçimi hatalı: allowed_ports bir liste olmalıdır.")
    for index, port in enumerate(config["allowed_ports"]):
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise AnalyzerError(f"config.json allowed_ports[{index}] 1-65535 aralığında tam sayı olmalıdır.")


def validate_ports(ports):
    if not isinstance(ports, dict):
        raise AnalyzerError("ports.json kök değeri bir JSON nesnesi olmalıdır.")
    for key, record in ports.items():
        if not isinstance(key, str) or not key.isdigit() or not 1 <= int(key) <= 65535:
            raise AnalyzerError(f"ports.json geçersiz port anahtarı: {key!r}")
        if not isinstance(record, dict):
            raise AnalyzerError(f"ports.json {key} kaydı nesne olmalıdır.")
        if not isinstance(record.get("service"), str):
            raise AnalyzerError(f"ports.json {key}.service metin olmalıdır.")
        if record.get("risk") not in ("low", "medium", "high"):
            raise AnalyzerError(f"ports.json {key}.risk low, medium veya high olmalıdır.")
        for field in ("description", "fix"):
            value = record.get(field)
            if not isinstance(value, dict):
                raise AnalyzerError(f"ports.json {key}.{field} nesne olmalıdır.")
            if any(not isinstance(k, str) or not isinstance(v, str) for k, v in value.items()):
                raise AnalyzerError(f"ports.json {key}.{field} yalnızca metin anahtar/değer içermelidir.")


def analyze(scan, config, ports):
    validate_scan(scan)
    validate_config(config)
    validate_ports(ports)

    allowed_set = set(config["allowed_ports"])
    findings = []
    seen = set()

    for item in scan["open_ports"]:
        port = item["port"]
        if port in seen:
            continue
        seen.add(port)
        record = ports.get(str(port))
        if record is None:
            service, risk, description, fix = "unknown", "medium", {}, {}
        else:
            service = record["service"]
            risk = record["risk"]
            description = record["description"]
            fix = record["fix"]

        is_allowed = port in allowed_set
        findings.append({
            "port": port,
            "service": service,
            "allowed": is_allowed,
            "risk": risk,
            "description": description,
            "fix": fix
        })

    allowed_count = sum(1 for finding in findings if finding["allowed"])
    unexpected_count = len(findings) - allowed_count
    return {
        "target": scan["target"],
        "scanned_at": scan["scanned_at"],
        "summary": {
            "open": len(findings),
            "allowed": allowed_count,
            "unexpected": unexpected_count
        },
        "findings": findings
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Port Guard scan.json analiz aracı")
    parser.add_argument("scan", nargs="?", default="scan.json", help="Tarayıcı çıktısı (varsayılan: scan.json)")
    parser.add_argument("-c", "--config", default="config.json", help="İzin listesi JSON dosyası")
    parser.add_argument("-p", "--ports", default="ports.json", help="Port risk veritabanı JSON dosyası")
    parser.add_argument("-o", "--output", default="report.json", help="Rapor dosyası (varsayılan: report.json)")
    args = parser.parse_args(argv)

    try:
        scan = load_json(args.scan, "scan.json")
        config = load_json(args.config, "config.json")
        ports = load_json(args.ports, "ports.json")
        report = analyze(scan, config, ports)
        output_path = Path(args.output)
        try:
            with output_path.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(report, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
        except OSError as exc:
            raise AnalyzerError(f"report.json yazılamadı ({output_path}): {exc}") from exc

        summary = report["summary"]
        print(f"Port Guard raporu: {report['target']}")
        print(f"Açık port: {summary['open']}")
        print(f"İzinli: {summary['allowed']}")
        print(f"Beklenmeyen: {summary['unexpected']}")
        for finding in report["findings"]:
            status = "ALLOW" if finding["allowed"] else "UNEXPECTED"
            print(f"  {finding['port']:>5}/tcp  {finding['service']:<22} {finding['risk']:<6} {status}")
        print(f"Rapor yazıldı: {output_path}")
        return 0
    except AnalyzerError as exc:
        print(f"HATA: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
