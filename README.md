# Port Guard

[Türkçe](#türkçe) | [English](#english) | [Site](https://kng1cyb.github.io/Portguard/)

## Türkçe

Port Guard, sunucuda gereksiz yere açık kalan ve risk oluşturabilecek TCP portlarını bulan, nedenini ve nasıl kapatılacağını anlatan savunma amaçlı bir araçtır.

> **Uyarı:** Yalnızca sahibi olduğunuz veya yazılı izin aldığınız sistemleri tarayın.

### Gereksinim

Python 3. Ek paket gerekmez.

### Kullanım

Windows’ta `py`, Linux’ta `python3` yazın. Komutları proje klasöründe çalıştırın.

```bash
py scanner.py                  # bu bilgisayarı tarar, scan.json oluşturur
py analyzer.py scan.json       # report.json oluşturur
```

Ardından [sitede](https://kng1cyb.github.io/Portguard/) **Raporunu görüntüle** bölümünden `report.json` dosyasını seçin. Dosya yalnızca tarayıcınızda okunur.

```bash
py scanner.py SUNUCU_IP --izinliyim    # uzak sunucu
py scanner.py -p 1-65535               # tüm TCP portları
```

İzinli portlar `config.json` dosyasındadır (varsayılan: 22, 80, 443).

### Dosyalar

| Dosya | Görevi |
|---|---|
| `scanner.py` | Açık TCP portlarını bulur |
| `analyzer.py` | İzin listesi ve risk veritabanıyla karşılaştırır |
| `ports.json` | Port açıklamaları ve öneriler (6 dil) |
| `config.json` | İzinli portlar |
| `test_analyzer.py` | Testler: `py -m unittest` |
| `index.html` | Web sitesi ve rapor görüntüleyici |

### Sınırlar

- Yalnızca TCP taranır; UDP taranmaz.
- Varsayılan tarama tüm portları değil, yaygın portları kapsar.
- Servis doğrulaması yapılmaz; servis adı port numarasından tahmin edilir.
- `127.0.0.1` taraması, portun internetten erişilebilir olduğunu göstermez.
- Araç portları kendisi kapatmaz.
- `scan.json` ve `report.json` hassastır; herkese açık yere yüklemeyin.

## English

Port Guard is a defensive tool that finds unnecessarily open, potentially risky TCP ports on a server and explains why they matter and how to close them.

> **Warning:** Only scan systems you own or have written permission to test.

### Requirements

Python 3. No extra packages.

### Usage

Use `py` on Windows and `python3` on Linux. Run the commands in the project folder.

```bash
py scanner.py                  # scans this computer, writes scan.json
py analyzer.py scan.json       # writes report.json
```

Then open the [site](https://kng1cyb.github.io/Portguard/) and choose `report.json` under **View your report**. The file is read only in your browser.

```bash
py scanner.py SERVER_IP --izinliyim    # remote server (flag confirms permission)
py scanner.py -p 1-65535               # all TCP ports
```

Allowed ports are listed in `config.json` (default: 22, 80, 443). Terminal messages are in Turkish.

### Files

| File | Purpose |
|---|---|
| `scanner.py` | Finds open TCP ports |
| `analyzer.py` | Compares them with the allow list and risk database |
| `ports.json` | Port descriptions and advice (6 languages) |
| `config.json` | Allowed ports |
| `test_analyzer.py` | Tests: `py -m unittest` |
| `index.html` | Website and report viewer |

### Limitations

- TCP only; UDP is not scanned.
- The default scan covers common ports, not all of them.
- Services are not verified; names are inferred from the port number.
- Scanning `127.0.0.1` does not show whether a port is reachable from the internet.
- The tool does not close ports itself.
- `scan.json` and `report.json` are sensitive; do not publish them.
