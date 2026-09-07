# 🧪 AEGIS Testing Guide

> Panduan resmi untuk tester/reviewer sebelum approve PR.
> Referensi saat ini: v1.8.0 (baseline & diff mode) — 5 layer + pre-commit hook + GitHub Action + HTML report + baseline.

---

## 0. Setup

```powershell
git fetch origin
git checkout origin/main
pip install -e ".[dev]"

# Folder kerja untuk test manual (pakai key PALSU saja!)
mkdir C:\tmp\aegis-test; cd C:\tmp\aegis-test

# Fixture dirakit runtime — source/docs tidak pernah memuat key utuh
# (GitHub Push Protection menolak push jika ada string berpola key asli)
$key = "sk-proj-" + ("a" * 20) + "T3Bl" + "bkFJ" + ("b" * 11)
'OPENAI_KEY = "' + $key + '"' | Out-File app.py
"flask>=1.0" | Out-File requirements.txt   # medium: unpinned dependency
```

⚠️ **Aturan penting:** hanya gunakan key palsu/dummy. Fixture key berpola asli
**tidak boleh di-commit** — GitHub Push Protection akan menolak push
(sudah terjadi sekali; fixture di unit test dirakit runtime untuk alasan ini).

---

## A. Test Otomatis (wajib, ±1 menit)

| Perintah | Kriteria lulus |
|----------|----------------|
| `pytest -v` | **227 passed**, 0 failed |
| `ruff check src/ tests/` | `All checks passed!` |
| `mypy src/` | `Success: no issues found in 17 source files` |

Peta file test:

| File | Cakupan |
|------|---------|
| `tests/test_models.py` | Finding, ScanResult, Severity |
| `tests/test_config.py` | Loader YAML, merge defaults, helper severity |
| `tests/test_secrets.py` | Semua pola secrets + layer config-aware |
| `tests/test_dependencies.py` | Parser requirements / package-lock / pyproject |
| `tests/test_patterns.py` | Layer 3: SQLi / XSS / deserialization / eval-exec / shell |
| `tests/test_configuration.py` | Layer 4: debug mode / CORS / TLS verify / session-CSRF / exposure / JWT none |
| `tests/test_infrastructure.py` | Layer 5: Docker / K8s / GitHub Actions / Terraform-CloudFormation |
| `tests/test_scorer.py` | Rumus risk score |
| `tests/test_cli.py` | CLI end-to-end: exit codes, format, config, init |
| `tests/test_html_report.py` | HTML report: struktur, escaping, filter severity, output CLI |
| `tests/test_baseline.py` | Baseline: fingerprint, save/load, compare/diff, `--fail-on regression`, CLI wiring |

### CI GitHub Actions

Cek tab **Checks** pada PR — workflow `test.yml` menjalankan pytest + ruff +
mypy pada Python **3.10 / 3.12 / 3.14** (ubuntu-latest). Ketiga matrix harus
hijau sebelum merge.

---

## B. Test Manual — Acceptance (9 skenario)

Jalankan dari `C:\tmp\aegis-test`. Catat hasil aktual vs ekspektasi di kolom
kanan; semua harus cocok.

| # | Skenario | Perintah | Ekspektasi |
|---|----------|----------|------------|
| 1 | Deteksi pola baru | `aegis scan .` | `[!] CRITICAL (1)` → *OpenAI API Key* di `app.py:1`; juga ada `[!] HIGH` unpinned… lihat #2 |
| 2 | Exit code mode auto | `$LASTEXITCODE` setelah #1 | `2` (karena ada CRITICAL) |
| 3 | Threshold CI | `aegis scan --fail-on high .` → `$LASTEXITCODE` | `1` — critical ≥ high lolos threshold |
| 4 | Non-fail | `aegis scan --fail-on never .` → `$LASTEXITCODE` | selalu `0`, laporan tetap tampil penuh |
| 5 | Filter severity | `aegis scan --min-severity high .` | finding MEDIUM (unpinned) tidak tampil; muncul *"below 'high' threshold"* |
| 6 | Config disable layer | `cd` ke folder lain → `aegis init` → ubah blok `dependencies:` menjadi `enabled: false` → `aegis scan --config aegis.yaml C:\tmp\aegis-test` | tidak ada lagi *"Unpinned Dependency"*; layer `dependencies` tidak masuk daftar *Layers run* |
| 7 | Init anti-timpa | `aegis init` dua kali di folder yang sama | panggilan kedua error (`already exists`), file lama tidak berubah |
| 8 | SARIF valid | `aegis scan --format sarif . > out.sarif` | JSON valid: `"version": "2.1.0"`, `"tool": "AEGIS"`, `"results"` berisi ≥1 entry dengan `locations` |
| 9 | Bug fix max_file_size | `'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"' | Out-File big.py` lalu tambahkan padding komentar sampai >1 MB → `aegis scan .` | `big.py` dilewati; `app.py` tetap terdeteksi |

### Skenario tambahan v1.7.0 (HTML report)

```powershell
# Generate HTML report
aegis scan --format html . > out.html
```

Ekspektasi:
- `out.html` dimulai `<!DOCTYPE html>` dan memuat *"AEGIS Security Scan Report"*.
- Ada elemen *risk score gauge* (class `score-badge` + `bar-fill`) dan *finding cards*
  (class `finding-card`) berisi title, lokasi, evidence, dan fix.
- Buka di browser — semuanya render tanpa file eksternal (CSS inline).
- `--min-severity high .` → finding MEDIUM tidak tampil di HTML, muncul *"finding(s)
  below 'high' threshold - nothing to display."*
- Redisplay aman di console Windows (tidak ada `UnicodeEncodeError`) — output
  HTML sengaja bebas karakter non-ASCII agar bisa di-echo di encoding cp1252.

### Skenario tambahan v1.8.0 (baseline & diff mode)

```powershell
# 1. Save baseline dari project bersih
aegis scan --save-baseline baseline.json .
#    -> baseline.json dibuat, memuat "score" + "findings": []

# 2. Tambahkan finding baru
'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"' | Out-File secret.py

# 3. Diff vs baseline — hanya finding baru yang muncul
aegis scan --baseline baseline.json .
#    -> header "Baseline diff: score 10.0 -> 0.0 | 1 new, 0 removed | REGRESSED"
#    -> hanya finding AWS yang tampil (finding baseline lama tidak dimunculkan)

# 4. Fail on regression (exit 1 karena score turun)
aegis scan --baseline baseline.json --fail-on regression .
#    -> $LASTEXITCODE = 1

# 5. Baseline tidak tepat yang sama -> tidak regressed (exit 0)
#    hapus secret.py, lalu: aegis scan --baseline baseline.json --fail-on regression .
#    -> "| 0 new ... | OK", $LASTEXITCODE = 0
```

Ekspektasi: baseline JSON roundtrip benar; `--baseline` hanya menampilkan
finding yang *baru* (lokasi/title/layer tidak ada di baseline); `--fail-on
regression` exit non-zero hanya saat skor turun dari baseline.

### Skenario tambahan v1.2.0 (Layer 3: code-patterns)

```powershell
'import os; os.system("ping " + host)'        | Out-File shell.py
'sql = "SELECT * FROM users WHERE id=" + uid' | Out-File sqli.py
'data = pickle.loads(payload)'                | Out-File deser.py
aegis scan --layer code-patterns .
```

Ekspektasi: tiga file terdeteksi (*os.system Call*, *SQL Injection via String
Concatenation*, *Unsafe Pickle Deserialization*), semuanya HIGH, exit code `1`
(tidak ada critical dari Layer 3). File `.md` berisi teks `eval(x)` **tidak**
terdeteksi — layer hanya memindai ekstensi source code.

### Skenario tambahan v1.3.0 (Layer 4: configuration)

```powershell
'DEBUG = True'                                  | Out-File settings.py
'response["Access-Control-Allow-Origin"] = "*" | Out-File cors.py
'requests.get(url, verify=False)'               | Out-File tls.py
'ALLOWED_HOSTS = ['"'"'*'"'"']'                 | Out-File hosts.py
aegis scan --layer configuration .
```

Ekspektasi: keempat file terdeteksi (*Debug Mode Enabled in Settings*,
*Wildcard CORS Header*, *TLS Verification Disabled (requests)*,
*Wildcard Allowed Hosts*). Debug/CORS/TLS MEDIUM–HIGH, `ALLOWED_HOSTS` HIGH,
exit code `1`. File `catatan.md` berisi `debug: true` **tidak** terdeteksi
— layer hanya memindai config/source/dotfile (`.env*`, `.gitconfig`).

Contoh bikin big.py >1MB:

```powershell
'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"' | Out-File big.py
("# " + ("x" * 100)) * 11000 | Out-File -Append big.py
(Get-Item big.py).Length    # pastikan > 1048576
```

Validasi SARIF tanpa upload:

```powershell
Get-Content out.sarif | python -m json.tool | Select-Object -First 10
```

---

## C. Checklist Regresi (perilaku lama tidak boleh berubah)

- [ ] Scan project bersih → exit `0`, tulisan `[OK] No security issues found!`
- [ ] Ada findings non-critical saja → exit `1`
- [ ] Ada CRITICAL → exit `2` *(mode auto = default, sama seperti v0.1.0)*
- [ ] `aegis scan --format json .` → JSON memuat `"tool": "aegis"` dan `"version": "..."` (baru di v1.1, tapi struktur findings tidak berubah)
- [ ] Scan project nyata (misal repo web internal) tetap selesai < 30s tanpa crash

---

## D. Setelah Semua Hijau

1. Approve PR/branch fitur
2. Merge ke `main` (merge commit `--no-ff` — histori branch tetap terlihat)
3. Tag release: `git tag vX.Y.Z && git push origin main --tags`
4. Centang checklist status di catatan Obsidian `Projact/AEGIS/vX.Y.Z.md`

---

## Menambah Skenario Baru

Test manual baru sebaiknya selalu disertai unit test permanen:

1. Tambah test di `tests/test_*.py` sesuai area
2. Jalankan `pytest -v` sampai hijau
3. Update tabel di atas + `CHANGELOG.md`

> *"Audit yourself before someone else does."* — Project 001
