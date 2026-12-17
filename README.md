# DomainX Pro

**Advanced Domain & Network Intelligence** - a native Windows desktop application (Python 3.12, PySide6/Qt6) developed by Hossein.

Enter a domain or URL and DomainX Pro runs independent, real analyses: RDAP/WHOIS registration data, DNS records (with SPF/DMARC/DKIM and DNSSEC presence), HTTP/TLS details, security headers, technology fingerprinting, hosting/ASN/geolocation, ICMP/TCP/HTTP diagnostics, repeated performance measurements, PDF/JSON/CSV/TXT reports and local SQLite history. The whole UI is in English.

## Run from source

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Run the tests: `pip install -r requirements-dev.txt` then `python -m pytest -q`.

## Build DomainX-Pro.exe

### Automatically with GitHub Actions
1. Create a GitHub repository and upload the project **keeping the folder structure** (see below).
2. Open the **Actions** tab (enable workflows if GitHub asks).
3. The workflow `Build DomainX Pro (Windows)` runs on every push to `main`, or choose it and click **Run workflow** (`workflow_dispatch`).
4. When it is green, open the run and download the artifact **DomainX-Pro-exe** (a ZIP containing `DomainX-Pro.exe`).
5. Unzip and double-click `DomainX-Pro.exe`. Python is not required on the target PC and no administrator rights are needed.

An optional per-user installer (`DomainX-Pro-Setup.exe`, Inno Setup) is built as a second job (`continue-on-error`); it never replaces the standalone EXE.

### Locally
Run `build.bat` on Windows. The result is `dist\DomainX-Pro.exe`.

## Project layout

```
main.py                      entry point (also supports --selftest for CI)
app/core/                    settings, paths, logging, analysis orchestrator, summary builder, presenters
app/services/                dns, rdap, whois, http, ssl, tech, hosting, network, performance
app/workers/                 QThread workers (GUI never blocks)
app/database/                SQLite history
app/reports/                 TXT / JSON / CSV / HTML (PDF) report generation
app/ui/, app/widgets/        main window, pages, reusable widgets
app/themes/                  design system (dark / light QSS)
assets/icons/                app.ico, app.png
tests/                       pytest suite (mocked, no live websites needed)
.github/workflows/           build-windows.yml
installer/                   optional Inno Setup script
```

## Data sources and honesty notes

- Registration data: RDAP (IANA bootstrap) first, WHOIS (port 43) fallback. `.ir` has no public RDAP service in the IANA bootstrap, so `.ir` uses the WHOIS fallback (`whois.nic.ir`); its output format may change and unparseable responses are reported as unavailable. Redacted data is shown as "Redacted for Privacy" or "Not Publicly Available"; nothing is invented.
- Geolocation/ASN: the free `ipwho.is` service (no API key) with Team Cymru DNS as ASN fallback. Geolocation is approximate. Only IP addresses are sent to ipwho.is.
- Technology detection uses only public headers, markup, asset URLs and cookies and labels results Detected / Likely / Not Detected.
- Performance and latency are measured from **your** computer and network.
- Ping and traceroute call the Windows `ping` / `tracert` programs. A failed ping does not mean a site is offline.
- DNSSEC: DS/DNSKEY presence is reported; signatures are not validated.
- History does not store registrant or contact details.
- Settings: `%APPDATA%\DomainX-Pro\settings.json`; history: `%APPDATA%\DomainX-Pro\history.db`; logs: `%APPDATA%\DomainX-Pro\logs`.
- No API keys are required or stored. Use only on domains you are permitted to test; request rates are deliberately low.

## Troubleshooting packaging

| Problem | Fix |
|---|---|
| `ModuleNotFoundError` in the EXE | Add `--hidden-import <module>` or `--collect-submodules <package>` to the PyInstaller command in the workflow. |
| EXE starts slowly | Normal for `--onefile` (it unpacks to a temp folder on every launch). |
| Antivirus flags the EXE | Common false positive for unsigned PyInstaller one-file apps. Code-sign the EXE or use the installer. |
| Icons/fonts missing | Make sure `assets/` is uploaded; the build uses `--add-data "assets;assets"`. |
| Workflow does not appear | The file must be at exactly `.github/workflows/build-windows.yml`. |
