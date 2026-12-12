<div align="center">

[![English](assets/readme-lang/en.svg)](README.EN.md) [![Português](assets/readme-lang/pt.svg)](README.PT-BR.md)

<img src="assets/banner.svg" width="880" alt="INVESTIGADOR // 2.6.0">

# INVESTIGADOR // 2.6.0

**Local OSINT and authorized exposure review**

![Version](assets/hud-tech-version.svg)
![Python](assets/hud-tech-python.svg)
![FastAPI](assets/hud-tech-fastapi.svg)
![SQLite](assets/hud-tech-sqlite.svg)
![Local](assets/hud-tech-local.svg)
[![GPL-3.0-only](assets/readme-lang/license.svg)](LICENSE)

![English documentation](assets/readme-lang/entry-en.svg)

[Language menu](README.md)

</div>

## English guide

![English — documentation](assets/section-en.svg)

Investigador 2.6.0 is a local web application for open-source intelligence (OSINT), authorized asset inventory and exposure review. It combines a FastAPI backend, SQLite persistence and a browser-based HTML/CSS/JavaScript interface. The application is intended for single-user, local research and authorized security assessments.

### Features

| Component | Purpose |
| --- | --- |
| Dashboard | Overview of research activity and indicators |
| Website OSINT | DNS, WHOIS/RDAP, technology identification and subdomains |
| Attack surface | Asset inventory, relationships and provider status |
| Findings | Manual review, evidence recording and triage |
| History | Previous analyses and comparisons |
| Reports | JSON, CSV, HTML and PDF export |
| Settings | Themes, cache and collection preferences |

Automated indications require manual verification. A potential finding is not necessarily a confirmed vulnerability.

### Installation and first run

The source files are published in this repository. Follow the dependency and environment requirements below.

Python 3.10+ is recommended. Arch-based and Debian-based Linux systems and Android/Termux are intended environments; actual compatibility depends on available packages and has not been fully runtime-tested in this release.

```bash
git clone https://github.com/corujareal/investigador.git
cd investigador
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m app.run --no-browser
```

Open the local URL printed by the launcher, normally `http://127.0.0.1:8765`. Press Ctrl+C to stop the server. The launcher can select a different available port.

The optional installer (`bash installer/install.sh`) registers the `investigador` command. Review the installer before running it; it can install packages, change PATH and configure Docker/SearXNG. Do not run the entire installer as root. The manual virtual-environment route keeps the system Python separate.

### Architecture

- `app/`: FastAPI backend, routing, configuration, modules and SQLite.
- `app/static/`: browser interface; no frontend build step.
- `app/data/`: runtime reference data.
- `app/tests/`: automated backend tests.
- `installer/`: installation and removal scripts.
- `docs/`: technical documentation and history.

The installed application's code and user data are separated under `~/.local/share/investigador/`. Back up relevant data before uninstalling.

### Privacy, scope and validation

Keep the server bound to loopback; it is not designed as an authenticated, public multi-user service. External providers can receive query information. Use only assets you own or are authorized to assess, respect personal privacy, and review the collected data before sharing reports. Do not publish credentials, private research results or personal datasets.

Install development dependencies and run the existing test suite with `python -m pytest app/tests/ -v`. Static syntax checks were performed during reorganization; full runtime and real installation validation remain pending.

### Local architecture and maintenance

```text
Browser / SPA
      |
   FastAPI ----> Public-source providers
      |                 |
   SQLite <-------------+
      |
   History / triage / reports
```

The installer separates code (`~/.local/share/investigador/opt`) and data (`~/.local/share/investigador/data`). The direct launcher respects configured data directories. The uninstaller (`bash installer/uninstall.sh`) asks before deleting history and configuration; back up relevant data. The optional registered command accepts `investigador --no-browser --port 9000`.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest app/tests/ -v
bash -n installer/install.sh
bash -n installer/uninstall.sh
```

The suite covers normalization, providers, persistence, cache, triage, correlation and SSRF protection. Review query datasets, people-research modules, dependencies, credentials and input/network safeguards before distribution. Missing results are not evidence of no exposure.

### Identity

INVESTIGADOR // TANDAI SECURITY. Property of Tandai Security, as attributed in the original version.

---

## License

Original project code is licensed under [GPL-3.0-only](LICENSE). See the scope notice: [NOTICE](NOTICE).

<div align="center">

[Support development](https://livepix.gg/corujareal) · [Coruja](https://github.com/corujareal) · [Language menu](README.md)

<img src="assets/footer.svg" width="880" alt="Coruja">

</div>
