## NetworkLuki CyberLab 0.3.0

CyberLab 0.3.0 adds a Swedish interface and a light color theme to the 0.2.0 workspace. The analysis pages, their limits and their network behavior are unchanged from 0.2.0. The application still runs as an ordinary user, and the footer shows `Skapat av Luki Hackwell` on the left and `Powered by networkluki.com` on the right in both languages.

Documentation for this release: [README](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/README.md) · [interface language and theme](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/README.md#interface-language-and-theme) · [workspace guide](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/docs/WORKSPACE.md) · [Forensics lab](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/docs/FORENSICS_LAB.md) · [Infrastructure intel](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/docs/INFRASTRUCTURE_INTEL.md) · [security boundaries](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/docs/SECURITY.md) · [verification notes](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/docs/VERIFICATION.md)

### New in 0.3.0

- **Interface language:** choose **English** or **Svenska** in the header. Pages, buttons, tables, tooltips, dialogs and status messages switch at once, without a restart and without losing entered text, selections or the graph layout. Standard Qt dialog buttons use Qt's bundled Swedish translation.
- **Color theme:** choose **Dark** or **Light** (**Mörkt** or **Ljust** in Swedish). The dark theme is unchanged from 0.2.0. The test suite checks the light theme's text and graph colors against the WCAG 2.x AA contrast ratio of 4.5:1.
- **Remembered choice:** language and theme are saved in a new `preferences` table in `results.sqlite3` and restored at the next start. The table accepts only these two settings. An unknown or unreadable saved value falls back to English and the dark theme. If a choice cannot be saved, it still applies until the application closes and the status bar says so.
- **Records stay English:** only interface text is translated. Stored results, custody entries, automatically created review-task titles, JSON exports, case reports, AI prompts and error messages from the analysis modules stay English, so a record does not depend on the language in use when it was made. Project names, task titles and other entered data are shown as entered.

### Other changes

- **Daily tasks:** the Area column shows the same labels as the category selector (Daily work, Server operations, Development).
- **Infrastructure intel:** the source checkboxes are arranged in a grid, so the page fits its default window width in both languages.

### Upgrading

**Back up the application-data directory with CyberLab closed before upgrading.** Upgrading an installed package in place has not been tested.

- **From 0.2.0:** the first start adds the `preferences` table with `CREATE TABLE IF NOT EXISTS`. Existing results, tasks, custody events and intelligence data are not modified, and no backup is made for this step. CyberLab 0.2.0 can still open the database afterwards; it ignores the new table.
- **From 0.1.2:** the 0.2.0 tasks migration also applies, including its `results.pre-workspace.sqlite3` backup; see [upgrading](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/docs/WORKSPACE.md#upgrading-an-existing-installation).
- **No encryption:** local results, tasks, custody events, intelligence graphs and exports are still stored unencrypted. Protect the data directory and exported reports.

### Network behavior and privacy

Unchanged from 0.2.0. There is no telemetry. Network activity happens only when you start it:
- web and TCP checks against your chosen target
- infrastructure collection to its documented sources, when you collect, when automatic watchlist collection is enabled, or when `--intel-collect-due` runs
- AI requests to a loopback Ollama endpoint

Changing the language or theme makes no network connection. Ollama and models are not bundled. Before sending evidence, set **`OLLAMA_NO_CLOUD=1`** in Ollama's environment, restart it and use a downloaded local model. A loopback endpoint does not by itself guarantee local inference. Respect each intelligence source's terms of use.

### Packages

| Platform | File | Installation |
| --- | --- | --- |
| Windows x64 | `NetworkLuki-CyberLab-0.3.0-Setup-x64.exe` | Installs for the current user under `%LOCALAPPDATA%\Programs\NetworkLuki CyberLab`, without administrator privileges. **Unsigned**: Windows SmartScreen may warn |
| Debian 13 amd64 | `networkluki-cyberlab_0.3.0_amd64.deb` | `sudo apt install ./networkluki-cyberlab_0.3.0_amd64.deb`, then run `networkluki-cyberlab`. Installs under `/opt/networkluki-cyberlab` with a launcher and desktop entry |

Python and Qt are bundled. There is no macOS installer; macOS remains a source-only, unverified target. This release is not published to an APT repository.

### Verifying this release

Before publishing, the release workflow runs the test suite on Windows and Debian, builds both packages, smoke-tests them, installs each package on its disposable CI runner and smoke-tests the installed application. Every check must succeed. The test suite includes the language and theme tests; the GUI tests run with Qt's offscreen platform. The attached `installation-verification-windows.json` and `installation-verification-deb.json` record those results. `SOURCE_COMMIT.txt` names the exact source commit, and `SHA256SUMS` covers every asset. Verify downloads with:

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

On Windows, compare `(Get-FileHash .\NetworkLuki-CyberLab-0.3.0-Setup-x64.exe -Algorithm SHA256).Hash` with the matching line in `SHA256SUMS`; the comparison is case-insensitive.

The checks cover what the workflow ran, not every Windows or Linux desktop configuration. **Not verified in this release:**
- the Swedish interface and the light theme in a native desktop session on Windows, Linux or macOS (checked as Qt offscreen renders), with screen readers, or by an independent review of the Swedish wording
- inference with a real AI model
- live responses from the RDAP, Team Cymru, crt.sh and RIPEstat sources, and DNSSEC validation of real internet zones (both were tested against fixtures and a private BIND-signed hierarchy)
- real disk images and memory captures from physical systems
- in-place upgrades and code signing

### Licenses

Original CyberLab code is MIT-licensed. Qt for Python and the other bundled components, including Qt's translation files, keep their own licenses. Corresponding Qt/PySide source archives and license materials are attached separately; see [THIRD_PARTY_NOTICES.md](https://github.com/networkluki/networkluki-cyberlab/blob/v0.3.0/THIRD_PARTY_NOTICES.md). The Ed25519 verifier follows the RFC 8032 reference algorithm (IETF Trust, Revised BSD License). Nmap, TShark, YARA and Ghidra integrations remain planned and are not included.
