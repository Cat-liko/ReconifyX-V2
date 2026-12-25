# Third-party notices — Windows full bundle

The **Windows x64 full bundle** (`ReconifyX-<version>-windows-x64-full.zip`) contains
the ReconifyX executable plus the 18 default external tools below. ReconifyX's own
code is licensed under AGPL-3.0 (`LICENSE`); each bundled tool remains under its own
upstream license. The bundle is an aggregation: inclusion does not imply that upstream
endorses ReconifyX.

| Tool | Bundled version | Upstream project | License |
|---|---|---|---|
| subfinder | 2.17.0 | <https://github.com/projectdiscovery/subfinder> | MIT |
| amass | 5.1.3 | <https://github.com/owasp-amass/amass> | Apache-2.0 |
| assetfinder | 0.1.1 | <https://github.com/tomnomnom/assetfinder> | MIT |
| dnsx | 1.3.1 | <https://github.com/projectdiscovery/dnsx> | MIT |
| findomain | 11.0.0 | <https://github.com/findomain/findomain> | GPL-3.0-only |
| gau | 2.2.4 | <https://github.com/lc/gau> | MIT |
| httpx | 1.12.0 | <https://github.com/projectdiscovery/httpx> | MIT |
| katana | 1.8.0 | <https://github.com/projectdiscovery/katana> | MIT |
| naabu | 2.7.0 | <https://github.com/projectdiscovery/naabu> | MIT |
| nuclei | 3.11.1 | <https://github.com/projectdiscovery/nuclei> | MIT |
| subjack | 3.1.0 | <https://github.com/haccer/subjack> | MIT |
| tlsx | 1.5.0 | <https://github.com/projectdiscovery/tlsx> | MIT |
| nmap | 7.92 | <https://github.com/nmap/nmap> | Nmap Public Source License 0.95 |
| whatweb | 0.6.4 | <https://github.com/urbanadventurer/WhatWeb> | GPL-2.0-only |
| wafw00f | 2.4.2 | <https://github.com/EnableSecurity/wafw00f> | BSD-3-Clause |
| sherlock | 0.16.2 | <https://github.com/sherlock-project/sherlock> | MIT |
| theHarvester | 4.11.1 | <https://github.com/laramies/theHarvester> | GPL-2.0-only |
| spiderfoot | 4.0.0 | <https://github.com/smicallef/spiderfoot> | MIT |

## What the bundle carries

- `tools/LICENSES/<tool>-LICENSE.txt` — unmodified upstream license text for each
  top-level tool (downloaded from the upstream repository on 2026-12-25).
- `tools/nmap/LICENSE` and `tools/nmap/3rd-party-licenses.txt` — Nmap and its bundled
  components.
- `tools/py310/` and `tools/py314/` — embedded CPython distributions plus each tool's
  Python packages. CPython's license is in `LICENSE.txt`; package license files and
  metadata stay in each package's `.dist-info/` directory.
- `tools/ruby/` — embedded Ruby runtime (`LICENSE.txt`) with required gems; gem
  license files stay with the gems.
- `tools/go-build-info.txt` — the complete module dependency list embedded in each
  compiled Go binary, as printed by `go version -m`. The corresponding upstream source
  and license for those modules can be looked up from the listed module paths/versions.
- `tools/BUNDLED-TOOLS.json` — versions, entry points, SHA-256 digests, licenses and
  upstream URLs for the 18 tools.

## Local portability patch

WhatWeb 0.6.4 is modified only in its startup path handling: on RubyInstaller for
Windows, the upstream absolute Unicode `$LOAD_PATH` plus `require 'lib/whatweb'`
fails when the bundle is extracted under a path containing Chinese characters. The
bundled copy uses a relative load path / `require './lib/...'`, and
`tools/bin/whatweb.cmd` changes into `tools/whatweb` before launching Ruby. No
plugin, scanning, parsing or reporting logic is changed. The full patched source is
in `tools/whatweb/`; details are in `tools/whatweb/WHATWEB-WINDOWS-PATH-PATCH.md`.

`gowitness` and `sn1per` are **not** bundled: gowitness is off by default and requires a
separate multi-hundred-MB browser download; sn1per is Linux-only and root-only.

The notices cover the tool payload distributed in the full Windows bundle. The small
standalone `ReconifyX-<version>.exe` release asset does not contain these third-party
programs.
