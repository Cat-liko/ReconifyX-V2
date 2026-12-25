# ReconifyX

**English** | [简体中文](README.md)

**Local, self-hosted attack surface management (ASM).** Give it one domain and a single
scan returns subdomains, live assets, TLS certificate and security-header intel, SPF/DMARC
spoofing risk, subdomain-takeover risk, a weighted risk score, and a diff against the
previous scan of the same domain. Since 1.1.9 it also returns an **inventory**: one row per
host, joining its names, IPs, ports, HTTP evidence, device model, IP ownership and domain
registration. Since 1.1.10 you pick a **normal / deep** gear before scanning. **Since 2.0 it
also recognises wildcard DNS**: when every name under a domain resolves the same way, those
names are not assets — a real Basic scan of localtest.me produced 295 names, 222 of them
synthesised by *.localtest.me, and exactly 1 real host. **Since 2.1 the WebUI is bilingual**:
one click on the top-right button switches the interface, without a reload or losing the
current result, and Markdown exports from the page follow the selected language.

```bash
pip install -r requirements.txt
python -m reconifyx scan example.com -p ultra --md report.md
```

![WebUI overview](docs/screenshots/overview-en.png)

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-async-009688?logo=fastapi&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/license-AGPL--3.0-blue">
  <img alt="Tests" src="https://img.shields.io/badge/tests-1678%20passed-brightgreen">
  <img alt="No API keys" src="https://img.shields.io/badge/API%20keys-not%20required-success">
</p>

---

## ⚠️ Authorized testing only

This tool may only be used against targets **you own or have explicit written
authorization to test**. Scanning, probing and any verification request against an
unauthorized target can be illegal (in China: the Cybersecurity Law, the Data Security
Law and Article 285 of the Criminal Law; other jurisdictions have equivalent provisions).
Responsibility rests entirely with the user.

The program listens on `127.0.0.1` only by default. If you expose it to other people,
set `API_KEY` first — otherwise anyone who can reach the port can use it to probe
arbitrary domains.

---

## The problem it solves

Once an asset-mapping pass is done, the hard questions are these four:

1. **Which assets are actually alive now?** Certificate Transparency logs only say
   "existed once".
2. **Which configuration is creating risk?** Expired certificates, missing HSTS/CSP,
   spoofable sending domains, CNAMEs pointing at third parties that have gone dangling.
3. **Which one do I look at first?** 200 subdomains plus dozens of findings — what a human
   needs is a ranking, not a list.
4. **What changed since last week?** Almost all of ASM's value lives in the diff.

ReconifyX answers these with three progressively deeper pipelines, and writes "this data
may be incomplete" (an upstream source is down, results were truncated) honestly into the
result instead of pretending the scan finished.

## The three plans

| Plan | What it does | Additional output |
|---|---|---|
| **Basic** | Passive subdomain discovery (Certificate Transparency + optional FOFA) + DNS intel | Subdomains, IP assets, A/AAAA/NS/MX/TXT/CAA/SOA; **asset inventory (names / IPs / ports / provenance), IP intel (ASN / country / PTR / cloud), domain registration (RDAP/WHOIS), DNS depth (SRV / DNSSEC / mail & DNS providers / SaaS tokens)** (1.1.9) |
| **Pro** | Basic + high-concurrency HTTP liveness probing + TLS certificates + security headers + domain-wide SPF/DMARC audit | Live assets, certificate validity/trust chain, missing security headers, spoofable mail domains; **probes narrowed to hosts that resolve, service banners, host device models (inferred, with confidence and evidence), home-grown tech fingerprints** (1.1.9) |
| **Ultra** | Pro + subdomain takeover detection (CNAME × dangling-page fingerprint, two signals) | High/Low confidence takeover verdicts (same depth layer as Pro) |

**Device models only appear in Pro/Ultra**, and only behind the active-probing gate
(below): Basic is passive, so it has no banner or SNMP evidence, and every row says *why*
it has no model (no IP resolved / behind a CDN / no open-port evidence). That is a
deliberate boundary, not a gap — the model is inferred, and without evidence there should
be no conclusion.

Every plan additionally produces a **risk ledger** (0–100 weighted score + A–F grade +
findings aggregated by severity), and Pro/Ultra results can be **diffed** against the
previous scan of the same domain.

## External tool adapter layer (1.1.0)

The built-in discovery layer has three real gaps: Certificate Transparency cannot see
names that never had a certificate, technology fingerprints came from one source (FOFA),
and liveness probing was a deliberately lightweight home-grown implementation.

1.1 does not rewrite any of it. It adds a **translation layer outside the pipeline**:
one adapter file per tool, each exposing only `run(target, options) -> AdapterResult`.
Scoring logic and pipeline orchestration are untouched.

**20 adapters** over mature open-source ASM tools, in three routes:

| Route | Meaning | Tools |
|---|---|---|
| `passive` | Not a single packet to the target; third-party data only | subfinder, amass, assetfinder, findomain, gau, theHarvester, SpiderFoot, Sherlock (1.1.8) |
| `dns` | DNS only (queries the target's authoritative NS) | dnsx |
| `active` | Direct TCP/UDP to target hosts | httpx, naabu, nmap, whatweb, wafw00f, katana, tlsx (443 TCP+TLS handshake for certificate SAN), nuclei (takeover templates only), subjack, gowitness, Sn1per |

```bash
reconifyx preflight                        # startup check: which of the 18 tools actually run (also runs at every boot)
reconifyx tools                            # what is ready, what is missing, how to install
reconifyx scan example.com                 # default: passive route, zero exposure
reconifyx scan example.com --active        # add active scanning
reconifyx scan example.com --no-adapters   # fully off; output identical to 1.0
```

**A checkup before the main system starts (1.1.5).** These tools are "install once and forget",
and all three of their failure modes - won't execute, wrong version, not installed at all -
are *silent*: they only ever show up as "this scan found nothing". So every startup probes them
first and prints the verdict above the banner:

```
  -- startup check - external tools 18/18 ready
  tool dir  D:\Rx\tools\bin
  state  tool          capability  version   time    notes
  ready  subfinder     subdomain   2.17.0    128ms
  ready  nuclei        takeover    3.11.1    164ms
```

The probe *is* the warm-up: process start-up for the Go tools and `.pyc` compilation for the
Python entry points happen here rather than inside the scan you are waiting for. Missing tools
never block startup - use `reconifyx preflight --strict` (exit code 1) when you want them to.

Tools are found by convention, so there is nothing to configure - copy the whole directory to
another machine and it still works:

```
D:\Rx\
  ReconifyX-1.1.5.exe
  tools\bin\subfinder.exe      <- one-file tools
  tools\nmap\nmap.exe          <- tools that need their data files beside them
  tools\spiderfoot\sf.py
  tools\py310\Scripts\python.exe
  data\                        <- history database, cache, reports
```

Design highlights (see `docs/ADAPTERS.md`):

- **zero cost by default** - installed tools run, missing tools are a no-op (not an error);
- **active scanning is on, but decided per scan** - since 1.1.7 the default policy is
  `ADAPTER_ACTIVE_SCOPE=consent`: no domain allowlist is checked, and the authorisation
  happens at the moment you tick the active-probing box (WebUI scan dialog), pass
  `--mode active|both` on the CLI, or send `modes.active=true` to the API. There is nothing
  to configure to scan your own servers, and nothing is sent unless the scan itself asks
  for it. Write `ADAPTER_ACTIVE_SCOPE=allowlist` to go back to a static list (the factory
  list holds only official public test targets and RFC-reserved domains); `--authorize`
  switches to that tier automatically;
- **three-state degradation** - "not installed" (`skipped`) never pollutes the `degraded`
  signal that means "results may be seriously incomplete";
- **same name, different program** - the `httpx` on `PATH` may be the Python package; the
  adapter detects it by version fingerprint, with `HTTPX_BIN` as the escape hatch;
- **passive DNS memory** - a local SQLite of every hostname ever seen for a domain, so an
  upstream outage is never misread as "900 assets disappeared";
- **a testable invariant** - with `ADAPTERS_ENABLED=false` the output is byte-identical to 1.0.

## 2.2: Windows full bundle — all 18 tools in one download

Download **`ReconifyX-2.2.0-windows-x64-full.zip`** (about 430 MB, Windows x64) from
[Releases](https://github.com/Cat-liko/ReconifyX-V2/releases), extract it completely, and
run `ReconifyX.exe`. Preflight should report **18/18 ready** without installing Python,
Go or Ruby first and without downloading the tools separately.

The bundle contains the complete default set, not just the app:

- 12 single-file Go tools: subfinder, amass, assetfinder, dnsx, findomain, gau, httpx,
  katana, naabu, nuclei, subjack, tlsx;
- nmap 7.92 with its NSE scripts/data, and nuclei 3.11.1 with the takeover templates;
- Python tools wafw00f, sherlock, theHarvester and spiderfoot with their CPython 3.10 /
  3.14 runtimes;
- WhatWeb and the Ruby runtime it needs (one startup-only portability fix for Windows
  paths outside ASCII; scan logic is unchanged — see
  `tools\whatweb\WHATWEB-WINDOWS-PATH-PATCH.md`).

**Why a Release asset instead of committing it to git**: `nuclei.exe` alone is 145 MB,
above GitHub's 100 MB per-file repository limit, and the extracted payload is over
1.2 GB. Committing the binaries would bloat every clone and make third-party licenses
and updates harder to manage. Release assets are GitHub's distribution path for large
binaries; the small source zip and standalone `ReconifyX-2.2.0.exe` stay lightweight.

This release also closes the portability gaps found while testing the bundle:

- tool shims use relative paths (`tools\bin\*.cmd`) and Python comes from the bundled
  CPython runtime; `PYTHON_BIN` now also finds `tools\py310\python.exe`. Moving the
  whole folder (including Chinese/space paths) still finds all 18 tools — tested 18/18
  before release; WhatWeb also ran a real scan of `example.com` there and reported
  the expected Title/Server/HTML5 plugins;
- Nuclei receives `-t <bundled templates>` explicitly, so it no longer depends on a
  stale `nuclei\.templates-config.json` on the user's machine or an update over the
  network;
- version probing masks the tool path and every absolute path in error output/tracebacks:
  extracting to `ReconifyX-2.2.0-...` can no longer make `Usage of D:\...\2.2.0...` or
  a Ruby `LoadError` masquerade as a version. gau still reports 2.2.4, and a WhatWeb
  whose load failed is no longer called "ready" just because an error path contains 2.2.0;
- `tools\BUNDLED-TOOLS.json` records the version, entry point, SHA-256, license and
  upstream URL of all 18 tools; `THIRD-PARTY-NOTICES.md` / `tools\LICENSES` ship with
  the archive, and `tools\go-build-info.txt` lists the Go modules embedded in each
  binary.

Two tools remain outside the bundle: `gowitness` (off by default, would add a
multi-hundred-MB browser download) and `sn1per` (Linux + root only). The full bundle is
Windows x64 only; Linux continues to use source or Docker. Built-in sources, scan
behaviour and the standalone exe are unchanged.

## 2.1: one-click Chinese / English UI

There is an `English` / `中文` button at the top right of the WebUI. One click switches the
**whole interface** — plan and depth copy, scan results, status and errors, row details and
tooltips — to the other language, **without reloading the page or dropping the current result
or batch table**. The choice survives a reload. On first load it follows the browser language;
`/?lang=en` or `/?lang=zh` forces one.

Scope and limits, stated plainly:

- **Every WebUI message has an English translation.** `app/static/i18n.js` holds the dictionary
  and the Chinese source copy is the message id. `tests/test_i18n.py` checks that every
  `T("…")` in `app.js` and every `data-i18n` text in `index.html` has a translation — a missed
  string fails CI instead of leaking Chinese into the English UI.
- **Plan and depth descriptions come from the server** because they must be generated from the
  live configuration. `/api/meta?lang=en` returns English; **omitting `lang` keeps the original
  Chinese response**, so existing clients and the data contract do not change.
- **Markdown exported from the WebUI follows the current UI language**:
  `GET /scan/{id}/export?format=md&lang=en`. JSON and CSV are machine data and are not translated.
- **UI language never changes scan behaviour**: cache keys, plans, probe scope, findings, JSON
  fields and risk scores are identical in both languages. The scan result itself stays
  language-neutral.
- **CLI terminal output remains Chinese** (there is no one-click switch in a terminal; it is
  outside this change).

Safety-critical wording is not shortened. For example, choosing active probing with Basic still
tells the user, in both languages, that the scan will run as Pro and how to keep it on Basic.

## 2.0: wildcard-DNS pruning — no more phantom assets

In one line: **"it resolves to an IP" used to be enough to count as a machine; now we also
ask whether *every* name resolves.**

A real example (`localtest.me`, a domain that deliberately publishes a `*` record — same
Basic scan):

| | names | wildcard zones | pruned | actual assets |
|---|---|---|---|---|
| 1.1.10 | 295 | the concept did not exist | — | 295 (**wrong**) |
| **2.0** | 295 | 6 | **222** | **1** (the domain itself) |

The rest is 70 names that were not checked this round and 2 with no record / NXDOMAIN. Same
data: one reading says you expose 295 machines, the other says "apart from the domain
itself, there is nothing here". The second one is true.

### Why this had to be fixed

`example.com` yields 5,004 names from certificate transparency, and only a handful of them
have an A record: the zone publishes `*.example.com`, so **any** random label resolves to
the same IPs. Left unrecognised, the cost is not "a few noisy rows" but a report that lies
systematically:

- the inventory is inflated by an order of magnitude;
- the resolve budget (1,200 normal / 5,000 deep) is spent on synthetic names, and real
  names queue behind them;
- probing sends 5,000 TCP handshakes to names that all point at the same machine;
- diff and alerting report "400 new assets" when the wildcard pool merely rotated an IP.

### How it is decided (five steps, pure DNS, no keys, no new dependencies)

| Step | What it does | Why it must be this way |
|---|---|---|
| 1 random-label sampling | 5 `rx-<8hex>` labels per candidate parent; ≥ 80% must answer | one label cannot tell a wildcard from a single real record; 80% means "rather miss than misjudge" |
| 2 multi-level parents | candidates = parents of discovered hosts seen ≥ 2 times (plus the apex), 20 normal / 50 deep | `*.dev.example.com` and `*.example.com` can coexist with different IP sets |
| 3 SOA lookup | after a hit, one SOA query; the owner in the authority section is the zone apex | the report should say "wildcard in zone example.com", not an ambiguous parent name |
| 4 match | `ip` → `cname` → `subnet+ttl`, strongest first | CDN wildcards rotate edge IPs every lookup, so only the CNAME target is stable; TTL cannot be compared for equality (a recursive resolver returns the *remaining* TTL) |
| 5 evidence grading | only CT backbone sources (crt.sh / certspotter) keep a name as real | aggregators copy each other, and they copy the wildcard noise too |

### Why a fifth status instead of folding it into an existing one

The four statuses (`resolved` / `unresolved` / `nxdomain` / `unchecked`) are a product
contract from 1.1.9: "not checked" and "checked, nothing there" must never be merged.
Wildcard is the third face of the same mistake: **the name exists, and so does every other
name**.

- folded into `nxdomain` → "every name exists" gets reported as "this name does not exist";
- folded into `resolved` → the 1.1.10 problem again (5,000 synthetic names = 5,000 hosts).

So it gets its own bucket, and a test pins the invariant:

```
resolved + unresolved + nxdomain + unchecked + wildcard == total
```

### Downgrade, never delete

A wildcard verdict is a probabilistic one, and two kinds of real host can be misjudged: an
organisation that issued a certificate for `*.example.com` (the names really are in CT), and
names that only exist in internal DNS and never had a certificate. Therefore:

- matching names **stay in the inventory** (status `通配` / wildcard, sorted last, never
  probed, never scored);
- names seen in CT logs are kept as real (`status` stays resolved, `wildcard.kept=true`,
  counted separately as `wildcard_kept`);
- `WILDCARD_KEEP_STRONG=false` for people who do not even want the certificate exemption;
- `WILDCARD_ENABLED=false` sends no probes at all and returns the 1.1.10 inventory (the
  report says so).

### What you see in the report

- an extra `wildcard pruned` line in the overview (Markdown and WebUI);
- a **Wildcard DNS** table: zone label, zone apex, sample hit rate, sample IPs, TTL, hosts
  hit, and how many were kept as real — every basis for the verdict, so a reader can
  re-check it;
- wildcard rows carry a `(wildcard)` marker and a detail section (match type, evidence
  strength, disposition);
- the probe-narrowing note is now split by reason: `synthesized by a wildcard zone` /
  `with no A record` / `not checked this round`. It used to say "no A record" for
  everything, which was false for wildcard names — they *do* have an A record.

### Eight knobs (all in `.env`)

| Setting | Default | Purpose |
|---|---|---|
| `WILDCARD_ENABLED` | `true` | master switch; off = the 1.1.10 inventory |
| `WILDCARD_SAMPLES` | `5` | random labels per parent |
| `WILDCARD_HIT_RATE` | `0.8` | threshold (lower = more false positives on real hosts) |
| `WILDCARD_MAX_PARENTS` | `20` (deep **50**) | parents to sample |
| `WILDCARD_REFINE_PARENTS` | `6` (deep **15**) | extra parents in the second pass |
| `WILDCARD_CONCURRENCY` | `6` | in-flight queries (**do not just raise it**, see below) |
| `WILDCARD_BUDGET_SECONDS` | `8` (deep **15**) | total probe budget |
| `WILDCARD_KEEP_STRONG` | `true` | keep names that CT logs have seen |

That `6` is measured, not guessed: the first version used 20, and with 100 concurrent
resolves running next to it **29 of 30 probes timed out** — a real wildcard zone got
reported as "none found", which is exactly the defect 2.0 exists to remove. Capping in-flight
queries at 4–6 brought the same 30 queries back in 1.6 s. So the gap is per *query* (not per
parent), dropped samples are retried once, and the hit-rate denominator always stays the
sample count — a flaky resolver can only produce "cannot tell", never a wildcard zone out of
thin air.

### Cost and limits

- 100–130 extra A queries in normal mode, 6 in flight; they run in parallel with resolve and
  the adapter layer, so they are usually hidden (the real `localtest.me` Basic scan took
  19.2 s end to end, with under 2 s of probing);
- CDN-backed wildcards are recognised by their CNAME target. If the resolver does not return
  CNAMEs (some public resolvers answer with A records directly), only the IP comparison is
  left and some zones will be missed;
- a wildcard explains "every name resolves the same way"; it does not explain "this domain
  has several CNAMEs to different CDNs" — that belongs to the C-segment / certificate-SAN
  layer;
- the probe never talks to authoritative servers directly (only to the local recursive
  resolver), so a poisoned local resolver would poison the verdict. That is deliberate:
  zero privileges, no raw sockets, works on Windows.

## 1.1.10: scan depth — one domain, two gears

The dialog that already asks "passive or active?" now also asks **normal** or **deep**.
The three axes are orthogonal:

| Axis | Decides | Values |
|---|---|---|
| Plan | **which stages run** | Basic discovery / Pro +probe & audit / Ultra +takeover |
| Modes | **whether the target may be touched** | passive (third-party DNS only) / active (direct HTTP/TCP) |
| **Depth** | **how big each stage's budget is** | **normal** (same as 1.1.9) / **deep** (3–5×) |

So "Ultra + passive-only + deep" is a meaningful combination: depth raises the resolve and
IP-enrichment budgets, and not a single packet leaves the machine.

Depth changes **14 budget numbers and nothing else** — no feature is added or removed. The
visible difference is the number of `unchecked` rows in the inventory. Measured on
example.com from the same machine:

| | hosts | unchecked | row cap | wall clock |
|---|---|---|---|---|
| normal (= 1.1.9) | 5,004 | **4,287** (86%) | 800 | ~110 s |
| **deep** | 5,508 | **902** (16%) | 3,000 | 57.7 s |

In other words: **unchecked goes from 86% to 16%**. That is what the higher gear buys — the
claim "only two names under this domain resolve" is only meaningful if all 5,500 were checked.

| Setting | normal | deep |
|---|---|---|
| `INVENTORY_MAX_RESOLVE` | 1200 | **5000** |
| `INVENTORY_RESOLVE_BUDGET_SECONDS` | 8 s | **25 s** |
| `INVENTORY_MAX_ROWS` | 800 | **3000** |
| `DEEP_MAX_IP_ENRICH` / `DEEP_IP_BUDGET_SECONDS` | 120 / 6 s | **400 / 20 s** |
| `DEEP_MAX_BANNER_HOSTS` / `DEEP_MAX_BANNER_PORTS` | 40 / 6 | **200 / 10** |
| `DEEP_MAX_SNMP_HOSTS` | 25 | **100** |
| `DEEP_MAX_PTR` | 120 | **400** |
| `PRO_MAX_PROBE_TARGETS` | 1000 | **2000** |

Each of them is tunable through `DEPTH_DEEP_*`. The rule is `max(current value, DEPTH_DEEP_*)`:
depth only ever *raises* a cap. If you already raised `INVENTORY_MAX_RESOLVE` to 9000 in
`.env`, selecting deep will not clamp it back to 5000.

Two things that would otherwise bite, and how they are handled:

- **Cache and history keys are depth-scoped.** The cache key becomes
  `deep:pro::example.com` and the history key `pro-deep`. Without that split, selecting
  "deep" would return a cached result that still has 3,800 unchecked rows — exactly the
  problem deep exists to solve. The normal keys are byte-for-byte unchanged, so existing
  caches and baselines stay valid.
- **The global settings object is never mutated.** Depth builds a per-scan `settings`
  *copy* (`model_copy`) and threads it down the pipeline. Mutating the global would silently
  speed up (or rather, slow down) a concurrent normal scan whose report still says
  `normal`. The `DEEP_SCAN_ENABLED` kill switch still wins: with it off, deep only raises the
  caps and the report says so.

Reports carry the choice: `info.depth` is always present, `info.depth_note` spells out which
budgets were raised, the Markdown report gets a `- **Scan depth**: …` line, and exported
filenames get a `-deep` suffix.

```bash
python -m reconifyx scan example.com -p ultra --depth deep --md report.md
python -m reconifyx diff example.com -p ultra --depth deep
```

## 1.1.9: an inventory — one row per host

Until 1.1.8 the output came from three unconnected channels: the subdomain list said *which
names exist*, the IP assets said *which machines exist*, and live assets said *which HTTP
endpoints answered*. Joining the three was left to the human brain, and the join is the
thing users actually wanted: "what is this machine, whose is it, what runs on it".

1.1.9 joins them into one row per host and stacks three new kinds of evidence on top. Each
one is marked with whether it **touches the target**:

| Output | Answers | Comes from | Touches the target? |
|---|---|---|---|
| **Inventory** `inventory` | one row per host: names / IPs / ports / HTTP / model / roles / provenance | the join above (pure CPU) | no |
| **Device model** `device` | vendor / model / category / **confidence** / **evidence** | SNMP sysDescr, hardware CPE, SSH banners, Server header, TLS, port combination | **yes** (banners + SNMP) |
| **IP intel** `ip_intel` | whose IP is this: ASN / netblock / country / PTR / cloud or CDN | Team Cymru DNS, PTR, Shodan InternetDB | no |
| **Domain registration** `whois` | who owns the domain, and **how long it stays owned** | IANA RDAP bootstrap → registry RDAP, WHOIS:43 as fallback | no |
| **DNS depth** `dns.*` | the organisation's IT stack: self-hosted services / DNSSEC / mail & DNS providers / SaaS in use | the same DNS query (10 record types concurrently) | no |

### The most important line of the inventory is not a table row

`total` and `rows` are always reported together: `rows` is capped by `INVENTORY_MAX_ROWS`
(default 800), and truncation sets `truncated` plus a note. The four states are counted
separately and add up to `total`: `resolved` (an IP was found) / `unresolved` (queried, no
address) / `nxdomain` (does not exist) / `unchecked` (not queried this round — budget or
quota ran out). **`unchecked` must never read as `unresolved`**: one means "we did not
look", the other means "the asset is gone", and they call for opposite responses. Merged
together, "the budget ran out" looks exactly like "the assets disappeared".

That matters because of a measured number: of example.com's 5503 subdomains, only 3 resolve
to an IP. A per-name list overstates your exposure; a per-host list does not. Rows are
ordered by evidence density (model > HTTP > IP > ports > roles) rather than alphabetically —
a human only sees the first screen, and alphabetical order mixes thousands of name-only
leftovers into it.

### A model is an inference, so it carries confidence and evidence

`confidence` has three tiers and is decided by the **strongest single piece of evidence**;
weak signals never vote their way up:

- `high`: SNMP sysDescr, hardware CPE (`cpe:/h:`), vendor-specific SSH banner
  (`SSH-2.0-ROS` → MikroTik);
- `medium`: Server header, page title, certificate CN/O, ASN;
- `low`: port combination only — **enough for a category, never for a vendor**.

With no evidence the whole `device` object is `null`, not a `vendor=unknown` shell; every
row without a model carries a `device_note` saying why ("behind a CDN/cloud IP, model not
visible" / "no open-port evidence" / "not resolved in this round"). That is more useful than
a column of "unknown", which people simply switch off.

**A CDN edge is not a cloud VM.** The former (Cloudflare / Akamai / Fastly ...) means the
origin is hidden behind it, and "no model visible" is itself the finding; the latter (AWS /
Linode / Alibaba Cloud ECS ...) is the customer's own machine, where a missing model only
means we did not get far enough. Conflating them has a concrete cost: measured,
`scanme.nmap.org` sits on Linode, and an early build reported its model as "Linode". Now the
cloud vendor is kept only as IP ownership plus one evidence line — **never as a model**.

### Probe targets narrowed: 5503 → 3

1.1.8 measured: of example.com's 5503 subdomains only 3 resolve to an IP, yet probing still
opened a connection to 1000 targets (the default `PRO_MAX_PROBE_TARGETS` cap) — 79.8 s for
0 results. Those 79.8 s were not "a slow network"; they were TCP handshakes with hosts that
do not exist. Since 1.1.9 the home-grown prober only targets hosts that resolved in this
round (1.1.8 had already applied that rule to the external tools; the built-in prober had
not caught up). When nothing in the inventory resolved, the full list is used again —
filtering by resolution when resolution itself failed turns the whole active stage into a
no-op while the report just says "0 live". The report states "N names were not probed
because they have no A record" separately from the cap truncation.

### Switches and the authorisation gate

```bash
DEEP_SCAN_ENABLED=true        # master switch. false = output identical to 1.1.8 (four tables)
DEEP_IP_INTEL_ENABLED=true    # does not touch the target: Team Cymru / Shodan InternetDB
DEEP_WHOIS_ENABLED=true       # does not touch the target: RDAP / WHOIS:43
DEEP_BANNER_ENABLED=true      # touches the target: TCP banner + one SNMP query, still gated
```

**The half that touches the target goes through the same gate**: banners and SNMP only run
when this scan is allowed to probe (that is `ADAPTER_ACTIVE_ENABLED=true` *and* you chose
active probing — under `consent` that is the tick in the scan dialog, under `allowlist` the
domain must also be on the list). When it is not authorised, not a single packet is sent and
the inventory `note` says `active depth skipped: ...` instead of pretending it ran. It also
only touches ports **already known to be open** (from InternetDB / nmap / naabu / FOFA); the
whitelist deliberately excludes 80/443 (HTTP was already covered by probing), each port is
connected once, and 0.8 s is spent reading passively before anything is sent.

`DEEP_RDAP_URL` defaults to **empty**: empty means the official IANA bootstrap
(`data.iana.org/rdap/dns.json`, TLD → each registry's RDAP base). Do not fill in
`https://rdap.iana.org/domain/{domain}` — IANA's RDAP service only serves TLD objects and
returns 404 for every real domain; that was a trap found during development. Fill it in only
for an internal RDAP gateway; `{domain}` and `{tld}` are supported.

## 1.1.8: brand-side clues, and a faster active stage

### Brand surface: which platforms already own your name

The 18th adapter is **Sherlock** (`pip install sherlock-project`): give it a username and it asks 16
social / code-hosting platforms whether the name is taken. The username is derived from the domain by
default (`www.example.co.uk` → `example`, via the public-suffix table - not `split(".")[0]`, which
would yield `www`, and every platform has a `www`); override it with `SHERLOCK_USERNAMES=acme,acmehq`
(`{domain}` is supported).

Results land in `enrichment.identity`: `{usernames, accounts, sites_checked, note}`.

**"The handle exists on this platform" is not "it is impersonation".** Sherlock only reports that a
name is taken, never who owns it - measured: it reports `NoSuchUserXyz123` as existing on Reddit
(Reddit answers 200 for any username). Treat the list as leads, not conclusions; more hits do not
mean more risk. `SHERLOCK_SITES` must use the exact site names from Sherlock's `data.json`: one wrong
name makes it refuse to check anything (`Desired sites not found`, still exit code 0), and the
adapter turns that silent empty result into a degraded explanation. Its route is `passive` - no
packet reaches the target - but those 16 platforms do see the question, so use
`ADAPTER_DISABLED_TOOLS=sherlock` if that is not acceptable.

### Faster active stage: resolve first, probe second

HTTP-class tools are now fed only hosts that are known to resolve (taken from `AssetRecord.hostnames`,
i.e. names the passive stage already resolved to an IP). Measured reason: httpx spent 79.8 s on 2000
non-resolving names for 0 results - about 60% of a whole Pro scan. When no resolving host is known the
full list is used, because "cannot resolve" and "dnsx never ran" look identical in the data; the
report then says `HTTP probes limited to N resolving host(s) out of M`.

Every adapter also declares its own per-call timeout now instead of sharing the global 120 s (amass 45,
gau 45, subfinder 110, nuclei 150, sherlock 90 ...), and the target caps came down with them:
`NMAP_MAX_TARGETS` 25→10, `WHATWEB_MAX_TARGETS` 50→12, `WAFW00F_MAX_TARGETS` 30→15. A tool that ran
fine and found nothing no longer shows as a red `fail` but as "empty / no output". Details in
`docs/ADAPTERS.md` §24.

## Change monitoring that survives source flapping (1.1.2)

More sources fix false negatives and create false positives: with 16 sources some are
intermittently flaky, and under a plain set diff "missing last time, present now" reads as a
new asset. The same host then appears, disappears and reappears - three alerts, zero change.

1.1.2 records **how many sources corroborate each subdomain** and splits the diff:

| Field | Meaning | Counts as an asset change |
|---|---|---|
| `new_subdomains` / `removed_subdomains` | corroborated by >= 2 sources | yes |
| `weak_new_subdomains` / `weak_removed_subdomains` | only one source ever saw it | no, but still visible |

Three deliberate boundaries: a failed/timed-out source does not count as "did not see it";
nothing is marked when fewer than two sources succeeded (that is "we only asked one source",
not "weak evidence"); and hosts of unknown provenance (added by adapters or the FOFA fallback)
are never marked weak. See `docs/ADAPTERS.md` §20.

The authorization allowlist also gained a time dimension and CIDR support (1.1.2):

```bash
reconifyx scan test.corp.com --authorize test.corp.com:2026-12-31   # expires; bad dates are rejected
reconifyx scan 10.0.0.9 --authorize 10.0.0.0/24                     # network (never matches a domain)
reconifyx scan corp.example.com --revoke legacy.corp.com            # revoke for this run
```

Unparseable entries (`*`, `https://`, `10.0.0.0/99`) are no longer dropped silently - they show
up in `active_scope.rejected`, because a security control that silently does nothing is worse
than one that errors.

A `429` from a source now honours `Retry-After` and puts that source into a persisted cooldown
(`PASSIVE_COOLDOWN_*`), so a daily monitor stops knocking on a door that already said "come back
later": the source is skipped and the report says `skipped: cooling down for 8m`.

## Not just a web page

```bash
# 1) CLI: run one pipeline directly, no server needed
reconifyx scan example.com                 # Basic, fastest
reconifyx scan example.com -p ultra        # the full stack
reconifyx scan example.com --json out.json --csv out.csv --md report.md -q

# 2) DNS only (no subdomain discovery, a few hundred milliseconds)
reconifyx dns example.com

# 3) WebUI + HTTP API
reconifyx serve --port 8000
```

The CLI and the API share the same pipeline function, so caching, concurrency caps and
degradation semantics are identical — a domain the CLI just scanned is served from cache
when the API is asked for it next.

`--json -` writes the result to stdout so it can be piped straight into `jq` or CI. When
the scan degrades (every backbone source failed) the CLI exits non-zero by default
(`--allow-degraded` opts out), so CI can tell the data is untrustworthy.

## Install

Five ways, pick the one that fits:

```bash
# A. From source (recommended for development)
git clone https://github.com/Cat-liko/ReconifyX-V2.git && cd ReconifyX-V2
python -m pip install -r requirements.txt
python -m reconifyx serve

# B. Install as a package (provides the `reconifyx` command)
python -m pip install .

# C. Docker
docker build -t reconifyx:local .
docker run --rm -p 8000:8000 -v "$PWD/res:/data" reconifyx:local
# or: docker compose up

# D. Windows full bundle (recommended for a first run: all 18 tools and runtimes included)
#    Download ReconifyX-<version>-windows-x64-full.zip from Releases, extract it completely,
#    then run ReconifyX.exe. Check with: ReconifyX.exe preflight --strict   ->   18/18 ready

# E. Windows single-file exe (app only; use when you already installed the tools)
#    Download: https://github.com/Cat-liko/ReconifyX-V2/releases
build_exe.bat          # build it yourself: produces dist\ReconifyX.exe
```

On Windows you can also just double-click `start.bat` (installs dependencies on first run).

Requires **Python 3.10+**. There are only five runtime dependencies: `fastapi`, `uvicorn`,
`pydantic-settings`, `httpx` and `dnspython`. TLS inspection, metrics, history and export
are all implemented with the standard library.

## Usage

### WebUI

Open `http://127.0.0.1:8000`. Pick a plan → enter a domain → results are grouped into tabs
(Overview / Subdomains / Live assets / Inventory (1.1.9) / DNS / Mail audit / Takeover /
Certificates & headers / Sources / Diff / Raw JSON). Every table has a filter box, and
JSON / CSV / Markdown can be exported from the top-right corner.

The **Inventory** tab is the first place where "one row is one machine": five counters
(total hosts / resolved to an IP / models identified / hidden behind a CDN / not checked)
plus a nine-column table (host / status / IPs / ports / device model / category /
title·Server / roles / provenance). Clicking a row expands that host's detail — IP
ownership, certificate, service banners, tech fingerprints, and why no model was produced.
Detail rows are built lazily: expanding a few hundred rows into DOM up front would stall the
first paint.

Batch mode is supported (one domain per line, capped by `BATCH_MAX_DOMAINS`), as is a
light/dark theme toggle.

![Takeover detection results](docs/screenshots/takeover.png)

### CLI: scheduled change monitoring (1.1.3)

`scan` now records a history snapshot, `diff` reads that history without touching the
network, and `--fail-on-new` uses a dedicated exit code so a scheduler can tell
"nothing changed" from "task failed".

```bash
reconifyx scan corp.example.com --fail-on-new   # scans, records baseline, reports the diff
reconifyx diff corp.example.com                 # latest two snapshots, no network requests
reconifyx diff corp.example.com --json - | jq '.diff.new_subdomains'
```

| Exit code | Meaning |
|---|---|
| 0 | OK (including "no changes") |
| 1 | Error / degraded data sources / the default result file could not be written |
| 2 | Usage error (including "`--fail-on-new` but no usable history DB") |
| 3 | New assets found (only with `--fail-on-new`) |

Only *new* assets count (new subdomains / live URLs / takeover signals / IPs), and
single-source evidence never does — otherwise a flaky source would trip the alarm every
other day and the scheduled task would be switched off within a week. Degraded runs still
return 1: incomplete data is not a basis for a change verdict.

**"Cannot tell" never reuses 0** (1.1.4). If the history DB is off, or there is no baseline
yet, then the answer to "did anything change?" is *unknown*, not *no* — and a scheduler
that treats both as 0 will stay green for a year after somebody typos a domain. So
`scan --fail-on-new` returns 2 when history is unavailable, and `diff --fail-on-new`
returns 1 when there is nothing to compare against. A degraded snapshot is never used as
the baseline (`ScanDiff.baseline_skipped_degraded`), because one upstream hiccup would
otherwise turn the next healthy run into "12 new subdomains".

Configuration is also checked at startup (1.1.4): a concurrency cap or timeout of `0`
used to hang a scan forever or make every target "time out" — both look like normal
output. Such values are now rejected with a message naming the offending key, and `.env`
keys the program does not recognise are listed instead of being silently ignored
(`APIKEY=` instead of `API_KEY=` used to mean *no authentication at all*).

`.env`, `data/` and `res/` are anchored to the directory holding the executable, not to
the current working directory — launching from Task Scheduler (`CWD = System32`) used to
read a different `.env` and write a different database, silently. `serve` prints all four
resolved paths on startup. `RESULT_MAX_FILES` (default 200, 0 = keep everything) finally
bounds the `res/` directory, which used to grow forever.

### HTTP API

| Method | Path | Description |
|---|---|---|
| `POST` | `/scan` | Submit a scan `{"domain":"example.com","plan":"Ultra"}` → returns a `job_id` immediately |
| `POST` | `/scan/batch` | Submit a batch `{"domains":[...],"plan":"Basic"}` (≤ `BATCH_MAX_DOMAINS`) |
| `GET` | `/scan/{job_id}` | Poll status (queued/running/completed/failed) and the result |
| `GET` | `/scan/{job_id}/export?format=json\|csv\|md` | Export (with `Content-Disposition`) |
| `GET` | `/scan/{job_id}/diff` | Diff against the previous scan of the same domain |
| `GET` | `/history?domain=` | Scan history (risk score over time) |
| `GET` | `/dns?domain=` | DNS intel only |
| `GET` | `/debug/scan?domain=&plan=` | Synchronous scan (blocks until done), for debugging |
| `GET` | `/api/meta` | Capabilities, limits, whether auth is enabled |
| `GET` | `/healthz` `/readyz` `/metrics` | Liveness / readiness / Prometheus metrics |

Errors always come back as `{"status":"error","message":"..."}`: invalid domain `422`,
unknown plan `400`, expired job `404`, export before completion `409`.

```bash
curl -s -X POST localhost:8000/scan -H 'Content-Type: application/json' \
     -d '{"domain":"example.com","plan":"Ultra"}'
curl -s localhost:8000/scan/<job_id> | jq '.result.risk'
```

### As a Python library

```python
import asyncio
from app.main import scan_domain

domain, plan, data, degraded, sources = asyncio.run(scan_domain("example.com", "Pro"))
print(data.total_found, data.total_live, data.risk.risk_score)
```

## Configuration

Everything is configured through environment variables or `.env` (copy `.env.example`).
The common ones:

| Variable | Default | Description |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Bind address. Set `API_KEY` before moving off loopback |
| `API_KEY` | empty | When non-empty, every scan endpoint requires the `X-API-Key` header |
| `RATE_LIMIT_PER_MINUTE` / `RATE_LIMIT_BURST` | `240` / `60` | Per-IP token bucket (misuse guard, not a security boundary) |
| `CERTSPOTTER_TOKEN` | empty | Optional, raises the CertSpotter quota. **Leaving it empty is fine**; a fake value returns 401 and degrades the whole scan |
| `FOFA_PASSWORD` | empty | Optional. When empty the FOFA source is disabled and `assets` degrades to empty |
| `CACHE_TTL_SECONDS` / `CACHE_STALE_MAX_SECONDS` | `12h` / `7d` | The fresh / stale windows |
| `PROBE_CONCURRENCY_CAP` | `120` | Liveness-probe concurrency cap (effectively `min(targets, cap)`) |
| `PRO_MAX_PROBE_TARGETS` / `PRO_MAX_AUDIT_TARGETS` / `ULTRA_MAX_TAKEOVER_TARGETS` | `1000` | Per-stage target caps; exceeding them is reported as `*_complete=false` |
| `PROBE_READ_MAX_BYTES` | `64 KiB` | Max response body read per target (the connection is dropped once reached) |
| `PROBE_TLS_ENABLED` / `PROBE_TLS_MAX_TARGETS` | `true` / `200` | Certificate intel switch and cost cap |
| `HISTORY_ENABLED` / `HISTORY_DB_PATH` | `true` / `data/reconifyx.db` | Scan history (SQLite), used for diffs |
| `RESULT_DIR` | `res` | Directory for result JSON files |
| `ADAPTER_ACTIVE_SCOPE` | `consent` | Active-scan authorisation: `consent` (decided per scan, no list checked) / `allowlist` (static `ADAPTER_ACTIVE_ALLOWLIST`, used for authorisation by that tier only) / `off` (no HTTP/TCP to the target) / `any` (nothing checked, unattended jobs only) |
| `SHERLOCK_USERNAMES` / `SHERLOCK_SITES` | empty / 16 platforms | Brand-side leads. Empty usernames = derive from the domain (`{domain}` supported); site names must match Sherlock's `data.json` exactly |
| `DEEP_SCAN_ENABLED` | `true` | Depth-layer master switch (1.1.9). `false` = output identical to 1.1.8: subdomains / IPs / live assets / risk only |
| `DEEP_IP_INTEL_ENABLED` / `DEEP_WHOIS_ENABLED` | `true` / `true` | The half that **does not touch the target**: IP intel (Team Cymru / InternetDB) and domain registration (RDAP / WHOIS) |
| `DEEP_BANNER_ENABLED` | `true` | The half that **does touch the target**: TCP service banners + one SNMP query. Still bound by the `ADAPTER_ACTIVE_*` gate (nothing is sent when unauthorised) |
| `INVENTORY_MAX_RESOLVE` / `INVENTORY_RESOLVE_BUDGET_SECONDS` / `INVENTORY_MAX_ROWS` | `1200` / `8` / `800` | The inventory's three cost gates: how many names to resolve, how long to wait (the rest are marked `unchecked`, not "does not exist"), how many rows to list |
| `DEEP_MAX_BANNER_HOSTS` / `DEEP_MAX_BANNER_PORTS` / `DEEP_MAX_SNMP_HOSTS` | `40` / `6` / `25` | Active-depth caps. SNMP uses `public`, sends once, never retries and never runs a dictionary |
| `DEEP_RDAP_URL` | empty | Empty = the official IANA RDAP bootstrap. **Do not set** `rdap.iana.org/domain/{domain}` (TLD objects only; every real domain 404s) |

The full list is in [`app/core/config.py`](app/core/config.py) — every entry carries a
comment explaining why it exists (in Chinese).

## Design notes

To judge quickly whether this project is written seriously, these are the places to look
(see [`docs/DESIGN.md`](docs/DESIGN.md) for details):

- **Latency**: the three Pro/Ultra branches (HTTP probing / DNS mail audit / DNS CNAME
  fan-out) run concurrently with `asyncio.gather`, so wall time is the **max**, not the
  sum. DNS intel and subdomain discovery in the discovery stage are concurrent too.
- **Upstream flapping**: a `stale-while-revalidate` cache (12h fresh / 7d servable) plus
  **single-flight** request coalescing. Degraded snapshots are cached with `fresh_ttl=0`:
  they can be served immediately but are always STALE, so the next request retries.
- **Honest degradation**: `degraded` (all backbone sources failed), `probe_complete` /
  `audit_complete` / `takeover_complete` (whether a stage was truncated) are public fields,
  not a line buried in a log.
- **Pinned cost**: at most 64 KiB is read per probe (streamed, aborted once full);
  certificate collection has a target cap; every fan-out has a concurrency cap that
  converges on the real target count.
- **Strict verdicts**: a takeover is only `High` when the CNAME points at the host **and**
  the body matches that provider's dangling fingerprint. Single-signal cases land in `Low`
  for human review and do not count toward `vulnerable_count`. A bare `all` in SPF is
  treated as `+all` per RFC 7208 and judged Critical.
- **Inference kept apart from observation**: the device model is the only field in this
  output that is **inferred**, so it must carry `evidence` ("which signal said what") and
  `confidence` (three tiers, decided by the strongest single signal), and returns `null`
  rather than an empty shell when there is nothing to go on. What third parties saw keeps
  the fact in the field name (`internetdb_ports`) and in the wording ("candidate" CVEs) and
  is never mixed into this scan's observations.
- **Trusted input boundary**: domains pass through `normalize_domain` (they end up in cache
  keys and file names); before writing to disk there is a second round of character
  sanitizing and a directory-containment check; `extra="forbid"` makes the Union
  validation fail loudly instead of silently dropping fields.
- **No HTML concatenation**: the frontend uses `createElement` + `textContent` throughout.
  Executing a target page's title inside a security tool's UI would be this project's most
  ironic vulnerability.

## Development

```bash
python -m pip install -r requirements-dev.txt

python -m pytest -q                  # 1559 tests, fully offline
python -m ruff check .               # ruleset in ruff.toml (deliberately narrow: E/W/F/I)
python -m pyflakes app launcher.py reconifyx tests
python -m compileall -q app reconifyx tests launcher.py
```

The tests **never touch the network**: the API is driven through `httpx.ASGITransport`,
HTTP probing runs against a local `asyncio.start_server`, and DNS is stubbed. Since 1.1.9
the depth layer's four exits (hostname resolution / IP intel / domain registration / banners
and SNMP) are stubbed by default in `tests/conftest.py` — without that stub any test that
runs `scan` would query public resolvers and connect to `192.0.2.1` (unroutable, so every
attempt waits for a timeout). So CI needs no network and never goes red because an upstream
flapped.

```bash
make test        # see Makefile: install / test / lint / run / build-exe / docker-*
```

Layout:

```
app/
  core/      config domain cache jobs history singleflight metrics guards publicsuffix
  schemas/   every public pydantic model
  services/  basic dns probe tls headers audit takeover risk diff export fingerprint (1.1.9)
  services/deep/     the 1.1.9 depth layer - resolve ip_intel whois banner device active inventory
  static/    index.html app.js style.css favicon.svg
  main.py    FastAPI app + the three pipelines
reconifyx/   CLI entry point (scan / dns / serve / version)
launcher.py  single entry point: double-click = serve, with args = CLI
tests/       offline tests
docs/        design notes and screenshots
```

## Packaging

```bash
python -m pip install pyinstaller
python -m PyInstaller --noconfirm --clean ReconifyX.spec
# → dist/ReconifyX.exe
```

The artifact is a single file that binds loopback only, picks a free port and opens the
browser. On first run a Windows Defender prompt depends on local reputation settings;
sign with an organization certificate before distributing widely.

The Windows full bundle (app + `tools\`) is assembled by
`scripts\assemble_windows_full_bundle.ps1`:

```powershell
pwsh -File scripts\assemble_windows_full_bundle.ps1 `
  -ExePath dist\ReconifyX.exe -ToolsRoot D:\path\to\tools -OutputDir dist\portable
```

It runs `ReconifyX.exe preflight --strict` inside the assembled directory and requires
18/18 before removing the temporary `data\`/`res\` and compressing. The release workflow
uses a pinned, SHA-256-verified `ReconifyX-windows-x64-toolchain-v2.zip` stored in a
prerelease tagged `windows-toolchain-v2`, so tool versions do not drift between
releases. Licenses and provenance are in
[`docs/THIRD-PARTY-NOTICES.md`](docs/THIRD-PARTY-NOTICES.md).

## Known limitations

Listing them honestly beats pretending they don't exist:

1. **The FOFA source depends on an unofficial relay** whose stability and compliance are
   outside this project's control, so it is treated as an *enhancement* source: if it
   fails, backbone verdicts are unaffected and only `assets` comes back empty.
2. **Azure blind spot in takeover detection**: a dangling Azure record signals as
   NXDOMAIN on the CNAME target, while this tool uses a body fingerprint as its second
   signal, so the NXDOMAIN variant is not covered.
3. **Single-process in-memory state**: the cache and job store live in the process, so a
   multi-worker deployment needs a different backend (`cache.py` / `jobs.py` already have
   the abstraction layer and comments). The history store is SQLite: multi-process reads,
   still a single-machine file.
4. **Jobs are kept for 10 minutes**: after that `GET /scan/{id}` returns 404; the result
   JSON is already on disk under `res/`.
5. **No port scanning, no brute force, no exploit packets.** This is passive mapping plus
   security-configuration auditing, not a vulnerability scanner. The 1.1.9 banner grab and
   SNMP query do connect to the target, but only on ports **already known to be open**
   (from InternetDB / nmap / naabu / FOFA), once per port, each with its own host and
   concurrency cap, and behind the same active-probing authorisation gate as probing and
   takeover body fetches. There is no full port scan — that is naabu's and nmap's job, and
   doing it again only adds time and alerts.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) (in Chinese). For security issues use the private
channel described in [`SECURITY.md`](SECURITY.md) — please don't open a public issue.

## Credits

| Contributor | Contribution |
|---|---|
| [Cat-liko](https://github.com/Cat-liko) | Project design, development and maintenance |

## License

[AGPL-3.0](LICENSE). If you run a modified version as a network service for others, you
must publish your changes too.
