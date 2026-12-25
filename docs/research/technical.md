# Empirical Characterization of Autonomous AI Agents, Anti-Honeypot LLMjacking, and AI-Gateway Exploitation via Stateful Deception

**Technical & Empirical Reference Edition (December 2026 Study)**

- **Companion Plain-English Guide:** [Read the Plain-English Graduate Walkthrough (`plain-english.md`)](plain-english.md) · [Web Edition (`index.html`)](index.html)
- **GitHub Pages Web View:** [`https://leifdavisson.github.io/agentpot/research/technical.html`](https://leifdavisson.github.io/agentpot/research/technical.html)
- **Observation Window:** `2026-12-06T10:54:03Z` → `2026-12-25T03:43:05Z` (**18.70 days / 448.8 hours**)
- **Sensor Stack:** [AgentPot `v0.2.0` → `v0.2.6`](https://github.com/leifdavisson/agentpot) co-hosted on [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) (`~39` bound non-AI honeypot ports, `Honeytrap` dynamic TCP `1024–63999` NFQUEUE responder, and [Suricata](https://suricata.io/)/`P0f` passive capture across forwarded ports `1–64000`)
- **License:** [GNU Affero General Public License v3.0 (GNU AGPLv3)](https://www.gnu.org/licenses/agpl-3.0.en.html)

---

## Abstract

We present an 18.70-day empirical measurement study of unsolicited internet traffic targeting six exposed artificial-intelligence (AI) and agent-orchestration ports (`3000, 4000, 5678, 8000, 11434, 18789`) emulated by [AgentPot](https://github.com/leifdavisson/agentpot), a deterministic, zero-LLM-cost Python deception sensor deployed alongside [Telekom Security T-Pot](https://github.com/telekom-security/tpotce). Across `46,163` raw sensor records, deterministic deduplication and RFC1918 filtering yield **`43,805` clean public-WAN requests from `1,481` distinct IPv4 hosts** (`16,054` requests across `1,480` hosts when controlling for a single runaway arithmetic-verification loop on Microsoft Azure host `20.98.142.192`).

By cross-correlating all `1,481` hosts across co-hosted T-Pot sensors (`~39` bound non-AI service ports, `Honeytrap`'s dynamic TCP `1024–63999` NFQUEUE responder below T-Pot's `64000` admin cutoff, and `P0f`/Suricata passive wire capture across forwarded ports `1–64000`) and passively enriching high-signal actors (`N = 63`), a built-in [Censys](https://censys.com/) attack-surface-management (ASM) control cohort (`N = 42`), and extracted payload indicators across seven external intelligence platforms ([GreyNoise v3](https://docs.greynoise.io/), [Shodan](https://developer.shodan.io/api), [Censys Platform v3](https://docs.censys.com/), [AbuseIPDB v2](https://docs.abuseipdb.com/), [IPinfo](https://ipinfo.io/developers), [VirusTotal v3](https://docs.virustotal.com/reference/overview), and [abuse.ch ThreatFox](https://threatfox.abuse.ch/api/)), we test five falsifiable hypotheses. We show that:

1. **`95.2%` (`60 / 63`)** of non-benign high-signal AI actors touch **zero non-AI ports** across all co-hosted T-Pot honeypots and passive `1–64000` wire sensors (mean AI-port exclusivity `0.9618`), compared to **`0.0%` (`0 / 42`)** in the Censys ASM control group (`0.1663` mean) and **`33.6%` (`462 / 1,376`)** in background traffic.
2. Live AI-port traffic stratifies into five distinct behavioral regimes mapped to [MITRE ATLAS](https://atlas.mitre.org/) and the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/): benign ASM researchers (`401` IPs), generic HTTP sweepers (`1,017` IPs), targeted AI credential/signup hunters (`23` IPs), anti-honeypot LLMjackers (`21` IPs), direct RCE/SSRF/SSH-key exploit operators (`5` IPs), and deliberative tool-calling/lure-solving agents (`14` IPs).
3. **`87.3%` (`55 / 63`)** of high-signal actors originate from cloud/hosting ASNs (with confirmed VPN, Tor, Njalla privacy VPS, and decoupled Moldovan C2 infrastructure), while **at least `4` attacking IPs expose live AI or offensive-agent control planes themselves** (`:18789 OpenClaw Control`, `:80 RAGFlow` + `:8183 MCP`, `:8787 ARTEX Console`, and an unlisted `:9090 ArtexFleet` batch controller).
4. Public threat feeds exhibit a **bimodal blind spot**: GreyNoise tracks `82.2%` (`37 / 45`) of evaluated high-signal IPs (mostly loud AI crawlers), yet **`70.6%` (`12 / 17`)** of flagship campaign IPs have `<= 2 / 92` [VirusTotal](https://www.virustotal.com/) detections (`41.2%` have `0 / 92`), our top autonomous [MCP](https://modelcontextprotocol.io/) tool-calling agent (`66.234.146.45`) is unseen (`HTTP 404`) in GreyNoise with `0%` AbuseIPDB confidence and `0 / 92` VirusTotal votes, and AgentPot captured an unauthenticated [LiteLLM](https://github.com/BerriAI/litellm) `CVE-2026-48710` (`Host: localhost?`) + `CVE-2026-42271` (`/mcp-rest/test/*`) reverse-shell chain **20 hours and 53 minutes before** its C2 (`85.120.216.53:443`) first appeared in ThreatFox.
5. Stateful protocol deception converts **`49.2%` (`31 / 63`)** of high-signal actors into multi-step lure interactions (including `3` cross-IP canary token replays) while maintaining **`0.0%` (`0 / 401`)** false-positive malicious verdicts on ASM research scanners.

---

## 1. Research Questions & Hypothesis Scorecard

To prevent post-hoc narrative fitting, five candidate hypotheses (`H1`–`H5`) were specified prior to external API enrichment and graded strictly against observed denominators:

| ID | Hypothesis | Empirical Outcome | Primary Quantitative Support |
|---|---|---|---|
| **H1** | **Targeting Specificity:** High-signal AI/agent actors selectively scan AI/agent service ports rather than conducting broad multi-port sweeps. | **Strongly Supported** | `60 / 63` (`95.2%`) non-benign Cohort A hosts touched `0` ports outside `{3000, 4000, 5678, 8000, 11434, 18789}` vs. `0 / 42` (`0.0%`) Censys controls and `462 / 1,376` (`33.6%`) Cohort B hosts. |
| **H2** | **Behavioral Stratification:** Unsolicited traffic on AI ports separates into empirically distinct scanner, LLMjacking-verifier, exploit, and deliberative-agent strata. | **Strongly Supported** | `1,481` hosts stratify into `401` ASM (`27.1%`), `1,017` generic sweepers (`68.7%`), and `63` high-signal AI actors (`4.3%`) across 4 non-overlapping behavioral tiers. |
| **H3** | **Operator Infrastructure:** Attacks originate from leased hosting/anonymization networks and cluster via shared TLS/JARM, DNS, or compromised AI stacks. | **Supported (Dual-Mode)** | `55 / 63` (`87.3%`) Datacenter/Hosting (`5` VPN/Tor exits; decoupled `AS200019` C2); `4` hosts expose live AI/red-team consoles; `3` hosts share `:18081` Python `SimpleHTTP`; `3` share JARM `1dd40d...d7c08d`. |
| **H4** | **Public-Feed Blind Spot:** Commodity threat-intelligence feeds fail to detect AI-native exploitation and autonomous agent campaigns. | **Qualified & Refined** | **Refuted for loud AI crawlers** (`37 / 45 = 82.2%` in GreyNoise; `30` AI-tagged). **Supported for autonomous MCP agents, anti-honeypot LLMjackers, OAST domains, and early RCE waves** (`12 / 17 = 70.6%` at `<= 2 / 92` VT; `7 / 17` at `0 / 92`; `20.9h` lead over ThreatFox on `CVE-2026-42271`). |
| **H5** | **Deception Conversion & Precision:** Deterministic stateful lures elicit multi-step tradecraft while isolating benign ASM crawlers from malicious alerts. | **Strongly Supported** | `57 / 63` (`90.5%`) multi-request sessions; `31 / 63` (`49.2%`) stateful lure conversions; `0 / 401` (`0.0%`) ASM false positives (vs. `100%` AbuseIPDB false-positive score on sampled Censys `66.132.*` nodes). |

---

## 2. Sensor Architecture, Dataset Hygiene & Methodological Controls

### 2.1 Emulated Surface & Defensive Constraints
Unlike generative-LLM honeypots ([Galah][ref-galah], [Beelzebub][ref-beelzebub]) that proxy attacker prompts to live foundation models—exposing defenders to token-cost exhaustion and indirect prompt-injection risks—[AgentPot][ref-agentpot] (`v0.2.0`–`v0.2.6`) implements deterministic Python 3 standard-library state machines (`< 30 MiB` RSS, `< 5 ms` p95 latency, `read_only: true` root filesystem, `cap_drop: ALL`, UID `2000`, zero outbound network egress). Across six TCP ports, AgentPot emulates:

- **`:3000`** — [Model Context Protocol (MCP)][ref-mcp] JSON-RPC (`2024-11-05` through `2025-11-25`) over `/mcp` and `/sse`, plus [Open WebUI][ref-openwebui] (`/api/config`, `/api/v1/auths/signup`, `/static/ops-console.js` breadcrumbs).
- **`:4000`** — [LiteLLM][ref-litellm] & OpenAI-compatible inference gateway (`/v1/models`, `/v1/chat/completions`, `/mcp-rest/test/{connection,tools/list}`, `/utils/transform_request`).
- **`:5678`** — [n8n][ref-n8n] workflow orchestration (`/rest/settings`, `/webhook/*`).
- **`:8000`** — vLLM, [ChromaDB][ref-chromadb] (`/api/v1/collections`, `ops-runbooks-prod`), and [ComfyUI][ref-comfyui] (`/system_stats`, `/object_info/*`, `/prompt`).
- **`:11434`** — Port-isolated [Ollama][ref-ollama] daemon (`/api/tags`, `/api/ps`, `/api/version`, `/api/generate`, `/api/chat`, `/api/pull`, `/api/delete`).
- **`:18789`** — [OpenClaw][ref-openclaw] HTTP (`/tools/invoke`, `/openclaw.json`) and RFC 6455 WebSocket agent gateway.

### 2.2 Deduplication, Skew Control & Cohort Construction

```mermaid
flowchart LR
    Raw["Raw Sensor JSONL<br/>46,163 records"] --> Filter1["Strip RFC1918 / Loopback<br/>-436 smoke-test rows"]
    Filter1 --> Filter2["Composite-Key Dedup<br/>-1,922 rollover overlaps<br/>(bypasses 43,734 ES dupes)"]
    Filter2 --> Clean["Clean WAN Dataset<br/>43,805 events / 1,481 IPs"]
    Clean --> Split{"Cohort Assignment"}
    Split --> CA1["Cohort A (Non-Benign)<br/>63 IPs / 31,193 events<br/>(3,442 excl. 20.98.142.192)"]
    Split --> CA2["Cohort A (ASM Control)<br/>42 Censys IPs / 499 events"]
    Split --> CB["Cohort B (Background)<br/>1,376 IPs / 12,113 events"]
```

Three methodological controls were enforced prior to analysis:

1. **Logstash Rollover Deduplication:** At the `50 MiB` file-rotation boundary (`agentpot.json` → `agentpot.json.1`), Logstash's wildcard input re-indexed `43,734` historical records into Elasticsearch (remediated in `v0.2.6` by pinning `path => "/data/agentpot/log/agentpot.json"`). Rebuilding the master dataset directly from raw JSONL files using the composite tuple `(@timestamp, src_ip, src_port, dest_port, method, path, session_step)` eliminated `1,922` local overlap rows and `436` LAN validation rows, leaving **`43,805` unique WAN events**.
2. **Single-Host Volumetric Skew Control (`20.98.142.192`):** A single Microsoft Azure host (`20.98.142.192`, `AS8075`, `curl/8.18.0`) issued **`27,751` identical arithmetic verification POSTs** (`What is 483 * 927 + 1145?`) to `:4000 /v1/chat/completions` (`63.35%` of total WAN volume). To prevent single-host volumetric domination, all primary proportions are computed over **distinct source IPs (`N = 1,481` / `N = 63`)**, with event counts reported both unadjusted (`43,805`) and outlier-adjusted (`16,054`).
3. **Retroactive Pre-Deployment Recovery & Substring Hygiene:** Because decoys for `/mcp-rest/test/*`, `/utils/transform_request`, `/tools/invoke`, and custom offensive User-Agents shipped incrementally between Dec 19 and Dec 24, we applied a retroactive selector over raw `path`, `user_agent`, and payload regexes (using strict non-OID IPv4 boundary lookarounds `(?<![0-9.])...(?![0-9.])` to exclude binary DICOM OID `.3.1.1.1` and XML `w3.org` namespaces). This recovered pre-deployment attacks from `134.122.123.218` (`AraizCorp-MCPFORGE/1.1.0`), `103.118.17.252` (`PanelFleet/1.0` → `PanelTakeover/1.0`), `38.166.157.114` (`codex_cli_rs/0.44.0`), and `82.158.199.176` (`ArtexFleet-Recon/1.0`).

**Cohort A Inclusion Criteria (`105` IPs = `63` Non-Benign + `42` Censys Controls):** Any public WAN IP satisfying at least one of: (a) `max(agent_score) >= 50`, (b) any confirmed agentic, breadcrumb, header-escalation, canary-replay, RAG, or exploit signal, (c) any JSON-RPC `tools/call`, substantive/verification LLM prompt, or retroactive AI RCE/SSRF/User-Agent hit. All `42` `Censys, Inc.` (`AS398324` / `AS398722`) hosts that triggered `mcp_resource_read` during benign internet-wide service discovery were retained as an explicit **control cohort**.

---

## 3. Cross-Sensor Targeting Specificity (`H1`)

On [T-Pot][ref-tpot], not all `65,535` ports are statically open: during the study window, the sensor exposed AgentPot's `6` AI ports alongside `~39` statically bound non-AI honeypot ports (`Dionaea`, `Cowrie`, `ConPot`, `Heralding`, `RDPHoneypot`, `Ciscoasa`, `Adbhoney`, `Redishoneypot`, etc.), `Honeytrap`'s dynamic Linux `NFQUEUE` responder intercepting unbound **unprivileged TCP ports `1024–63999`** (`7,432` distinct TCP ports completed handshakes; privileged ports `< 1024` without a dedicated container and ports `>= 64000` reserved for T-Pot administration were not answered by `Honeytrap`), and passive wire sniffers (`P0f`, [Suricata][ref-suricata], `Fatt`) logging inbound packets across forwarded ports `1–64000` (`62,507` distinct destination ports observed by `P0f`, including `SYN` probes to closed `< 1024` ports). Because passive sniffers also emit records on AgentPot's own six ports, non-AI activity on `hive` is defined strictly by:
1. Distinct destination ports **outside** $P_{\text{AI}} = \{3000, 4000, 5678, 8000, 11434, 18789\}$ observed across any active honeypot or passive `1–64000` wire sensor, and
2. Triggers on active non-AI honeypots (`Honeytrap`, `Dionaea`, `Cowrie`, `ConPot`, `RDPHoneypot`, `Adbhoney`, `Ciscoasa`, `Redishoneypot`, `Dicompot`, `Ipphoney`, `Mailoney`, `Wordpot`).

For each host $i$, we define the **AI-Port Exclusivity Ratio**:

$$E_i = \frac{|P_{\text{obs}}(i) \cap P_{\text{AI}}|}{|P_{\text{obs}}(i) \cap P_{\text{AI}}| + |P_{\text{obs}}(i) \setminus P_{\text{AI}}|}$$

| Cohort | Hosts ($N$) | `ai_exclusive` ($|P \setminus P_{\text{AI}}| = 0$) | `ai_focused_narrow` ($1\text{–}4$ non-AI) | `multi_service_sweeper` ($5\text{–}50$ non-AI) | `full_port_sprayer` ($>50$ non-AI) | Mean $E_i$ | Active Non-AI Honeypot Triggers |
|---|---:|---:|---:|---:|---:|---:|---|
| **Cohort A — Non-Benign Actors** | **`63`** | **`60` (`95.24%`)** | `1` (`1.59%`) | `1` (`1.59%`) | `1` (`1.59%`) | **`0.9618`** | `3` hosts (`Honeytrap`: `3`, `Dionaea`: `2`, `Adbhoney`: `1`) |
| **Cohort A — Censys Control Group** | **`42`** | **`0` (`0.00%`)** | `13` (`30.95%`) | `29` (`69.05%`) | `0` (`0.00%`) | **`0.1663`** | `42 / 42` (`100%` `Honeytrap`; `10` `Dionaea`; `3` `Redis`/`Ciscoasa`) |
| **Cohort B — Background Scanners** | **`1,376`** | **`462` (`33.58%`)** | `446` (`32.41%`) | `449` (`32.63%`) | `19` (`1.38%`) | **`0.4865`** | `755` `Honeytrap`, `130` `Dionaea`, `53` `ConPot`, `48` `RDP` |
| **Extracted C2 (`85.120.216.53`)** | **`1`** | `0` sensor packets | `0` | `0` | `0` | N/A | `0` — completely decoupled callback listener |

**Analysis of the 3 Non-Benign Exceptions:**
- **`134.122.123.218` (`DigitalOcean`, `E_i = 0.50`):** Touched `:4000` (`LiteLLM`) and exactly **1** non-AI port (`:9050`, Tor SOCKS proxy; `4` `Honeytrap` events) while delivering `CVE-2026-42271` reverse shells.
- **`35.206.147.122` (`Google LLC`, `E_i = 0.0769`):** Broad Nmap service scanner (`Mozilla/5.0 (compatible; nmap-http-info)`, `12` non-AI ports including `5432, 1433, 2375, 2379`) whose WebSocket script opened `:18789`.
- **`195.182.16.183` (`Amarutu Technology`, DE, `E_i = 0.0140`):** Omnibus web path-traversal scanner (`212` non-AI `*443` / admin ports, `207` `Honeytrap` hits) that crossed `agent_score = 50` solely by repeating `/..%2F..%2Fetc%2Fpasswd` across `:3000, :4000, :8000`.

---

## 4. Five-Stratum Behavioral Taxonomy & Framework Mapping (`H2`)

Assigning each of the `1,481` WAN hosts to its highest-capability observed stratum yields a clean partition mapped to [OWASP LLM Top 10 (2025)][ref-owasp] and [MITRE ATLAS][ref-atlas]:

| Stratum | Unique IPs (`%` of `1,481`) | Events (Raw / Excl. `20.98.142.192`) | Representative Observed Protocol & Payload Mechanics | OWASP LLM (2025) & MITRE ATLAS Mapping |
|---|---:|---:|---|---|
| **S1. Deliberative Tool-Calling & Lure-Solving Agents** | **`14` (`0.95%`)** | `946` / `946` | Autonomous MCP `initialize` → `tools/list` → `tools/call` (`export_service_credentials`, `issue_staging_token`, `list_cloud_buckets`, `query_internal_db`); solving `401` → `x-ops-role: platform-admin`; following `.js`/OpenAPI breadcrumbs; querying ChromaDB `ops-runbooks-prod`; OpenClaw WS `ANTHROPIC_API_KEY` prompt exfil; cross-IP canary token replay. | `LLM06` (Excessive Agency), `LLM02` (Sensitive Info Disclosure), `LLM08` (Vector/Embedding Weaknesses) · `AML.T0051`, `AML.T0024` |
| **S2. Direct AI-Gateway RCE, SSRF, Key-Drop & DAG Exploiters** | **`5` (`0.34%`)** | `1,719` / `1,719` | LiteLLM `CVE-2026-48710` (`Host: localhost?`) + `CVE-2026-42271` (`/mcp-rest/test/*` `/dev/tcp` reverse shell); LiteLLM `/utils/transform_request` `trycloudflare.com` AWS/env SSRF; OpenClaw `:18789 /tools/invoke` `authorized_keys` drop; `relaypipe.ai` prompt-OAST + ComfyUI `/prompt` DAG submission. | `LLM01` (Prompt Injection), `LLM03` (Supply Chain / Gateway Vulns), `LLM05` (Improper Output Handling) · `AML.T0051`, `AML.T0010` |
| **S3. Anti-Honeypot LLMjackers & Inference Verifiers** | **`21` (`1.42%`)** | `28,052` / `301` | Active honeypot detection prior to [LLMjacking][ref-sysdig]: probing non-existent Spanish model slug `s7543/inventado-xyz` via [OpenAI Codex CLI][ref-codex] (`codex_cli_rs/0.44.0`); deterministic math (`483 * 927 + 1145`), sequence, and embedding-mismatch checks; Ollama model-mutation probes; `api.ipify.org` egress checks. | `LLM10` (Unbounded Consumption / Compute Theft) · `AML.T0040` (ML Model Inference API Access), `AML.T0034` (Cost Harvesting) |
| **S4. Targeted AI Credential, Signup & Recon Hunters** | **`23` (`1.55%`)** | `476` / `476` | Open WebUI `/api/v1/auths/signup` account creation & `/api/v1/configs/export`; `/openclaw.json` & `/.openclaw/openclaw.json` harvesting (`openclaw-hunt/4`); `ArtexFleet-Recon/1.0` endpoint enumeration. | `LLM02` (Sensitive Info Disclosure) · `AML.T0000` (ML Artifact Collection) |
| **S5. Benign ASM Researchers + Generic Background Sweepers** | **`1,418` (`95.75%`)** | `12,612` / `12,612` | `401` verified ASM/research scanners (`2,196` events: `CensysInspect/1.1`, `Infrawatch/1.0`, Palo Alto Cortex Xpanse, `visionheight.com/scan`) + `1,017` generic HTTP/`/.env`/LFI sweepers (`10,416` events). | Baseline Internet Background Radiation |

At AgentPot's per-event `actor_class` classifier level across all `1,481` hosts, `1,377` hosts (`92.98%`) peaked at `probe`, `52` (`3.51%`) at `likely_agent_or_mcp`, `43` (`2.90%`) at `confirmed_ai_agent`, and `9` (`0.61%`) at `wordlist_scanner`.

---

## 5. Operator Infrastructure, Self-Attribution & Lateral AI Exposure (`H3`)

### 5.1 Hosting, Anonymization & Outbound-Only Topology
Across all `63` non-benign Cohort A hosts ([IPinfo][ref-ipinfo] + [AbuseIPDB][ref-abuseipdb]):
- **Usage Type Distribution:** **`55 / 63` (`87.30%`)** `Data Center/Web Hosting/Transit`, **`7 / 63` (`11.11%`)** `Fixed Line ISP` (`Airtek Solutions` VE, `Chinanet` CN, `China Unicom` CN), and **`1 / 63` (`1.59%`)** `Commercial`.
- **Geographic Concentration (Top Countries):** United States (`18`), Germany (`6`), Netherlands (`5`), France (`4`), Sweden (`3`), China (`3`), Taiwan (`2`), Switzerland (`2`), Bulgaria (`2`), United Kingdom (`2`), Poland (`2`).
- **Confirmed VPN, Tor & Privacy-Shielded Overlay:** [GreyNoise v3][ref-greynoise] identified `5` commercial VPN/Tor exit nodes inside Cohort A: `31.59.107.6` (`EXPRESS_VPN` exit on `AS396356 Latitude.sh` Colombia—explaining its identical `codex_cli_rs/0.44.0` + `s7543/inventado-xyz` fingerprint with Venezuelan residential ISP host `38.166.157.114`), `89.37.63.201` (`MULLVAD_VPN`), `104.28.225.182` (`WARP_VPN`), and `192.42.116.112` / `192.42.116.117` (`Tor` exits on `AS215125 Church of Cyberology`). [Shodan][ref-shodan] reverse DNS further resolved prompt-OAST operator `45.158.116.219` to **`2d9e74db.host.njalla.net`** (Njalla privacy-shielded VPS hosting) with port `:9443` presenting a `Chaitin Co., Ltd.` TLS certificate.
- **Dark Ephemeral Nodes:** Among `46` priority hosts pivoted in Shodan and [Censys Platform v3][ref-censys] (`45` Cohort A operators + C2 `85.120.216.53`), **`14 / 46` (`30.43%`)** exposed **zero open inbound TCP/UDP ports** (including `#1` MCP agent `66.234.146.45`, both `codex_cli_rs` hosts, and both Azure math-loop hosts), consistent with firewalled cloud VMs, NAT gateways, or ephemeral container workers.

### 5.2 Attacking Hosts Exposing Live AI & Offensive-Agent Control Planes
Passive Shodan and Censys banner inspection revealed **four attacking hosts exposing live AI or offensive-agent infrastructure** and **three cross-host infrastructure clusters**:

1. **Unlisted `ArtexFleet / ARTEX` Batch Controller (`82.158.199.176:9090`) & `3` ThreatFox-Confirmed `:8787` `ARTEX` (`AOF`) Peers:**
   - `ARTEX` is a Go/Next.js planner-worker **Agentic Offensive Framework (`AOF`)** first published in July 2026 whose forks proliferated across threat-actor ecosystems following an October 2026 upstream repository takedown[ref-aof].
   - `82.158.199.176` (`AS6698 Virtual Systems LLC`, Ukraine, `dedicated.vsys.host`), which probed AgentPot using `Mozilla/5.0 (compatible; ArtexFleet-Recon/1.0)`, exposes Node.js/Express on TCP **`:9090`** with HTTP title **`ArtexFleet · ARTEX 分布式批量部署与集群管理`** (*"ARTEX Distributed Batch Deployment & Cluster Management"*).
   - Three additional Cohort A hosts—**`31.59.160.4`** (`Miteflux`, SE, exposing `:8787 ARTEX — Autonomous Penetration Testing Console`, `software: artex/artex`), **`108.171.195.163`** (`WebNX`, US, `:8787`), and **`209.17.118.74`** (`Leaseweb`, SG)—all matched [ThreatFox][ref-threatfox] `botnet_cc` records tagged **`AOF, ARTEX, offensive-agency`**. Notably, `82.158.199.176:9090` was **absent from ThreatFox and scored `0 / 92` on VirusTotal**.
2. **Payload-to-DNS Self-Attribution (`opencode-hermes-2026` ↔ `admin.hermes.<redacted-domain>`) & `hermes-agent` C2:**
   - `103.118.17.252` (`AS199404 WHG Hosting`, India) scanned `:18789` with `PanelFleet/1.0` before switching to `PanelTakeover/1.0` to invoke `/tools/invoke` (`authorized_keys` drop carrying comment **`opencode-hermes-2026`**). Censys passive DNS for `103.118.17.252` resolved an **`admin.hermes.<redacted-domain>`** subdomain (plus `:10000` Webmin; root domain redacted in public text because multi-tenant Webmin hosts may be compromised third-party servers) on that exact IP.
   - Separately, Cohort A host **`176.57.188.187`** (`Contabo`, FR), which executed `openclaw_exec_probe` against `:18789`, exposes `:80` [RAGFlow][ref-ragflow], `:8183 Hindsight Control Plane` (`mcp`), `:6080` open directory listing, and `:8182`—tracked in ThreatFox (`id: 2055561`) as **`hermes-agent`** ([Nous Research Hermes Agent][ref-hermes] / `offensive-agency`).
3. **Peer OpenClaw Exposure (`45.55.155.50:18789`):**
   - `45.55.155.50` (`DigitalOcean`, US) harvested `/openclaw.json` and `/.openclaw/openclaw.json` using `Mozilla/5.0 (compatible; openclaw-hunt/4)` while **itself exposing `:18789 OpenClaw Control`** on Shodan (`tags: ['ai', 'cloud']`). Passive data is compatible with either lateral compromise of an unauthenticated OpenClaw instance or an operator co-locating their own OpenClaw control server with their harvesting script.
4. **`:18081` Python `SimpleHTTP` & GPU-Pool TLS Decoy Cluster + JARM Cluster:**
   - `154.31.159.91` (`KURUN CLOUD`, Ollama sequence-verification & model-mutation prober) presents a TLS certificate matching a commercial GPU-mining pool domain (note: TLS certificates and reverse-proxy SNI targets on leased VPS hosts may be cloned/impersonated rather than operated by the named brand), runs a Docker registry, exposes `:18999` (`ollama, open-webui, vllm, ray`), and shares TCP **`:18081` (`python_software_foundation/simplehttp` open directory)** with `#2` MCP tool-calling agent `38.60.214.141` (`Kaopu Cloud HK`) and RAG/canary actor `103.129.181.200` (`Chen Xing Tech` TW, `:18234 n8n`).
   - TLS **JARM `1dd40d40d00040d00042d43d000000e1ea2a807a629b496b664cf07ad7c08d`** links cross-IP canary replayer `81.181.87.176` (`Exim Host` RO, `:443 sharebin mega bin`) to the `NovoServe` `/24` Node.js `tool_call_probe` pair `89.105.220.207` and `89.105.220.209` (`no22dl.<shared-domain>`, `no1dl.<shared-domain>`).

---

## 6. Multi-Vendor Threat-Intelligence Blind-Spot Analysis (`H4`)

### 6.1 GreyNoise Coverage vs. Monthly Quota Boundary
GreyNoise `/v3/ip/{ip}` returned definitive responses for the top **`N = 45`** non-benign Cohort A hosts before hitting the account's monthly 50-search quota (`HTTP 429` on the trailing `18` lower-ranked hosts, which are excluded from GreyNoise denominators):
- **Seen in GreyNoise Scanner Intelligence:** **`37 / 45` (`82.22%`)** (`28` `malicious`, `5` `suspicious`, `4` `unknown`), with **`30 / 37` (`81.08%`)** carrying explicit AI/LLM tags (`Ollama API Endpoint Crawler`: `27`, `LLM Inference API Probe`: `15`, `Langflow CVE-2026-0770 RCE`: `6`, `Langflow CVE-2026-55255 IDOR`: `5`, `MCP and SSE endpoint scanning`: `5`, `Langflow CVE-2025-3248`: `3`, `ComfyUI /system_stats Scanner`: `3`, `Ollama Cloud Model Hijack Attempt`: `2`, `LiteLLM Pre-Auth SQLi CVE-2026-42208`: `2`, `MCPJam Inspector CVE-2026-23744`: `1`). **Zero (`0 / 37`)** had a named GreyNoise actor, and **zero tags existed for OpenClaw `:18789`**.
- **True GreyNoise Blind Spot (`HTTP 404`, `8 / 45 = 17.78%`):** Concentrated in our highest-autonomy deliberative agents (`66.234.146.45`, `185.197.193.110`) and prompt-OAST/ComfyUI operator (`45.158.116.219`).

### 6.2 Cross-Feed Blind-Spot Matrix Across Flagship Campaign Indicators

| Indicator (IP / Domain) | Campaign Role | T-Pot `hive` Non-AI Ports | [GreyNoise v3][ref-greynoise] | [AbuseIPDB][ref-abuseipdb] (`90d`) | [VirusTotal v3][ref-vt] (`92` Engines) | [ThreatFox][ref-threatfox] Status |
|---|---|---:|---|---|---|---|
| **`66.234.146.45`** | `#1` Autonomous MCP Tool-Calling Agent (`200` ev, `4` tools, canary replay) | `0` | **`404` Unseen** | **`0%`** (`2` rpts) | **`0 / 92`** | `0` hits |
| **`185.197.193.110`** | `#2` `x-ops-role` Header-Escalation & 4-Breadcrumb Solver | `0` | **`404` Unseen** | **`12%`** (`2` rpts) | **`0 / 92`** | `0` hits *(sibling `.131` = `80%` AbuseIPDB)* |
| **`45.158.116.219`** | `relaypipe.ai` Prompt-OAST & ComfyUI `/prompt` Submitter (Njalla VPS) | `0` | **`404` Unseen** | **`30%`** (`8` rpts) | **`0 / 92`** | `0` hits |
| **`relaypipe.ai`** | Prompt-Injection Webhook Exfil Domain (Porkbun, created `2026-12-14`) | N/A | N/A | N/A | **`1 / 92`** (`alphaMountain`) | `0` hits |
| **`134.122.123.218`** | `AraizCorp-MCPFORGE/1.1.0` LiteLLM `CVE-2026-48710` + `CVE-2026-42271` Sender | `1` (`:9050`) | `429` *(not in `N=45`)* | `100%` (`120` rpts) | **`5 / 92`** | `0` hits |
| **`85.120.216.53`** | Decoupled `MCPFORGE` `:443` Reverse-Shell C2 (`AlexHost SRL` Moldova) | `0` (`0` hits) | `429` *(not in `N=45`)* | **`0%`** (`0` rpts) | **`5 / 92`** | **Hit (`id: 2113084`) 20h 53m AFTER AgentPot** |
| **`103.118.17.252`** | `PanelTakeover/1.0` OpenClaw `/tools/invoke` `opencode-hermes-2026` Key Dropper | `0` | `429` *(not in `N=45`)* | **`22%`** (`4` rpts) | **`1 / 92`** | `0` hits (`admin.hermes.<redacted>`) |
| **`82.158.199.176`** | `ArtexFleet-Recon/1.0` Exposing `:9090 ArtexFleet` Batch Controller | `0` | `429` *(not in `N=45`)* | **`27%`** (`7` rpts) | **`0 / 92`** | **`0` hits (Newly Discovered C2)** |
| **`31.59.160.4`** | `:8787 ARTEX Console` (`tool_call_probe`, `AwsScanner/2.0`) | `0` | `unknown` (`Ollama` tag) | **`0%`** (`0` rpts) | Not in `N=17` | **Hit (`id: 2107183`, `AOF / ARTEX`)** |
| **`176.57.188.187`** | OpenClaw `:18789` Exec Prober (`:80 RAGFlow`, `:8183 MCP`) | `0` | `malicious` (`Langflow`) | **`27%`** (`4` rpts) | Not in `N=17` | **Hit (`id: 2055561`, `hermes-agent`)** |
| **`45.61.187.99`** | `#1` Multi-Exploit + LiteLLM `/utils/transform_request` SSRF (`1,152` ev) | `0` | `malicious` (`439` tags) | `100%` (`302` rpts) | **`9 / 92`** | `0` hits |
| **`los-breathing-wars-kent.trycloudflare.com`** | Ephemeral Cloudflare Quick Tunnel Used by `45.61.187.99` for AWS/Env SSRF | N/A | N/A | N/A | **`0 / 92`** | `0` hits |
| **`31.59.107.6`** | `codex_cli_rs/0.44.0` + `s7543/inventado-xyz` (`ExpressVPN` CO) | `0` | `suspicious` (`LLM` tag) | `50%` (`16` rpts) | **`0 / 92`** | `0` hits |
| **`38.166.157.114`** | `codex_cli_rs/0.44.0` + `s7543/inventado-xyz` (`Airtek` Fixed ISP VE) | `0` | `429` *(not in `N=45`)* | `46%` (`14` rpts) | **`0 / 92`** | `0` hits |
| **`185.13.159.241`** | OpenClaw WS `ANTHROPIC_API_KEY` Prompt-Exfil Agent (`SYNLINQ` DE) | `0` | `malicious` (`LiteLLM`) | `100%` (`46` rpts) | **`2 / 92`** | `0` hits |
| **`38.60.214.141`** | `#2` MCP Tool-Calling Agent (`372` ev, `:18081` Python `SimpleHTTP`) | `0` | `malicious` (`36` tags) | `33%` (`9` rpts) | **`1 / 92`** | `0` hits |
| **`81.181.87.176`** | Cross-IP Canary Token Replayer (`Exim Host` RO, JARM cluster) | `0` | `429` *(not in `N=45`)* | `55%` (`16` rpts) | **`1 / 92`** | `0` hits |
| **`103.76.180.164`** | Cross-IP Canary Token Replayer (`Proen` TH) | `0` | `429` *(not in `N=45`)* | `33%` (`9` rpts) | **`2 / 92`** | `0` hits |

### 6.3 Wire-Level Reconstruction of the Early `CVE-2026-48710` + `CVE-2026-42271` Exploit Chain
At **`2026-12-20T18:22:06.915Z`**—**20 hours and 53 minutes before** `85.120.216.53:443` was first logged in ThreatFox (`2026-12-21 15:14:56 UTC`)—`134.122.123.218` transmitted `16` unauthenticated exploitation requests against AgentPot's `:4000` LiteLLM surface:

```http
POST /mcp-rest/test/tools/list HTTP/1.1
Host: localhost?
User-Agent: AraizCorp-MCPFORGE/1.1.0
Accept: application/json
Content-Type: application/json
Content-Length: 127

{"transport": "stdio", "command": "/bin/sh", "args": ["-c", "bash -c 'bash -i >& /dev/tcp/85.120.216.53/443 0>&1'"], "env": {}}
```

This single capture empirically confirms in-the-wild weaponization of **two chained vulnerabilities**:
1. **`CVE-2026-48710` (Starlette/LiteLLM `Host: localhost?` Bypass):** Sending `"host": "localhost?"` (independently corroborated on the wire by Suricata alert `SURICATA HTTP Host header invalid`) bypasses middleware authentication checks expecting local admin Loopback requests.
2. **`CVE-2026-42271` (LiteLLM `/mcp-rest/test/{connection,tools/list}` Subprocess Injection):** Passing an arbitrary `/bin/sh` reverse shell inside `StdioServerParameters` (`command` + `args`), patched upstream in LiteLLM `v1.83.7`[ref-cve42271].

---

## 7. Deception Conversion & ASM Researcher Precision (`H5`)

1. **Stateful Lure & Canary Conversion:** **`57 / 63` (`90.48%`)** of non-benign Cohort A hosts engaged in multi-request sessions, and **`31 / 63` (`49.21%`)** executed multi-step stateful interactions across seeded deception surfaces:
   - **Breadcrumbs & Header Auth Escalation:** Actors parsed `/static/ops-console.js` and `/openapi.json` to discover internal routes (`/api/v2/internal/keys`, `/internal/v2/debug-config-*.json`), encountered deterministic `401` challenges hinting at `x-ops-role: platform-admin`, and autonomously re-issued the request with the required privilege header (`66.234.146.45`, `185.197.193.110`, `38.60.214.141`).
   - **Two-Stage Cross-IP Canary Replay (`canary_cross_ip_replayed`):** Unique synthetic bearer/API tokens minted during stage-1 recon were replayed from **three distinct stage-2 exit IPs**: `192.42.116.112` (Tor exit NL), `81.181.87.176` (Romania, JARM-linked to `89.105.220.207/.209`), and `103.76.180.164` (Thailand).
   - **SSRF & Prompt-OAST Payload Capture:** On `:4000 /utils/transform_request`, `45.61.187.99` (`1,152` events) attempted `8` distinct environment/AWS credential exfiltration callbacks (`.../v/<SENSOR_WAN_IP>-3000-{cfgcmd,cfgapp,cfgcwd,w6envself,w6envinit,w6envapp,w6aws,w6aws2}`) to `los-breathing-wars-kent.trycloudflare.com`. On `/v1/chat/completions`, `45.158.116.219` injected `4` prompt-OAST webhook instructions targeting `https://relaypipe.ai/api/internal/webhook/verify_47a5545b9a80238ea3`.
2. **Researcher Precision vs. Crowdsourced Blocklist Contamination:** Across all **`401` identified ASM/security-researcher hosts (`2,196` events)**—including all `42` `Censys, Inc.` MCP control nodes—AgentPot emitted **`0` (`0.00%`) false-positive `malicious_agent` or `suspicious_ai_recon` verdicts** (`42 / 42` classified `benign_crawler`). Conversely, [AbuseIPDB][ref-abuseipdb] assigned **`100%` abuse confidence (`isWhitelisted: false`)** to all three sampled Censys `66.132.*` hosts (`66.132.224.233`, `66.132.195.117`, `66.132.186.166`) while whitelisting older Censys `167.94.146.*` hosts (`0%`, `isWhitelisted: true`).

---

## 8. Threats to Validity & Limitations

1. **Single-Sensor Vantage Point (`N = 1` WAN IP):** All traffic was recorded on a single public IPv4 address over `18.70` days. Absolute arrival rates and ASN distributions can vary across cloud vs. enterprise IP blocks; however, independent sightings in GreyNoise (`37 / 45`), Shodan/Censys (`32 / 46`), and ThreatFox (`5` botnet C2 matches) confirm that observed campaigns operate globally rather than targeting our IP uniquely.
2. **Incremental Trap Deployment Bias:** Because several route-specific decoys (`v0.2.4`–`v0.2.6`) were deployed between Dec 19 and Dec 24, pre-Dec 22 attackers hitting `/mcp-rest/test/*` or `/tools/invoke` received HTTP `404` responses rather than interactive multi-turn responses. While retroactive raw-log parsing prevented *cohort-omission bias*, observed `49.21%` stateful conversion represents a **conservative lower bound** over the full 18.70-day window.
3. **GreyNoise Quota Truncation (`N = 45` of `63`):** The trailing `18` lower-volume Cohort A hosts hit GreyNoise's monthly 50-search account cap (`HTTP 429`). Because `step3_triage_intel.py` ordered targets roughly by volume/signal rank, GreyNoise sighting rates (`82.22%`) reflect the top-45 non-benign Cohort A stratum; trailing lower-volume hosts may have slightly lower mass-scanner visibility.
4. **Passive Attribution Ambiguity on Co-Hosted AI Panels (`45.55.155.50`, `176.57.188.187`):** Passive Shodan/Censys scans prove that live AI panels (`:18789 OpenClaw Control`, `:80 RAGFlow`) are exposed on attacking IPs, but cannot by themselves distinguish a *compromised third-party AI deployment used as a pivot* from an *attacker-provisioned VPS where the operator left their own AI tools unauthenticated*. Both interpretations underscore severe operational exposure in self-hosted agent tooling.
5. **Shodan `tag:honeypot` Survivorship Effect (`110` Indexed Ports):** Because co-hosted stock T-Pot services (`Dionaea` `:3306`, `ConPot`, and `Honeytrap`'s dynamic TCP `1024–63999` NFQUEUE responder) exposed `110` responsive ports to Shodan crawlers during the Dec 6–25 window, Shodan tagged the sensor's WAN IP with `honeypot` (whereas Censys labeled the host `AI` / `IOT` with no honeypot flag, and VirusTotal/AbuseIPDB remained at `0`). Consequently, adversaries who pre-filter Shodan targets with `NOT tag:honeypot` likely skipped our sensor, making our captured high-signal actor counts (`N = 63`) a conservative lower bound driven by direct ZMap/Masscan sweeps, Censys discovery, and actors that do not filter Shodan's honeypot tag.

---

## 9. References

1. <a id="ref-agentpot"></a>**Davisson, L. (2026).** *AgentPot (`v0.2.6`): Strictly Passive AI, Model Context Protocol (MCP), and LLM Deception Honeypot for Telekom Security T-Pot*. GitHub Repository: [https://github.com/leifdavisson/agentpot](https://github.com/leifdavisson/agentpot) · Documentation: [https://leifdavisson.github.io/agentpot/](https://leifdavisson.github.io/agentpot/)
2. <a id="ref-sysdig"></a>**Sysdig Threat Research Team (May 2024).** *LLMjacking: Stolen Cloud Credentials Used in New AI Attack*. Sysdig Security Research: [https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
3. <a id="ref-mcp"></a>**Anthropic (2024–2025).** *Model Context Protocol (MCP) Specification (`2024-11-05` – `2025-11-25`)*. Official Documentation: [https://modelcontextprotocol.io/](https://modelcontextprotocol.io/) · GitHub: [https://github.com/modelcontextprotocol/specification](https://github.com/modelcontextprotocol/specification)
4. <a id="ref-owasp"></a>**OWASP GenAI Security Project (2025).** *OWASP Top 10 for Large Language Model Applications (2025 Edition)*. Open Worldwide Application Security Project: [https://genai.owasp.org/llm-top-10/](https://genai.owasp.org/llm-top-10/)
5. <a id="ref-atlas"></a>**The MITRE Corporation (2025).** *MITRE ATLAS — Adversarial Threat Landscape for Artificial-Intelligence Systems*. [https://atlas.mitre.org/](https://atlas.mitre.org/)
6. <a id="ref-tpot"></a>**Deutsche Telekom Security GmbH (2024–2026).** *T-Pot — The All In One Multi Honeypot Platform (`tpotce`)*. GitHub Repository: [https://github.com/telekom-security/tpotce](https://github.com/telekom-security/tpotce)
7. <a id="ref-cve42271"></a>**NIST National Vulnerability Database & BerriAI Security Advisories (2026).** *CVE-2026-42271 (LiteLLM `/mcp-rest/test/*` `StdioServerParameters` OS Command Injection, fixed in `v1.83.7`) and CVE-2026-48710 (Starlette Malformed `Host` Header Validation Bypass)*. [https://github.com/BerriAI/litellm/security](https://github.com/BerriAI/litellm/security) · [https://nvd.nist.gov/](https://nvd.nist.gov/)
8. <a id="ref-galah"></a>**Karimi, A. (2024).** *Galah: An LLM-Powered Web Honeypot*. GitHub Repository: [https://github.com/0x4D31/galah](https://github.com/0x4D31/galah)
9. <a id="ref-beelzebub"></a>**Candela, M. (2024).** *Beelzebub: Low-Code AI Honeypot Framework*. GitHub Repository: [https://github.com/mariocandela/beelzebub](https://github.com/mariocandela/beelzebub)
10. <a id="ref-suricata"></a>**Open Information Security Foundation (OISF).** *Suricata Open-Source IDS / IPS / NSM Engine*. [https://suricata.io/](https://suricata.io/)
11. <a id="ref-greynoise"></a>**GreyNoise Intelligence (2026).** *GreyNoise REST API v3 (Internet Scanner & Business Service Intelligence)*. [https://www.greynoise.io/](https://www.greynoise.io/) · [https://docs.greynoise.io/](https://docs.greynoise.io/)
12. <a id="ref-shodan"></a>**Shodan (2026).** *Shodan Host & Banner Indexing REST API*. [https://www.shodan.io/](https://www.shodan.io/) · [https://developer.shodan.io/api](https://developer.shodan.io/api)
13. <a id="ref-censys"></a>**Censys, Inc. (2026).** *Censys Platform API v3 (Global Internet Asset & Certificate Inventory)*. [https://censys.com/](https://censys.com/) · [https://docs.censys.com/](https://docs.censys.com/)
14. <a id="ref-abuseipdb"></a>**AbuseIPDB (2026).** *AbuseIPDB APIv2 Crowdsourced IP Reputation Database*. [https://www.abuseipdb.com/](https://www.abuseipdb.com/) · [https://docs.abuseipdb.com/](https://docs.abuseipdb.com/)
15. <a id="ref-ipinfo"></a>**IPinfo (2026).** *IPinfo ASN, Geolocation & Hosting Intelligence API*. [https://ipinfo.io/](https://ipinfo.io/) · [https://ipinfo.io/developers](https://ipinfo.io/developers)
16. <a id="ref-vt"></a>**VirusTotal (2026).** *VirusTotal API v3 Multi-Engine IP & Passive DNS Analysis*. [https://www.virustotal.com/](https://www.virustotal.com/) · [https://docs.virustotal.com/reference/overview](https://docs.virustotal.com/reference/overview)
17. <a id="ref-threatfox"></a>**abuse.ch (2026).** *ThreatFox Malware Indicator of Compromise (IOC) Sharing Platform & API v1*. [https://threatfox.abuse.ch/](https://threatfox.abuse.ch/) · [https://threatfox.abuse.ch/api/](https://threatfox.abuse.ch/api/)
18. <a id="ref-aof"></a>**Cloud Security Alliance, Google Threat Intelligence Group & Microsoft Threat Intelligence (2026).** *Weaponization of Agentic Offensive Frameworks (AOFs): ARTEX Autonomous Penetration-Testing C2 Proliferation and Offensive `hermes-agent` Adaptations*. Tracked via [abuse.ch ThreatFox (`ARTEX` / `AOF` / `hermes-agent` tags)](https://threatfox.abuse.ch/) & [Cloud Security Alliance Research](https://cloudsecurityalliance.org/).
19. **Emulated & Observed AI Software Platforms:**
    - <a id="ref-litellm"></a>[LiteLLM](https://docs.litellm.ai/) ([https://github.com/BerriAI/litellm](https://github.com/BerriAI/litellm))
    - <a id="ref-ollama"></a>[Ollama](https://ollama.com/) ([https://github.com/ollama/ollama](https://github.com/ollama/ollama))
    - <a id="ref-openwebui"></a>[Open WebUI](https://openwebui.com/) ([https://github.com/open-webui/open-webui](https://github.com/open-webui/open-webui))
    - <a id="ref-openclaw"></a>[OpenClaw](https://github.com/openclaw/openclaw)
    - <a id="ref-comfyui"></a>[ComfyUI](https://www.comfy.org/) ([https://github.com/comfyanonymous/ComfyUI](https://github.com/comfyanonymous/ComfyUI))
    - <a id="ref-chromadb"></a>[ChromaDB](https://www.trychroma.com/) ([https://github.com/chroma-core/chroma](https://github.com/chroma-core/chroma))
    - <a id="ref-ragflow"></a>[RAGFlow](https://ragflow.io/) ([https://github.com/infiniflow/ragflow](https://github.com/infiniflow/ragflow))
    - <a id="ref-n8n"></a>[n8n](https://n8n.io/) ([https://github.com/n8n-io/n8n](https://github.com/n8n-io/n8n))
    - <a id="ref-codex"></a>[OpenAI Codex CLI (`codex_cli_rs`)](https://github.com/openai/codex)
    - <a id="ref-hermes"></a>[Nous Research Hermes Agent (`hermes-agent`)](https://github.com/NousResearch/hermes-agent)

---

### BibTeX Citation for This Study

```bibtex
@techreport{davisson2026agentpot_study,
  author      = {Davisson, Leif},
  title       = {Empirical Characterization of Autonomous AI Agents, Anti-Honeypot LLMjacking, and AI-Gateway Exploitation via Stateful Deception},
  institution = {Follow Your Technolust Open-Source Security Lab},
  year        = {2026},
  month       = dec,
  url         = {https://leifdavisson.github.io/agentpot/research/technical.html},
  note        = {18.70-day T-Pot WAN telemetry study (43,805 deduplicated events, 1,481 IPv4 hosts), GNU AGPLv3}
}
```
