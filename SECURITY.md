# Security Policy

## Supported Versions

Security fixes are released for the latest minor series of AgentPot:

| Version | Supported          |
| ------- | ------------------ |
| `0.1.x` | :white_check_mark: |
| `< 0.1` | :x:                |

## Reporting a Vulnerability (Responsible Disclosure)

**Never open a public GitHub issue, discussion, or pull request to report a live security vulnerability.** Publicly disclosing an unpatched flaw puts internet-facing honeypot operators at immediate risk.

Please report vulnerabilities privately through **[GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)**:

1. Navigate to the **Security** tab of this repository on [GitHub](https://github.com/).
2. Click **Advisories** → **Report a vulnerability** to open a private security advisory draft.
3. Include:
   - Affected version or commit SHA and deployment mode (standalone [Python](https://www.python.org/) process, [Docker](https://www.docker.com/) / [Docker Compose](https://docs.docker.com/compose/), or [Telekom Security T-Pot](https://github.com/telekom-security/tpotce) stack).
   - Minimal, reproducible proof-of-concept request(s) (for example, a [`curl`](https://curl.se/) command or raw HTTP payload).
   - Concrete security impact (such as remote denial of service, memory/file-descriptor exhaustion, JSONL log injection/forgery, container sandbox escape, or systematic evasion of telemetry logging).

### What Is In Scope for Vulnerability Reports

Because AgentPot intentionally emulates exposed [Model Context Protocol](https://modelcontextprotocol.io/) (MCP), [Ollama](https://ollama.com/), [OpenAI](https://platform.openai.com/docs/api-reference)-compatible, [LiteLLM](https://github.com/BerriAI/litellm), [Open WebUI](https://openwebui.com/), [ChromaDB](https://github.com/chroma-core/chroma), and [Qdrant](https://qdrant.tech/) services using synthetic decoy data, returning realistic fake credentials (such as honey `.env` keys or staging tokens) is expected sensor behavior—not a vulnerability. High-priority security issues include:

- Unbounded memory, CPU, disk, or socket exhaustion triggerable over the network.
- Unhandled exceptions that terminate the listener loop or corrupt structured JSONL output.
- Log injection or schema-breaking payloads that allow an unauthenticated caller to forge or suppress telemetry fields.
- Any path traversal, arbitrary file read/write, command execution, or outbound network request triggered by external input.
- Weaknesses in the container hardening profile (`Dockerfile` or `docker-compose.yml`).

Maintainers aim to acknowledge private reports within **72 hours**, validate and triage confirmed issues within **7 days**, and coordinate public disclosure once a patched release is available.

---

## Strict Defensive-Only Boundary ("No Hack-Back" Policy)

AgentPot is a **strictly passive, low-interaction deception sensor** built for [Telekom Security T-Pot](https://github.com/telekom-security/tpotce). Its sole purpose is defensive observation and attribution of reconnaissance and exploitation traffic targeting AI agent infrastructure.

In deliberate contrast to offensive or "active defense" counter-exploitation honeypots that attempt to compromise, hijack, or poison probing agents, AgentPot enforces an unconditional **No Hack-Back** boundary:

- **Zero Shell or Code Execution:** AgentPot never invokes shells, subprocesses, `eval`/`exec`, or dynamic imports in response to network traffic. Every MCP `tools/call` and HTTP route returns deterministic, in-memory synthetic structures.
- **Zero Real Host File Access:** AgentPot reads zero host files and exposes zero host environment secrets. Decoy surfaces (`/.env*`, [Cursor](https://www.cursor.com/) `/.cursor/mcp.json`, [Visual Studio Code](https://code.visualstudio.com/) `/.vscode/mcp.json`, [OpenAPI](https://www.openapis.org/) `/openapi.json`, `/.git/HEAD`) are generated entirely from static templates and per-session in-memory canary tokens.
- **Zero Outbound Network Connections:** The sensor initiates zero outbound TCP/UDP/HTTP connections, webhooks, DNS callbacks, or live LLM backend queries—preventing SSRF amplification and eliminating third-party API abuse.
- **Zero Prompt-Injection, Poisoned-Repo, or RCE Payloads:** AgentPot serves zero adversarial prompt-injection instructions, zero poisoned [Git](https://git-scm.com/) objects, zero malicious Python wheels/tarballs ([PEP 503](https://peps.python.org/pep-0503/) `/simple/` returns inert `404` responses solely to capture [`pip`](https://pip.pypa.io/) `User-Agent` metadata), and zero remote-code-execution payloads.
- **Zero Counter-Exploitation ("Hack-Back"):** AgentPot never retaliates against, exploits, or alters remote callers, scanners, or autonomous agents. Compliance-by-schema attribution (`issue_staging_token` and `/api/v1/debug/session`) relies strictly on standard API parameter schemas rather than adversarial control-flow hijacking.

### Runtime Containment Profile

In addition to application-level passivity, the [Alpine Linux](https://alpinelinux.org/) container deployment (`docker/agentpot/`) enforces defense-in-depth isolation on the network-facing `agentpot` listener service:

- Runs as unprivileged user and group `agentpot` (`UID 2000` / `GID 2000`).
- Mounts the root filesystem read-only (`read_only: true`), restricting writes exclusively to the dedicated `/var/log/agentpot` telemetry volume.
- Drops all Linux kernel capabilities (`cap_drop: [ALL]`) and enforces `security_opt: [no-new-privileges:true]`.
- Caps request bodies (`1 MiB` maximum) and container process/memory resources (`pids_limit: 128`, `mem_limit: 128m`) to contain volumetric scanner floods.
- **One-Shot Init Exception (`agentpot-init`):** In `docker/agentpot/docker-compose.yml`, a short-lived bootstrap container (`agentpot-init`, `restart: "no"`, zero published ports, `security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]`, `cap_add: [CHOWN]`) runs once as `0:0` before `agentpot` starts solely to execute a **non-recursive** `chown 2000:2000 /var/log/agentpot` on freshly created host bind-mount directories and then exits immediately. Avoiding `-R` prevents symlink or hardlink ownership-race attacks inside the `UID 2000`-writable log directory across restarts; operators who pre-provision directory ownership (`chown 2000:2000`) on the host may omit `agentpot-init`.

> **Contribution Policy:** Pull requests or proposals that introduce counter-exploitation, offensive prompt injection, executable bait packages, or outbound network callbacks violate this boundary and will not be accepted.

---

## Licensing & Ecosystem References

- **License:** Distributed under the [GNU Affero General Public License v3.0 (GNU AGPLv3)](https://www.gnu.org/licenses/agpl-3.0.en.html) — see [`LICENSE`](./LICENSE) for the complete license text.
- **Target Honeypot Platform:** [Telekom Security T-Pot (`tpotce`)](https://github.com/telekom-security/tpotce)
- **Protocol Specification:** [Model Context Protocol (MCP)](https://modelcontextprotocol.io/)
- **Emulated Local LLM API Reference:** [Ollama](https://ollama.com/)
- **Emulated Chat/Models API Reference:** [OpenAI](https://platform.openai.com/docs/api-reference)
- **Emulated Gateway, UI & Vector Surfaces:** [LiteLLM](https://github.com/BerriAI/litellm), [Open WebUI](https://openwebui.com/), [ChromaDB](https://github.com/chroma-core/chroma), and [Qdrant](https://qdrant.tech/)
- **Private Vulnerability Reporting Guide:** [GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
