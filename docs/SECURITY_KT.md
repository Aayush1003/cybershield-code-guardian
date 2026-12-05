# Security Knowledge Transfer (KT) Guide: Human & AI Threats and Defenses

Welcome to the **CyberShield Code Guardian** Security KT Guide. This document is written for beginners to help you understand:

1. Core security principles in plain language
2. Security attacks carried out by **humans**, by **AI**, and **against AI systems**
3. Why both human-driven and AI-driven attacks harm society
4. How the security controls in this repository work and how to protect your own projects

---

## 1. Security Basics in 2 Minutes

Almost every security attack targets one or more parts of the **CIA Triad**:

- **Confidentiality**: Keeping private data (passwords, API keys, personal records) secret from unauthorized people.
- **Integrity**: Ensuring code, data, and builds are not silently modified or tampered with.
- **Availability**: Keeping applications and systems running reliably instead of crashing or slowing down.

A **vulnerability** is a weakness (like leaving an API key in source code). A **threat actor** (human or automated AI system) exploits that weakness to cause harm.

---

## 2. Attacks Done by Humans

Human attackers have relied on core techniques for decades, often targeting mistakes made by developers or users:

| Attack Type | How It Works (Beginner View) | Real-World Harm |
| --- | --- | --- |
| **Leaked Secrets in Code** | Developers accidentally commit `.env` files, AWS keys (`AKIA...`), GitHub tokens (`ghp_...`), or database passwords to Git. Attackers scrape public repos within seconds. | Account takeover, cloud bills, stolen customer data. |
| **Injection & Code Execution** | Untrusted user input is passed into `eval()`, `exec()`, `os.system()`, or `subprocess(..., shell=True)`, letting attackers run arbitrary commands. | Full server compromise and data theft. |
| **Unsafe Deserialization** | Parsing untrusted bytes/YAML with `pickle.loads()` or `yaml.load()` without `SafeLoader`, which can execute code while decoding data. | Remote code execution on backend services. |
| **Cross-Site Scripting (XSS)** | Injecting untrusted HTML/scripts into a web page via `.innerHTML` or `dangerouslySetInnerHTML`. | Session hijacking and account impersonation. |
| **Transport & Crypto Weaknesses** | Disabling TLS checks (`verify=False`) or using broken hashes (`MD5`/`SHA1`) for security-sensitive checks. | Man-in-the-middle interception and forged signatures. |
| **Social Engineering & Phishing** | Tricking people over email, chat, or phone into revealing passwords or approving malicious logins. | Fraud, ransomware entry, identity theft. |
| **Supply-Chain Tampering** | Compromising third-party packages or CI/CD workflows (for example, abusing overly permissive `GITHUB_TOKEN` permissions). | Silent malware distribution to thousands of users. |
| **Path & Symlink Traversal** | Using `../` paths or symlinks to trick a tool into reading or overwriting sensitive files outside its intended folder. | Exposure of host secrets or system corruption. |

---

## 3. Attacks Done by AI (AI-Assisted & Autonomous Threats)

Modern AI does not invent entirely new laws of physics, but it drastically lowers the **cost, skill barrier, and scale** of attacks:

- **Hyper-Personalized Phishing at Scale**: AI generates fluent, typo-free messages tailored to a person's role, language, and public profile—making scams much harder for everyday users to spot.
- **Voice Cloning & Deepfakes**: Short audio or video clips can be used to impersonate executives, colleagues, or family members to authorize fraudulent wire transfers or bypass human verification.
- **Automated Vulnerability Hunting**: AI agents can scan massive codebases for misconfigurations, leaked secrets, and injection sinks far faster than manual review.
- **Adaptive / Polymorphic Malware & Scripts**: AI can rapidly rewrite scripts or obfuscate payloads to bypass simple static blocklists.
- **Automated Botnets & Misinformation**: AI-generated accounts can flood platforms with spam, fake reviews, credential-stuffing attempts, or misleading content—eroding public trust.

---

## 4. Attacks Against AI Systems (When AI Is the Target)

If you build or use AI applications, attackers (human or automated) can also attack the AI itself:

- **Prompt Injection (Direct & Indirect)**: Hiding malicious instructions inside user input—or inside an external webpage, email, or document the AI reads—to override intended behavior.
- **Sensitive Data Leakage**: Tricking a model or agent into revealing secrets, private context, or internal configuration.
- **Excessive Agency**: Giving an AI agent unrestricted shell, network, or file-write access so a single bad prompt causes destructive actions.
- **Unbounded Resource Abuse (Denial of Wallet / DoS)**: Feeding giant files, deep directory trees, or recursive loops to exhaust CPU, memory, disk, or API budgets.

---

## 5. Why Both Human and AI Threats Harm Society

Whether an attack is executed manually by a person or automated with AI, the societal impact is severe:

- **Financial & Personal Harm**: Everyday citizens lose savings to phishing, voice-clone scams, and identity theft.
- **Critical Service Disruption**: Hospitals, schools, power grids, and public portals face outages from ransomware and supply-chain breaches.
- **Loss of Privacy & Trust**: Exposed databases and synthetic impersonation damage trust in digital communication, software ecosystems, and public institutions.
- **Asymmetric Risk**: Defenders have to secure every single entry point, while an attacker—especially an AI-assisted one—only needs to find one unguarded mistake.

Because both human attackers and maliciously used AI create real-world harm, **secure-by-default engineering** is essential from day one.

---

## 6. How This Repository Defends Against These Threats

Every control in `cybershield-code-guardian` maps directly to real threats covered above:

| Defense in `cybershield-code-guardian` | Where It Lives | Threat It Mitigates |
| --- | --- | --- |
| **Zero external runtime dependencies & offline execution** | [pyproject.toml](../pyproject.toml), `src/cybershield/` | Eliminates third-party supply-chain bloat and prevents source code from ever leaving your machine. |
| **Bounded traversal** (`max_file_bytes`, `max_total_bytes`, `max_files`, `max_depth`) | [models.py](../src/cybershield/models.py), [scanner.py](../src/cybershield/scanner.py) | Prevents resource exhaustion / DoS from huge files, deep trees, or binary blobs. |
| **Symlink refusal & root containment** | [scanner.py](../src/cybershield/scanner.py), [cli.py](../src/cybershield/cli.py) | Stops symlink escape and prevents overwriting arbitrary files via `--output`. |
| **Secret-safe redaction & ANSI sanitization** | [redaction.py](../src/cybershield/redaction.py) | Prevents scan reports from leaking raw secrets or injecting terminal escape sequences. |
| **Secret, Code & Sensitive-File Rules (`CS001`–`CS201`)** | [rules.py](../src/cybershield/rules.py) | Catches hardcoded secrets, `eval`/`exec`, `shell=True`, unsafe `pickle`/`yaml.load`, disabled TLS checks, weak hashes, DOM XSS sinks, `DEBUG=True`, and committed `.env`/key files. |
| **Least-privilege GitHub Actions CI** | [ci.yml](../.github/workflows/ci.yml) | Sets `permissions: {}` by default, `contents: read` on the job, and `persist-credentials: false` on checkout. |
| **Dependabot & Security Policy** | [dependabot.yml](../.github/dependabot.yml), [SECURITY.md](../SECURITY.md) | Keeps CI actions updated and provides a private channel to report vulnerabilities. |

---

## 7. Beginner Security Checklist for Every Project

1. **Never commit secrets**: Use environment variables or a secret manager, keep `.env` in `.gitignore`, and scan before pushing.
2. **Validate and bound all inputs**: Limit file sizes, depths, counts, and timeouts—especially when handling untrusted files or AI outputs.
3. **Avoid dangerous execution sinks**: Do not pass user input to `eval`, `exec`, `shell=True`, `pickle.loads`, or raw `innerHTML`.
4. **Enforce least privilege**: Give CI workflows, API tokens, and AI agents only the minimum permissions they actually need.
5. **Keep dependencies minimal and updated**: Fewer third-party packages mean a smaller attack surface.
6. **Automate security checks in CI**: Run unit tests and `cybershield scan . --fail-on medium` on every pull request.
