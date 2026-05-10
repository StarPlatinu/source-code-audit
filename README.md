# Source Code Security Audit — 7-Phase Methodology

> A practical, repeatable workflow for hunting security vulnerabilities in open-source server software (C, Go, Python, Node.js).
> Built from real CVE research on Redis — three confirmed vulnerabilities found using this exact process.

---

## What This Is

This repo documents the exact methodology used to find three Redis vulnerabilities in a single audit session:

| # | Finding | Severity | Entry Point |
|---|---|---|---|
| 1 | Sentinel CRLF Injection → RCE via `notification-script` | CVSS 9.9 Critical | `SENTINEL SET auth-pass` |
| 2 | Stream Consumer PEL Use-After-Free via crafted RESTORE | CVSS 8.8 High | `RESTORE` (stream RDB) |
| 3 | REPLICAOF CRLF Injection → Persistent Backdoor via `include` | CVSS 7.2 High | `REPLICAOF host port` |

The methodology applies to any server software with a command interface, config file, and network protocol.

---

## Quick Start

```bash
# Clone
git clone https://github.com/StarPlatinu/source-code-audit
cd source-code-audit

# If you use Claude Code, install the skill:
mkdir -p ~/.claude/skills/source-audit
cp SKILL.md ~/.claude/skills/source-audit/
# Then invoke with: /source-audit

# Read the full methodology:
cat methodology/README.md
```

---

## The 7 Phases (TL;DR)

| Phase | Name | Time | Key Question |
|---|---|---|---|
| 0 | Orient | 5 min | What changed recently? Where does it write state? |
| 1 | Map Attack Surface | 30 min | What are ALL the entry points? |
| 2 | Sink-First Analysis | 1–2 hr | Where can bad things happen if tainted data arrives? |
| 3 | Input Tracing | 30 min/sink | What user-controlled input reaches each sink? |
| 4 | Variant Hunting | 1 hr | Where else does the same pattern exist? |
| 5 | Docker Validation | 30 min | Does the exploit actually work? |
| 6 | Impact Maximization | 30 min | Is there a higher-impact payload? |
| 7 | Advisory Writing | 1 hr | GHSA format, CVSS, copy-paste PoC |

---

## Repository Structure

```
source-code-audit/
├── README.md                        ← you are here
├── SKILL.md                         ← Claude Code skill file
├── methodology/
│   ├── README.md                    ← full phase-by-phase guide
│   ├── 00-orient.md
│   ├── 01-attack-surface.md
│   ├── 02-sink-first.md
│   ├── 03-input-tracing.md
│   ├── 04-variant-hunting.md
│   ├── 05-docker-validation.md
│   ├── 06-impact-maximization.md
│   └── 07-advisory-writing.md
├── examples/
│   ├── redis-sentinel-crlf.md       ← Finding 1 walkthrough
│   ├── redis-stream-uaf.md          ← Finding 2 walkthrough
│   └── redis-replicaof-crlf.md      ← Finding 3 walkthrough
└── templates/
    ├── advisory.md                  ← GHSA advisory template
    └── poc.md                       ← PoC script template
```

---

## Core Mindset Rules

1. **Find sinks first, trace inputs second.** Starting from inputs leads to rabbit holes. Dangerous sinks pull you toward exploitable code.

2. **Every bug has a sibling.** After finding CRLF injection in Sentinel, immediately ask "where else is user input written to a file without escaping?" That question found the REPLICAOF bug.

3. **The first payload is rarely the best.** `requirepass` injection was overridden by ACL — pivot to `include` which isn't overrideable. Always climb the impact ladder.

4. **Don't write the advisory until the PoC runs clean.** "I believe it's vulnerable" is not a finding. `AUTH backdoor secret99` returning `OK` from a backdoor account is a finding.

5. **New features = unreviewed code.** Every audit should start with `git log --since="6 months ago"`.

---

## Claude Code Integration

This repo ships with a `SKILL.md` that installs as a Claude Code skill.

```bash
# Install
mkdir -p ~/.claude/skills/source-audit
cp SKILL.md ~/.claude/skills/source-audit/

# Use in Claude Code CLI
/source-audit
```

Once installed, Claude will use this methodology automatically when you ask it to audit source code, and you can invoke it directly with `/source-audit` to get phase-by-phase guidance on your current target.

---

## Contributing

If you find a new bug using this methodology, open a PR adding it to `examples/` with:
- The codebase and version
- Which phase caught it (usually Phase 2 or 4)
- The sink → input chain
- Docker PoC

---

## License

MIT
