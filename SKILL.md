---
name: source-audit
description: Source code security audit methodology for compiled/scripted server software (C, Go, Python, Node). Covers the 7-phase workflow: attack surface mapping, sink-first analysis, input tracing, variant hunting, Docker PoC validation, impact maximization, and advisory writing. Built from real Redis CVE research. Use when auditing open-source server code, hunting in a new codebase, or stuck on where to look next.
---

# SOURCE CODE SECURITY AUDIT — 7-Phase Methodology

> Built from live Redis CVE research (CRLF injection, UAF, config injection).
> Follow phases in order on a new target. Jump to any phase when resuming.

---

## PHASE 0 — ORIENT (5 min, do this first)

Answer these 4 questions before writing a single grep:

```
1. What does this software DO? (network service, CLI, library, daemon)
2. What is the TRUST MODEL? (who can send commands, what auth is needed)
3. What are the PERSISTENCE surfaces? (config files, DB, log files, RDB/AOF)
4. What changed RECENTLY? (new commands, new config options, new parsers)
```

New code = least audited code. Start there every time.

```bash
# Find what changed in the last 6 months
git log --oneline --since="6 months ago" --name-only | head -100

# Find new files added
git log --oneline --diff-filter=A --name-only | grep "\.c$\|\.py$\|\.go$" | head -40

# Find new commands/endpoints
git log -p --since="6 months ago" -- "src/commands/*.json" | grep '"function"' | head -30
```

---

## PHASE 1 — MAP ATTACK SURFACE

Build a complete list of entry points before hunting any single one.

### For C server software (Redis, Nginx, Memcached style):
```bash
# All command handlers
grep -rn "void .*Command(client" src/ | sort

# All CONFIG SET / CONFIG GET option names
grep -rn "createStringConfig\|createSpecialConfig\|MODIFIABLE_CONFIG" src/config.c | head -50

# Commands accessible to non-admin users
grep -rn '"acl_categories"' src/commands/*.json | grep -v "admin\|dangerous"

# Internal commands that lack admin/hidden restriction
grep -rn '"command_flags"' src/commands/*.json | grep -v "ADMIN\|HIDDEN\|PROTECTED"
```

### For Go/Node/Python web services:
```bash
# Route handlers
grep -rn "router\.\|app\.get\|app\.post\|mux\.Handle" . | grep -v test | head -50

# Auth middleware — find which routes skip it
grep -rn "NoAuth\|SkipAuth\|public\|whitelist\|bypass" . | head -30
```

### Prioritization matrix:

| Entry Point Type | Priority | Why |
|---|---|---|
| New commands (last 90 days) | HIGH | Least reviewed |
| Admin commands → file write | HIGH | Privilege escalation |
| Commands with string args → config rewrite | HIGH | CRLF injection class |
| Deserialization endpoints (RESTORE, pickle, YAML) | HIGH | Memory corruption |
| Internal commands without ADMIN flag | HIGH | Auth bypass |
| Math operations on user-controlled numbers | MEDIUM | Integer overflow |
| Commands calling external scripts | CRITICAL | Direct RCE |

---

## PHASE 2 — SINK-FIRST ANALYSIS (most important phase)

**Do NOT start from inputs. Start from dangerous sinks and work backwards.**

### Universal sink checklist:

#### FILE WRITE SINKS (leads to: config injection, path traversal, log injection)
```bash
# C — unescaped string concat into file
grep -rn "sdscatsds\|sdscatprintf.*%s\|fprintf.*%s" src/ | grep -v "sdscatrepr" | head -30

# Safe vs unsafe in Redis:
# SAFE:   sdscatrepr(line, value, len)       ← escapes control chars
# UNSAFE: sdscatsds(line, value)             ← copies verbatim
# UNSAFE: sdscatprintf(line, "%s", value)    ← copies verbatim

# Python
grep -rn "open.*write\|f\.write\|yaml\.dump" . | grep -v test | head -20
```

#### OS COMMAND EXECUTION SINKS (leads to: RCE)
```bash
grep -rn "execv\|execve\|system(\|popen(\|subprocess\|os\.system\|os\.exec" . | grep -v test | head -30
```

#### DESERIALIZATION SINKS (leads to: UAF, type confusion, memory corruption)
```bash
# C Redis-style
grep -rn "rdbLoadObject\|rdbGenericLoadStringObject\|rioRead" src/ | head -30

# Python
grep -rn "pickle\.load\|yaml\.load\|marshal\.load" . | grep -v "safe_load\|Loader=yaml" | head -20
```

#### ASSERT/PANIC SINKS (leads to: DoS via crash)
```bash
grep -rn "serverAssert\|assert(\|serverPanic" src/ | grep "rax\|dict\|list\|malloc"
```

#### MEMORY ALLOCATION WITHOUT LIMIT (leads to: OOM DoS)
```bash
grep -rn "zmalloc\|malloc(" src/ | grep "argc\|argv\|count\|len\|size" | head -20
```

---

## PHASE 3 — INPUT TRACING

For each sink from Phase 2, trace the data backwards to user input.

### Tracing template:
```
[USER INPUT] COMMAND arg → [STORE] server.field = sdsnew(arg) → [REWRITE] sdscatsds(line, server.field)
```

### Validation bypass checklist:

| Validation type | Bypass question |
|---|---|
| `ACLStringHasSpaces(s)` checks `isspace()` | Does it check all control chars? (`isspace` catches `\n` ✓) |
| `bind()` at the socket level | Does it reject before or after storing? |
| Integer range check `1..65535` | What about 0 or negative values? |
| String length check `< MAX` | Is MAX large enough to overflow a counter? |
| `strchr(s, '\n')` | Does it also check `\r`? |

---

## PHASE 4 — VARIANT HUNTING

After confirming one bug, hunt for the same pattern everywhere else in the codebase.

```bash
# After finding CRLF injection in Sentinel (SENTINEL SET → auth-pass):
grep -n "sdscatsds" src/config.c
# → Each hit = potential CRLF injection if input reaches it unvalidated

# After finding serverAssert on raxInsert failure:
grep -n "serverAssert" src/*.c | grep "rax\|dict\|list\|malloc"

# After finding UAF in stream PEL loading:
grep -n "decrRefCount\|sdsfree\|zfree" src/rdb.c
```

**Rule: Every bug has a sibling. The developer who missed validation once likely missed it in related places.**

---

## PHASE 5 — DOCKER VALIDATION

Never write an advisory without running the exploit.

```bash
# Minimal test environment setup:
mkdir -p /tmp/vuln-test/conf
cat > /tmp/vuln-test/conf/target.conf << 'EOF'
port 16399
save ""
loglevel notice
EOF

docker run -d --name vuln-test \
  -p 16399:16399 \
  -v /tmp/vuln-test:/test \
  <image>:<version> <binary> /test/conf/target.conf

docker exec vuln-test <cli> PING
```

### PoC validation checklist:
```
□ Does the exploit command return OK/success? (no error rejection)
□ Does the intermediate state match? (e.g., file contains injected content)
□ Does the final impact manifest? (e.g., backdoor user logs in after restart)
□ Does it work on the STABLE version? (not just unstable/dev)
□ Can it be triggered by the claimed privilege level?
□ Is the server still running after exploit? (confirm with PING)
```

---

## PHASE 6 — IMPACT MAXIMIZATION

The first payload you try is rarely the best.

**Impact escalation ladder:**
```
Tier 1: Info disclosure → Tier 2: DoS → Tier 3: Auth bypass → Tier 4: Persistent backdoor → Tier 5: RCE
```

### Config injection payload table:

| Injected directive | Tier | Blocked by? |
|---|---|---|
| `requirepass <pass>` | 3 | `user default on nopass` (Redis 7+) |
| `include /path/evil.conf` | 4 | Nothing — always use this |
| `aclfile /path/evil.acl` | 4 | Nothing if file exists |
| `loadmodule /path/evil.so` | 5 | Needs .so file pre-staged |
| `save 1 1` | 2 | Nothing — disk exhaustion |

**`include` is almost always the best payload for config injection** — it's immune to override ordering issues and can contain any directive.

---

## PHASE 7 — ADVISORY WRITING

Use GHSA format. PoC must be copy-paste reproducible.

**CVSS 3.1 quick-score:**

| Scenario | Vector | Score |
|---|---|---|
| Non-admin → RCE, scope changed | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | 9.9 Critical |
| Non-admin → data corruption | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 High |
| Admin → persistent backdoor | `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | 7.2 High |
| Non-admin → crash (DoS) | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` | 6.5 Medium |

---

## REAL FINDINGS FROM THIS METHODOLOGY

### Finding 1 — Sentinel CRLF Injection → RCE (CVSS 9.9)
```
Phase 2 caught it: execv() in sentinelCallScript() is the sink.
Traced back to: SENTINEL SET auth-pass → master->auth_pass = sdsnew(value) — no CRLF check.
Impact: inject notification-script → OS command execution on Sentinel event.
Privilege: Non-admin. Fixed: commit 3e1afec (unstable only).
```

### Finding 2 — Stream PEL Use-After-Free via RESTORE (CVSS 8.8)
```
Phase 2 caught it: decrRefCount near consumer->pel access in rdb.c stream loading.
Traced back to: RESTORE key with crafted stream RDB payload triggers UAF window.
Impact: crash (7.4) or heap corruption (8.2).
Privilege: Any authenticated user. Fixed: commit 47c5136 (unstable only).
```

### Finding 3 — REPLICAOF CRLF Injection → Persistent Backdoor (CVSS 7.2)
```
Phase 4 caught it: variant hunt after Sentinel finding, sdscatprintf("%s") in config.c.
Traced back to: REPLICAOF host port → server.masterhost stored without CRLF check.
Impact: inject include /conf/backdoor.conf → backdoor ACL user persists across restarts.
Privilege: Admin. Not fixed in any branch.
```

---

## MINDSET RULES

1. **Find sinks first, trace inputs second.** Dangerous sinks pull the eye toward exploitable code.
2. **Every bug has a sibling.** After finding pattern X in location A, search everywhere for pattern X.
3. **The first payload is rarely the best.** Always ask: "is there a higher rung on the impact ladder?"
4. **Don't write the advisory until the PoC runs clean.** Theory is not a finding.
5. **New features = unreviewed code.** Always start with `git log --since="6 months ago"`.
