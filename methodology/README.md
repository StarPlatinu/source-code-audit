# Full Methodology — Phase by Phase

Read in order on a new target. Jump to any phase when resuming mid-audit.

---

## Phase 0 — Orient (5 min, always first)

Answer these 4 questions before writing a single grep:

```
1. What does this software DO?       (network service / CLI / library / daemon)
2. What is the TRUST MODEL?          (who can send commands, what auth is needed)
3. What are the PERSISTENCE surfaces? (config files, DB, log files, RDB/AOF/WAL)
4. What changed RECENTLY?            (new commands, new config options, new parsers)
```

**New code = least audited code. Start there every time.**

```bash
# What changed in the last 6 months
git log --oneline --since="6 months ago" --name-only | head -100

# New files added
git log --oneline --diff-filter=A --name-only | grep "\.c$\|\.py$\|\.go$" | head -40

# New commands / endpoints
git log -p --since="6 months ago" -- "src/commands/*.json" | grep '"function"' | head -30
```

→ See [00-orient.md](00-orient.md) for full checklist.

---

## Phase 1 — Map Attack Surface (30 min)

Build a **complete** list of entry points before hunting any single one.

Priority order:

| Entry Point Type | Priority | Why |
|---|---|---|
| New commands (last 90 days) | HIGH | Least reviewed |
| Admin commands → file write | HIGH | Privilege escalation |
| String args → config rewrite | HIGH | CRLF injection class |
| Deserialization (RESTORE, pickle, YAML) | HIGH | Memory corruption |
| Internal commands without ADMIN flag | HIGH | Auth bypass |
| Math on user-controlled numbers | MEDIUM | Integer overflow |
| Commands calling external scripts | CRITICAL | Direct RCE |

→ See [01-attack-surface.md](01-attack-surface.md) for language-specific grep commands.

---

## Phase 2 — Sink-First Analysis (1–2 hr) ★ Most Important

**Do NOT start from inputs. Start from dangerous sinks and work backwards.**

A "sink" is where bad things happen if tainted data arrives.

### The 4 sink families:

**1. File write sinks** → CRLF injection, path traversal, log injection
```bash
# C — unescaped string concat into file
grep -rn "sdscatsds\|sdscatprintf.*%s" src/ | grep -v "sdscatrepr"

# SAFE:   sdscatrepr(line, value, len)     ← escapes control chars
# UNSAFE: sdscatsds(line, value)           ← copies verbatim
# UNSAFE: sdscatprintf(line, "%s", value)  ← copies verbatim
```

**2. OS command execution sinks** → RCE
```bash
grep -rn "execv\|system(\|popen(\|subprocess\|os\.exec" . | grep -v test
```

**3. Deserialization sinks** → UAF, type confusion, memory corruption
```bash
# C Redis-style
grep -rn "rdbLoadObject\|rdbGenericLoadStringObject" src/

# Python
grep -rn "pickle\.load\|yaml\.load\b" . | grep -v safe_load

# Node.js
grep -rn "JSON\.parse\|eval(" . | grep -v test
```

**4. Assert / panic sinks** → DoS via crash
```bash
grep -rn "serverAssert\|assert(\|serverPanic" src/ | grep "rax\|dict\|list\|malloc"
```

For each sink found, record:
```
Sink:     sdscatsds(line, server.masterhost)
File:     src/config.c:1477
Function: rewriteConfigReplicaOfOption()
Input:    server.masterhost  (TBD — trace in Phase 3)
```

→ See [02-sink-first.md](02-sink-first.md) for full sink checklist per language.

---

## Phase 3 — Input Tracing (30 min per sink)

For each sink from Phase 2, trace data backwards to user input.

**Tracing template:**
```
[USER INPUT] COMMAND arg
    → [STORE]  server.field = sdsnew(arg)       ← no validation?
    → [REWRITE] sdscatsds(line, server.field)   ← reaches sink
```

```bash
# Find who sets the field
grep -rn "server\.masterhost\s*=" src/

# Find the setter function
grep -rn "replicationSetMaster" src/

# Find the command handler
grep -rn "replicaofCommand" src/

# Check N lines around the assignment for validation
grep -n "masterhost\s*=" src/replication.c | \
  while read line; do
    lnum=$(echo "$line" | cut -d: -f1)
    sed -n "$((lnum-10)),$((lnum+5))p" src/replication.c
  done
```

**Validation bypass checklist:**

| Validation found | Bypass question |
|---|---|
| `ACLStringHasSpaces(s)` | Checks `isspace()` — catches `\n` ✓, but also blocks legit spaces |
| `bind()` at socket level | Rejects after storing? Or before? |
| Integer range `1..65535` | What about 0, -1, LLONG_MAX? |
| `strchr(s, '\n')` | Does it also check `\r` (0x0D)? |
| `strlen(s) < MAX` | Is MAX validated against allocation size? |

→ See [03-input-tracing.md](03-input-tracing.md) for full trace walkthrough.

---

## Phase 4 — Variant Hunting (1 hr)

After confirming one bug, hunt for the same pattern everywhere else.

**Rule: every bug has a sibling.** The developer who missed input validation in one place likely missed it in related places.

```bash
# After finding CRLF injection in Sentinel (SENTINEL SET → auth-pass):
# Find ALL config rewrite paths using sdscatsds (not sdscatrepr)
grep -n "sdscatsds" src/config.c
# Each hit = potential CRLF injection if input reaches it unvalidated

# After finding serverAssert on raxInsert OOM:
# Find ALL serverAssert calls where argument can fail from user input
grep -n "serverAssert" src/*.c | grep "rax\|dict\|list\|malloc"

# After finding UAF in stream PEL loading:
# Find ALL free+use patterns near rdbLoadObject
grep -n "decrRefCount\|sdsfree\|zfree" src/rdb.c
```

→ See [04-variant-hunting.md](04-variant-hunting.md) for pattern templates by bug class.

---

## Phase 5 — Docker Validation (30 min)

**Never write an advisory without running the exploit.**

```bash
# Minimal container setup
mkdir -p /tmp/vuln-test/conf
cat > /tmp/vuln-test/conf/target.conf << 'EOF'
port 16399
save ""
loglevel notice
EOF

docker run -d --name vuln-test \
  -p 16399:16399 \
  -v /tmp/vuln-test:/test \
  redis:8.2 redis-server /test/conf/target.conf

docker exec vuln-test redis-cli -p 16399 PING
```

**PoC validation checklist:**
```
□ Exploit command returns success (no error/rejection)
□ Intermediate state is correct (file contains injected content)
□ Final impact manifests (backdoor user authenticates after restart)
□ Works on STABLE version (not just dev/unstable)
□ Triggered at claimed privilege level (test as non-admin if claiming non-admin bug)
□ Server still running after exploit (PING returns PONG)
```

**When the PoC fails:**
1. Check for validation you missed (grep the input field in validators)
2. Check if impact is blocked by a later override (e.g., ACL overriding `requirepass`)
3. Pivot to a different payload achieving the same impact
4. Check if bug is version-specific

→ See [05-docker-validation.md](05-docker-validation.md) for debugging guide.

---

## Phase 6 — Impact Maximization (30 min)

The first payload you try is rarely the best.

**Impact escalation ladder:**
```
Tier 1: Info disclosure
Tier 2: DoS (crash or resource exhaustion)
Tier 3: Auth bypass / privilege escalation
Tier 4: Persistent backdoor (survives restarts)
Tier 5: RCE
```

**For each exploit, ask:**

1. **Can I make this persistent?**
   - Config injection → survives restarts if written to config file
   - Injected ACL user → survives `CONFIG REWRITE`
   - Injected `include` file → re-applied on every startup

2. **Can I escalate to RCE?**
   - Config injection → `loadmodule /path/evil.so` (needs .so pre-staged)
   - Config injection → `include /path/evil.conf` (arbitrary directives)
   - Sentinel config → `notification-script` (direct OS exec on event)

3. **Is my payload blocked by something downstream?**

| Payload | Blocked by | Alternative |
|---|---|---|
| `requirepass X` | `user default on nopass` (Redis 7+) | `include /path/backdoor.conf` with ACL user |
| `bind 0.0.0.0` | Socket bind validation | N/A — bind validates at apply time |
| `user admin on ...` | Duplicate user error | Use unique username |
| `loadmodule /tmp/evil.so` | File must exist | Stage the .so first |

→ See [06-impact-maximization.md](06-impact-maximization.md) for payload tables by target type.

---

## Phase 7 — Advisory Writing (1 hr)

Use GHSA format. PoC must be copy-paste reproducible.

**Minimum required sections:**
1. Advisory details (product, versions, CVSS, CWE)
2. Summary (what, how, impact — 1 paragraph)
3. Root cause with vulnerable vs. fixed code
4. Proof of concept (numbered steps + terminal output)
5. Impact & attack scenarios
6. Workarounds (actionable TODAY, before patch)

**CVSS 3.1 quick-score for server vulns:**

| Scenario | Vector | Score |
|---|---|---|
| Non-admin → RCE, scope changed | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H` | 9.9 Critical |
| Non-admin → data corruption | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | 8.8 High |
| Admin → persistent backdoor | `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | 7.2 High |
| Non-admin → crash (DoS) | `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H` | 6.5 Medium |

→ See [07-advisory-writing.md](07-advisory-writing.md) for full template and CVSS guide.
→ See [../templates/advisory.md](../templates/advisory.md) for copy-paste advisory template.
