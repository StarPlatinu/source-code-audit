# Phase 0 — Orient

**Goal:** Build a mental model of the target before touching any code.  
**Time:** 5–15 minutes.  
**Output:** Answers to 4 questions + a prioritized list of "interesting areas."

---

## The 4 Questions

### Q1: What does this software do?

Identify the software's primary function:
- **Network service** (Redis, Nginx, Memcached) — attack surface = protocol commands
- **CLI tool** (git, curl) — attack surface = argument parsing, config files
- **Library** (OpenSSL, zlib) — attack surface = API inputs, deserialization
- **Daemon** (cron, systemd unit) — attack surface = config files, IPC

This determines which sink families (Phase 2) to prioritize.

### Q2: What is the trust model?

```
Who can send commands?
├── Unauthenticated? → Any network attacker can trigger
├── Any authenticated user? → Low-privilege attacker (most interesting)
├── Admin only? → Compromised admin / insider threat
└── Local only (Unix socket)? → Requires local access first
```

For Redis specifically: by default, no authentication is required. Any network-reachable client can run `SENTINEL SET` or `REPLICAOF`.

### Q3: What are the persistence surfaces?

Places where attacker-controlled data could survive a restart:

| Surface | What gets written | Risk |
|---|---|---|
| Config file (`redis.conf`) | Directives via CONFIG REWRITE | CRLF injection |
| RDB dump file | Serialized objects | Malformed RDB |
| AOF file | Command log | Command injection in AOF |
| ACL file | User definitions | Backdoor user |
| Log file | Log entries | Log injection |
| Module `.so` files | Loaded code | Module loading → RCE |

### Q4: What changed recently?

```bash
# Everything changed in last 6 months
git log --oneline --since="6 months ago" | head -50

# New files added (most likely unreviewed)
git log --diff-filter=A --name-only --since="6 months ago" | grep -E "\.(c|go|py|js|rb)$"

# New command handlers (Redis-style)
git log -p --since="6 months ago" -- "src/commands/*.json" \
  | grep '"function"\|"summary"' | head -40

# High-churn files (lots of recent edits = possibly less careful)
git log --since="6 months ago" --pretty=format: --name-only \
  | sort | uniq -c | sort -rn | head -20
```

---

## Output Template

Fill this out before Phase 1:

```
Target: redis 8.2.6
Type: network service (TCP, port 6379)
Trust model: unauthenticated by default; AUTH optional
Persistence surfaces: redis.conf, RDB, AOF, ACL file
New since last stable: GCRA command, XNACK command, IDMP feature, stream LISTPACKS_4/5
Most interesting areas:
  - gcra.c (new, rate limiting, integer math)
  - t_stream.c (XNACK, IDMP — new code paths)
  - config.c (CONFIG REWRITE — always worth checking for injection)
  - sentinel.c (notification-script exec — high impact if injectable)
```
