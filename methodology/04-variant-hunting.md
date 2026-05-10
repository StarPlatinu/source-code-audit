# Phase 4 — Variant Hunting

**Goal:** After confirming one bug, find every other place the same pattern exists.  
**Time:** 1 hour.  
**Output:** Additional findings or confirmed-safe assessment of related code.

---

## The Core Rule

> The developer who made mistake A likely made mistake B nearby.

Every confirmed vulnerability is evidence that the developer (or team) had a blind spot around a specific pattern. Hunt that pattern everywhere before moving on.

---

## Variant Hunting Templates by Bug Class

### After Finding: CRLF Injection in Config Rewrite

**Original finding:** `SENTINEL SET auth-pass` → `server.masterhost` → `sdscatsds(line, value)` in config rewrite

**Variant search:**
```bash
# Find every place config rewrite uses sdscatsds (copies verbatim, no escaping)
grep -n "sdscatsds" src/config.c

# For each hit, trace what value is being copied:
# - Is it from user input? (server.xxx set by a command)
# - Is it validated for control chars before storage?
# - Is the COMMAND that sets it accessible to non-admin?

# Compare against safe alternative — sdscatrepr
grep -n "sdscatrepr" src/config.c
# Lines using sdscatrepr are SAFE — skip them
# Lines using sdscatsds or sdscatprintf("%s") need tracing
```

**Result from Redis audit:**
- `sdscatsds(line, addresses)` — bind addresses. Rejected at socket level ✗
- `sdscatsds(line, u->name)` — ACL user names. `ACLStringHasSpaces` validates ✗
- `sdscatsds(line, module->loadmod->path)` — module path. `MODULE LOAD` requires ADMIN ✗
- `sdscatprintf("%s %s %d", name, server.masterhost, port)` — REPLICAOF host. **No validation** ✓ → New finding

### After Finding: serverAssert on External Allocation Failure

**Original finding:** `serverAssert(raxInsert(...))` in `idmpGetOrCreateProducer`

**Variant search:**
```bash
# Find ALL serverAssert calls where argument involves allocation
grep -n "serverAssert" src/*.c | grep "rax\|dict\|list\|malloc\|Insert\|Create\|New"

# For each: can the assertion condition be false due to user input?
# raxInsert returns 0 on OOM (memory allocation failure)
# dictAdd returns DICT_ERR on duplicate or OOM
# listAddNode returns NULL on OOM
```

### After Finding: Use-After-Free in RDB Loading

**Original finding:** Stream consumer's PEL freed, then `consumer->pel` accessed after

**Variant search:**
```bash
# Find all free+use patterns in rdb.c
grep -n "decrRefCount\|sdsfree\|zfree" src/rdb.c | head -30

# For each free call:
# 1. What object is being freed?
# 2. Is that object (or a pointer to it) stored somewhere that gets accessed later?
# 3. Is there a code path where the free happens before the last use?

# Example pattern to look for:
# streamConsumer *consumer = streamLookupConsumer(grp, cname, 0);
# decrRefCount(consumer->something);  // ← frees inner field
# ...
# consumer->pel accessed here         // ← UAF if pel was freed
```

### After Finding: Integer Overflow in Rate Limiting Math

**Original finding:** `emission_interval_us * max_burst` could overflow before the overflow check

**Variant search:**
```bash
# Find all multiplication of two user-controlled values
grep -n "\*" src/gcra.c | grep "interval\|burst\|tokens\|period" | head -20

# Check: is there an overflow guard BEFORE the multiplication?
# int64 max = 2^63-1 ≈ 9.2e18
# If both values are up to LONG_MAX, product overflows silently
# Safe pattern: if (a > LLONG_MAX / b) { error }
# Unsafe pattern: result = a * b; if (result > LLONG_MAX) { error }  ← overflow already happened
```

---

## Cross-Component Variant Search

Don't just look in the same file — the same class of bug often appears in related components.

```bash
# After finding CRLF injection in sentinel.c config write:
# Search ALL config rewrite paths in ALL files
grep -rn "sdscatsds\|sdscatprintf.*%s" src/ | grep -v "sdscatrepr\|test" | \
  grep -i "config\|rewrite\|conf\|option"

# After finding RDB deserialization bug in t_stream.c:
# Search all other rdbLoad* paths for similar patterns
grep -rn "rdbLoadObject\|rdbLoadLen" src/rdb.c | head -30
# Then check: for each type loaded, is there a free-after-use window?
```

---

## Variant Hunting Checklist

```
□ Found original bug: [describe pattern]
□ Searched all files in same directory for same pattern
□ Searched all callers of the vulnerable function
□ Searched all places where the same field/struct member is written
□ Searched all config rewrite paths (if CRLF injection)
□ Searched all allocation-assert patterns (if serverAssert)
□ Searched all rdbLoad functions (if deserialization UAF)
□ For each potential variant: traced input to confirm user-controlled
□ For each potential variant: checked if validation exists (and is sufficient)
□ Documented findings or confirmed-safe status for each
```

---

## Example: How REPLICAOF Bug Was Found as a Variant

1. **Original finding:** `SENTINEL SET auth-pass "\nrequirepass injected"` → CRLF in config via Sentinel

2. **Variant question:** "Where else in the codebase is user input written to a config file without `sdscatrepr`?"

3. **Grep:**
   ```bash
   grep -n "sdscatsds\|sdscatprintf.*%s" src/config.c | grep -v sdscatrepr
   ```

4. **Hit at line 1477:**
   ```c
   line = sdscatprintf(sdsempty(), "%s %s %d", name, server.masterhost, port);
   ```

5. **Trace:** `server.masterhost` ← `replicationSetMaster(ip, port)` ← `replicaofCommand()` ← `REPLICAOF host port`

6. **Validation check:** `replicaofCommand()` validates port range (0-65535) but performs **zero validation** on the host string for control characters.

7. **Confirmed:** New finding — REPLICAOF CRLF Injection (CVSS 7.2 High)

**Total time from variant question to confirmed finding: ~20 minutes.**
