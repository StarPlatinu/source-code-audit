# Phase 2 — Sink-First Analysis

**Goal:** Find every place in the codebase where bad things CAN happen, before asking what user input reaches there.  
**Time:** 1–2 hours.  
**Output:** A list of (sink, file, line, function, input field TBD) tuples.

---

## Why Sinks First?

Starting from inputs leads to rabbit holes — you trace a command for 30 minutes and find it's fully validated. Starting from sinks lets you focus on the code that COULD be exploitable, then quickly filter which ones have reachable user input.

---

## Sink Family 1 — File Write (→ CRLF Injection, Path Traversal, Log Injection)

### C (Redis/Nginx style)

```bash
# Find sdscatsds calls NOT followed by sdscatrepr (unsafe string concat into output)
grep -rn "sdscatsds" src/ | grep -v "test"

# Find sdscatprintf with bare %s format (no escaping)
grep -rn 'sdscatprintf.*"%s' src/ | grep -v "test"

# The safe alternative — sdscatrepr escapes \n \r and other control chars
grep -rn "sdscatrepr" src/        # ← these are SAFE, use as contrast

# fprintf to a file
grep -rn "fprintf(" src/ | grep -v "stderr\|stdout\|test"

# fwrite to a file
grep -rn "fwrite(" src/ | grep -v "test"
```

**Pattern to recognize:**

```c
// UNSAFE — user input written verbatim
line = sdscatprintf(sdsempty(), "%s %s %d", name, server.masterhost, port);
//                                                  ^^^^^^^^^^^^^^^^
//                                                  user-controlled, no escaping

// SAFE — user input escaped
line = sdscatrepr(line, value, sdslen(value));
//     ^^^^^^^^^ escapes \n, \r, \t, etc.
```

### Python

```bash
grep -rn "open.*['\"]w['\"]" . | grep -v test  # file open for writing
grep -rn "f\.write\|file\.write" . | grep -v test
grep -rn "yaml\.dump\|json\.dump" . | grep -v test
grep -rn "logging\." . | grep "format\|%" | head -20  # log injection
```

### Go

```bash
grep -rn "os\.WriteFile\|ioutil\.WriteFile" . | grep -v test
grep -rn "fmt\.Fprintf\|f\.WriteString" . | grep -v test
grep -rn "log\.\(Printf\|Println\)" . | grep "req\.\|r\.\|param\|input" | head -20
```

---

## Sink Family 2 — OS Command Execution (→ RCE)

### C

```bash
grep -rn "execv\b\|execve\b\|execvp\b\|system(\|popen(" src/ | grep -v "test\|#.*exec"
```

**Redis-specific:** `notification-script` and `client-reconfig-script` in Sentinel execute OS commands. These are **high priority** sinks.

```bash
grep -rn "notification.script\|reconfig.script\|execCommand\|execve" src/sentinel.c
```

### Python

```bash
grep -rn "subprocess\.run\|subprocess\.call\|subprocess\.Popen\|os\.system\|os\.popen" . | grep -v test
grep -rn "eval(\|exec(" . | grep -v "test\|#"
```

### Go / Node.js

```bash
# Go
grep -rn "exec\.Command\|os/exec" . | grep -v test

# Node.js
grep -rn "child_process\|exec(\|spawn(\|execSync" . | grep -v test
```

---

## Sink Family 3 — Deserialization (→ UAF, Type Confusion, Memory Corruption)

### C (Redis RDB loading)

```bash
# RDB load functions — user-controlled data enters here via RESTORE command
grep -rn "rdbLoadObject\|rdbGenericLoadStringObject\|rdbLoadLen" src/rdb.c | head -20

# Type checking after load — if type is wrong, UAF/confusion possible
grep -rn "checkType\|OBJ_ENCODING\|OBJ_LIST\|OBJ_STREAM" src/rdb.c | head -20

# Free followed by use — UAF pattern
grep -n "decrRefCount\|sdsfree\|zfree\|listNodeFree" src/rdb.c | head -30
# Cross-check: are any of these freed objects accessed after the free call?
```

### Python

```bash
# Never-safe deserializers
grep -rn "pickle\.loads\|pickle\.load\b" . | grep -v "test\|#"
grep -rn "yaml\.load\b" . | grep -v "safe_load\|Loader=yaml\.Safe"
grep -rn "marshal\.loads\|marshal\.load\b" . | grep -v test

# Eval-based deserialization
grep -rn "ast\.literal_eval\|eval(" . | grep "request\|input\|param\|body" | grep -v test
```

### Java / Node.js

```bash
# Java
grep -rn "ObjectInputStream\|readObject\|fromXML\|parseXML" . | grep -v test

# Node.js
grep -rn "JSON\.parse\|qs\.parse\|BSON\." . | grep "req\.\|body\|param" | grep -v test
```

---

## Sink Family 4 — Assert / Panic (→ DoS via Crash)

### C

```bash
# serverAssert — crashes the Redis process on false condition
grep -rn "serverAssert(" src/ | grep -v "test\|//"

# Focus on asserts where the condition depends on external allocations
grep -rn "serverAssert(" src/ | grep "rax\|dict\|list\|malloc\|zmalloc\|Insert\|Create"
```

**Dangerous pattern:**
```c
// If raxInsert returns 0 (OOM), serverAssert crashes the server
serverAssert(raxInsert(s->idmp_producers, key, keylen, producer, NULL));
//           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
//           raxInsert returns 0 on OOM — serverAssert(0) → crash
```

### Go / Node.js

```bash
# Go — unhandled panics
grep -rn "panic(" . | grep -v test

# Node.js — unhandled promise rejections
grep -rn "\.catch\|try.*catch\|unhandledRejection" . | head -20
# Look for missing error handling instead
grep -rn "\.then(" . | grep -v "\.catch\|\.finally" | head -20
```

---

## Sink Family 5 — Memory Allocation Without Limit (→ OOM DoS)

```bash
# C — allocations that scale with user input size
grep -rn "zmalloc\|malloc(" src/ | grep "argc\|argv\|count\|len\|size" | head -20

# Python — unbounded list/dict construction from user input
grep -rn "list(\|dict(\|\[.*for.*in" . | grep "request\|input\|param" | grep -v test
```

---

## Recording Your Sinks

Use this table as you find sinks:

| # | Sink | File:Line | Function | Input Field | Priority |
|---|---|---|---|---|---|
| 1 | `sdscatsds(line, server.masterhost)` | config.c:1477 | `rewriteConfigReplicaOfOption` | `server.masterhost` | HIGH |
| 2 | `execv(scripts[j], argv)` | sentinel.c:1234 | `sentinelCallScript` | `master->notification_script` | HIGH |
| 3 | `serverAssert(raxInsert(...))` | t_stream.c:5943 | `idmpGetOrCreateProducer` | OOM condition | MEDIUM |

Then take this table into Phase 3 (Input Tracing).
