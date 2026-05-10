# Example 2 — Redis Stream Consumer PEL Use-After-Free

**CVSS:** 8.8 High | **CWE:** CWE-416 | **Privilege:** Any authenticated user  
**Affected:** 7.4.x, 8.2.x | **Fixed:** commit `47c5136` (unstable only)

---

## Which Phase Caught It

**Phase 2 (Sink-First) + Phase 3 (Input Tracing):** Searching `rdb.c` for deserialization sinks found `rdbLoadObject()` for stream types. Tracing the stream consumer PEL loading sequence revealed a free-after-use pattern.

---

## Sink → Input Chain

```
SINK:   consumer->pel accessed after consumer freed in stream RDB loading
        [rdb.c — stream consumer loading path]
          ↑
        rdbLoadObject() called for stream type (OBJ_ENCODING_STREAM)
          ↑
INPUT:  RESTORE key ttl <serialized_stream_rdb_payload>
        → crafted RDB payload triggers the UAF path
```

## The UAF Pattern

During RDB loading of a stream consumer group, a specific sequence frees a consumer object but then accesses it through a stale pointer:

```c
// Simplified — actual pattern in stream consumer PEL loading:
streamConsumer *consumer = streamLookupConsumer(grp, cname, 0);
// ... consumer is registered in the group ...
// Later during PEL loading:
streamEntry *entry = streamGetPELEntry(consumer);  // ← consumer may be freed
```

The crafted payload triggers the free path while `consumer` still has PEL entries being iterated.

## PoC (Crash on Redis 7.4.9)

```bash
# Setup
docker run -d --name redis-74 -p 17479:6379 -e REQUIREPASS=secret123 redis:7.4

# Python script to generate crafted payload and trigger crash
python3 << 'EOF'
import redis
import struct

# Minimal stream RDB with crafted consumer PEL to trigger UAF
# (See full payload generator in /templates/poc.md)

r = redis.Redis(host='localhost', port=17479, password='secret123')
print("Connected:", r.ping())

# Craft and send the malicious RESTORE payload
# [payload generation code here — see stream UAF PoC generator]

EOF
```

## Key Lesson from This Finding

The UAF was only visible by reading the RDB loading code in sequence — not by looking at any single function in isolation. This highlights why **Phase 2 (sink-first)** with `decrRefCount` calls as targets is valuable: you find the free, then check every access that happens after it.

## Impact on Different Versions

| Version | Impact |
|---|---|
| Redis 7.4.9 | Server crash (Tier 2 DoS) |
| Redis 8.2.6 | Heap corruption, server continues (Tier 3-4 — exploitation harder) |
