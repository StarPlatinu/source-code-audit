# Advisory Template (GHSA Format)

> Copy this file, fill in the blanks, delete the comments.
> Every `[PLACEHOLDER]` must be replaced before publishing.

---

# [Product] [Component] [Vuln Class] via [Entry Point] → [Impact]

## Advisory Details

- **Product**: [e.g., Redis Server]
- **Ecosystem**: Other / npm / PyPI / Go / etc.
- **Package name**: [e.g., redis-server]
- **Affected versions**: [e.g., All versions / >= X.Y.0, < X.Y.Z]
- **Patched versions**: [e.g., X.Y.Z / commit abc1234 (unstable only) / None]
- **Severity**: Critical / High / Medium / Low
- **CWE**: [e.g., CWE-93 (Improper Neutralization of CRLF Sequences)]
- **CVSS 3.1 Vector**: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`
- **CVSS 3.1 Score**: [e.g., 9.9 (Critical)]

---

## Summary

[1 paragraph: WHAT is vulnerable, HOW it's exploited, WHAT impact it achieves.
Include: the command/endpoint, the vulnerable parameter, what happens when triggered.
Example: "An authenticated user with access to SENTINEL SET can inject arbitrary
newline-delimited directives into the Sentinel config file by embedding CRLF characters
in the auth-pass argument. When CONFIG REWRITE runs, the injected notification-script
directive causes Sentinel to execute an attacker-controlled script on every notification event.
No restart is required."]

---

## Details

### Root Cause

[Explain WHERE in the code the bug lives and WHY it's vulnerable.]

**Vulnerable code (pre-fix):**
```c
// file.c — function_name()
// ← Annotate the exact vulnerable line
user_value = sdsnew(input);  // ← no control char check
```

**Fixed code ([commit hash], [date], [branch]):**
```c
// Add your fix here, or "No fix available as of [date]"
if (stringContainsControlChars(input)) {
    addReplyError(c, "Value contains control characters");
    return;
}
```

### Affected Commands / Endpoints

| Command / Endpoint | Affected Argument |
|---|---|
| `COMMAND arg1 <affected>` | `<affected>` |

---

## Proof of Concept

### Environment

```bash
# Minimal reproduction environment
docker run -d --name target -p PORT:PORT IMAGE:VERSION
```

### Step 1 — [Setup / Staging]

```bash
# What needs to be in place before the exploit
```

### Step 2 — [Trigger the Vulnerability]

```bash
# The exact command(s) to trigger
```

### Step 3 — [Verify Intermediate State]

```bash
# Confirm the injected state exists (e.g., grep config file)
```

### Step 4 — [Achieve Final Impact]

```bash
# Confirm the impact (e.g., authenticate as backdoor user, crash server)
```

### Verified Output

```
$ [command]
[actual output from your test - no "expected output", real output]
```

---

## Impact

### Who is Affected

[Describe the affected deployment scenario. Who runs this software? What configuration makes them vulnerable?]

### Severity Assessment

| Factor | Assessment |
|---|---|
| Authentication required | Yes/No — [what level] |
| Impact | [Full RCE / Persistent backdoor / Data access / DoS] |
| User interaction | None / Required |
| Restart required | Yes/No |
| Scope | Changed / Unchanged |

### Attack Scenarios

1. **[Scenario Name]**: [Attacker profile] → [Steps] → [Outcome]

2. **[Scenario Name]**: [Attacker profile] → [Steps] → [Outcome]

---

## Workarounds

Until a patch is released:

1. **[Mitigation name]**: [What to do]
   ```
   # Config or command example
   ```

2. **[Mitigation name]**: [What to do]

---

## Affected Products

| Product | Ecosystem | Affected Versions | Patched Versions |
|---|---|---|---|
| [name] | [ecosystem] | [versions] | [patched / None] |

---

## Weaknesses

- **CWE-[N]**: [Name]
- **CWE-20**: Improper Input Validation (if applicable)

---

## Credit

[How you found it — "Identified through source code audit of version X.Y.Z"]

---

*Report date: [YYYY-MM-DD]*
