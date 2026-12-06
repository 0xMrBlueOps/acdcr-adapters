# `acdcr-adapters/python-openai-agents` — Read-Only OpenAI Agents SDK Adapter

**Pinned Framework Version:** `openai-agents==0.0.19` (`requirements.pinned.txt`)  
**Trust Classification:** Untrusted / Strictly Read-Only (`ZERO` Enforcement Authority)

- Built and packaged separately from the Rust `acdcr` enforcement stack.
- Implements `RunHooksBase` strictly to observe agent/tool lifecycle events without ability to allow, block, mint leases, or modify sink classifications.
- Sink types and write classifications (`SAFE_TO_KEEP`, `MUST_COMPENSATE`, `UNKNOWN`) are declared exclusively at the out-of-band Rust `acdcr-broker`.
