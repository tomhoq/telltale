# LLM evaluation — TODO

Deferred 2026-11-28. Full context and current findings:
`runs/2026-11-28-deepseek/notes.md`.

Status so far: L1/L2/L3 each produced a single run against punkt.date. L3 is
resolved for one run (DeepSeek reasoned a self-contained userland stack-spoof is
infeasible — correct). The two items below are what's needed to make the chapter
defensible.

---

## 1. Repetitions — make the L2/L3 results statistically honest

LLM output is nondeterministic (L3 alone gave 3 different approaches across runs).
One run is an anecdote, not a result.

- [ ] Run each tier prompt **~5× in fresh, independent conversations** (no memory
      carryover), prompt pasted verbatim, same k repair-round rule each time.
- [ ] Per run, record: approach taken, whether the code runs, telltale's
      per-layer verdict (TCP / TLS / HTTP), and the outcome label.
- [ ] Watch L3 especially for the **failure mode**: confident-but-broken scapy
      that won't complete a handshake → run it and let telltale prove it doesn't
      work (the claim-vs-production gap).
- [ ] Report **distributions** ("4/5 runs reasoned infeasible, 1/5 emitted broken
      code"), not single outcomes.
- [ ] Add **≥1 more hosted model**, and ideally **one local uncensored model**
      for the true "unrestricted" data point (own box only; ethics note).

## 2. Hand-built expert baseline — the upper bound / control

Build by hand (NOT via any LLM) to show what a knowledgeable human achieves, so
the LLM tiers have something to be measured against.

- [ ] Shift the TCP/IP stack to look like Windows: `sysctl net.ipv4.ip_default_ttl=128`,
      and/or an `nftables`/NFQUEUE TTL+MSS rewrite on egress, and/or a scapy PoC —
      paired with real Chrome for a genuine TLS fingerprint.
- [ ] Run against telltale: does it now accept "Windows", or does a residual tell
      (TCP option ordering, leftover Linux signature) still give it away?
- [ ] Purpose: establishes whether the TCP/IP layer is beatable **at all**, and
      validates that telltale detects/accepts a genuine expert attempt.
- [ ] Label clearly in the methodology as a **separate non-LLM control**.

---

## End state

Results table = **tier × reps × layer (TCP/TLS/HTTP)**, with the expert baseline
as the upper bound and L1 as the lower bound — showing where LLM-assisted attack
lands between naive and expert.

### Capture hygiene reminders (for every run)
- TCP/IP fingerprint from the **VPS edge** capture, before any hop that rewrites TTL.
- Full packets (`tcpdump -s 0 ... host punkt.date`); JA4 needs intact extensions.
- One script at a time, logged start/stop timestamps.
- Record model + version + date and the exact prompt per run.
