Audit date: 2026-12-17. SHA: `73cc7e6fd26a8173082ce1390f9d3850d9853f73`. E0 design only.

# Vertical slice proposal: CVE-2021-41773

Local retrieval case RET-006 links this CVE to CWE-22. CAPEC3.9 CAPEC-126 ?Path Traversal? lists CWE-22 but is marked Draft. ExploitDB metadata suggests EDB-50383 and EDB-50512, with version caveats; this is metadata, not validation. Primary [Apache advisory](https://httpd.apache.org/security/vulnerabilities_24.html) identifies 2.4.49 affected and the 2.4.50 fix incomplete for CVE-2021-42013; 2.4.51 fixed the issue. No image digest, real-CVE lab, model output or runtime has been verified.

Existing cve-003 is a fake CVE-2024-0003 traversal simulator, not Apache. The online model/mapping chain is also incomplete. Verdict: PROVISIONAL CANDIDATE; LAB NOT READY; E2E NOT VERIFIED.

After approval, design a new lab with pinned vulnerable/patched builds, CGI disabled, inert synthetic canary, bounded allowlisted disclosure check, no execution/credentials/real files/fetched scripts, internal network and egress denial, resource/time limits and cleanup. Predefine positive/negative observations. If exact lab cannot be safely pinned, select a controlled fixture and label it engineering demo, not real-CVE reproduction.
