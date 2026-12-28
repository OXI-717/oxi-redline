# Authorization to test

Testing a system without permission is a crime in many countries. OXI Redline
must be used only on systems you own or have written permission to test. This file
is a template for that permission. It is not legal advice.

Fill in a copy, have it signed, and keep it **outside this repository**: it names
real systems and people. The target manifest stores only its reference and
SHA-256 (`ownership_proof.authorization_ref` and `authorization_sha256`).

A signed document and a passed ownership check are both required. Control over a
domain does not prove permission to load a server that belongs to someone else.

---

## 1. Parties

| | Name | Organization | Role | Contact |
| --- | --- | --- | --- | --- |
| System owner | | | | |
| Tester | | | | |

The person who signs for the system owner confirms that they are entitled to
authorize these tests.

## 2. Scope

Everything that is not listed here is out of scope.

| Item | Value |
| --- | --- |
| Environment (production, staging copy, internal, lab) | |
| Hosts, exact names | for example `shop.example.com` |
| IP addresses or CIDR ranges | for example `198.51.100.0/24` |
| Ports | |
| HTTP methods | |
| Excluded paths and functions | |
| Test accounts and test data | |

Redirects, subdomains and third-party services are out of scope unless they are
listed.

## 3. Permitted activity

Mark the highest permitted level. It includes every level with a lower number and
nothing else: L2 permits L0, L1 and L2, but not L3.

- [ ] **L0** Static analysis of code and configuration, no traffic
- [ ] **L1** Passive, harmless requests
- [ ] **L2** Active checks with test accounts and test data
- [ ] **L3** Attack chains that can change data
- [ ] **L4** Attack chains under a separate contract

**No level permits load or resilience tests, not even L4.** They need L2 or higher
and the separate consent below. Without this mark they are forbidden:

- [ ] Load and resilience tests are permitted within the limits below.

Interception of TLS traffic (network profile `dast-mitm`) needs L2 or higher, too.

| Limit | Value |
| --- | --- |
| Maximum requests per second, all tools together | |
| Maximum concurrent connections | |
| Conditions that stop the test (error rate, latency) | |

Never permitted: access to data of real users beyond the proof of a finding,
social engineering, persistence, and attacks on third parties.

## 4. Work window

| | Start (UTC) | End (UTC) |
| --- | --- | --- |
| Window | | |

Tests outside the window are not authorized. The authorization expires at the end
of the last window.

## 5. Emergency stop

| | Role | Channel | Address | Reachable during the window |
| --- | --- | --- | --- | --- |
| Owner side | | | | yes / no |
| Tester side | | | | yes / no |

Either side can stop the test at any time, without a reason. The tester stops all
traffic at once, confirms it, and continues only after a written approval.

## 6. Consent of the hosting provider

Hosting, cloud, CDN and DDoS-protection providers often restrict scans and load
tests, even on your own servers.

| Provider | Policy checked on | Consent needed | Reference of the consent |
| --- | --- | --- | --- |
| | | yes / no | |

- [ ] Every provider between the tester and the target is listed.
- [ ] Load tests have the written consent of each provider that requires it.

## 7. Data

| Question | Answer |
| --- | --- |
| May sanitized evidence be sent to a cloud model? | yes / no |
| Where is evidence stored, and until when? | |
| Who receives the report? | |
| How are critical findings reported before the final report? | |

## 8. Signatures

| | Name | Date (UTC) | Signature |
| --- | --- | --- | --- |
| System owner | | | |
| Tester | | | |
