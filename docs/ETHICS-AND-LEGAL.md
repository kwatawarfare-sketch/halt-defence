# Ethics and legal framework

> This document is an operating policy, not legal advice. **Before any pilot data is processed, a lawyer admitted in
> Botswana must review the platform** against the Cybercrime and Computer Related Crimes Act, 2018 and the Data
> Protection Act (and its regulations), and sign off on this policy.

## 1. What we do and do not do

| We do | We never do |
|---|---|
| Read public or lawfully accessible sources | Log in with stolen credentials or bypass access controls |
| Use dedicated, clearly-ours research accounts | Impersonate buyers, sellers or victims |
| Keep the minimum sample needed to verify an exposure | Download, keep or redistribute full personal-data dumps |
| Hash and mask personal data at ingest | Store or display plain-text passwords |
| Notify the affected organisation and, where required, bwCSIRT | Buy data, pay criminals, or negotiate ransoms |
| Refer crimes to bwCSIRT (BOCRA) and the Botswana Police Service | Hack back, take down or retaliate |

## 2. Collection rules

- **Passive only.** Collectors are read-only. Any feature that would post, message, purchase or authenticate to a
  criminal service is out of scope and rejected in review.
- **Source register.** Every source is listed in the `sources` table with its legal basis, its terms of service
  position and an owner. Sources without a recorded basis are disabled.
- **Telegram and forums.** Only public channels and forums reachable without deception. Research accounts are
  registered to Blackhalt, never to a fake persona, and never interact.
- **Verification samples.** At most the lines needed to confirm the affected organisation (normally under 10
  records), hashed or masked immediately, deleted within 14 days.

## 3. Data protection

- Lawful purpose: protecting data subjects and clients from harm caused by a breach.
- Data minimisation: identifiers stored as hashes; masked forms for display; no passwords.
- Access control: Row Level Security, least privilege, analyst actions audited.
- Halt Check uses k-anonymity: the service never learns which email a member of the public checked.
- Data-subject requests (access, correction, deletion) are honoured through a published contact.
- Breach notification duties under the Data Protection Act are reviewed with counsel per client contract.

## 4. Critical infrastructure

Findings about airports (e.g. Sir Seretse Khama International), Air Botswana, government ministries, Bank of
Botswana, BURS, power, water, telecoms (Mascom, Orange, BTC) or the financial system are **flagged critical** and
reported to bwCSIRT **the same day**, in addition to any client alert.

## 5. Halt Disclose (responsible disclosure)

- Published safe-harbour policy: good-faith research within scope, no data exfiltration beyond proof, no service
  disruption, no extortion.
- Researchers report through Halt Disclose; the client validates and pays the bounty.
- **No ransom negotiation, ever.** A "report" that demands payment under threat is treated as extortion and referred
  to the Botswana Police Service and bwCSIRT.

## 6. Accountability

- Append-only, hash-chained audit log of every collection, triage, review, disclosure and deletion.
- Quarterly internal review of sources, samples held and retention compliance.
- Named data protection officer before the pilot.

## 7. Pre-launch checklist

- [ ] Legal review: Cybercrime and Computer Related Crimes Act, 2018
- [ ] Legal review: Data Protection Act
- [ ] Introduce Halt Defence to bwCSIRT (BOCRA) and agree a reporting channel
- [ ] Pilot client contract with domain-ownership verification and data-processing terms
- [ ] Safe-harbour policy published
- [ ] Data protection officer named
