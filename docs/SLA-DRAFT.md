# Halt Watch service levels (DRAFT)

> **DRAFT FOR COUNSEL. NOT FOR CLIENT USE.** Prepared by Blackhalt as a starting point for review by Botswana
> counsel. Not an offer and not binding. All times, percentages and remedies in [brackets] are placeholders for
> the owner and counsel to set. Governing law: Botswana.

## 1. Scope

This schedule covers Halt Watch (and, where contracted, Halt Intel and Halt Disclose) for domains the client has
verified (DNS TXT, HTTP file, or signed authority). It does not cover Halt Check, the public service.

## 2. What the service is, and is not

- Passive, read-only monitoring of public and lawfully accessible sources.
- Blackhalt does **not** guarantee that every exposure will be found, that a third-party source is accurate, or
  that a listed organisation was breached. "Listed" and "claimed" findings are unverified unless the client
  confirms them.
- Blackhalt never buys data, contacts or pays criminals, negotiates ransoms, accesses systems without
  authorisation, or takes offensive action.

## 3. Monitoring frequency

| Activity | Target |
|---|---|
| Watch run across verified domains | [hourly] |
| Daily deep checks (infostealer counts, certificate inventory, look-alike DNS) | [daily] |
| New domain verification check | each Watch run |

## 4. Alert handling

| Severity | Analyst review | Notification to client after review |
|---|---|---|
| Critical | [within X hours, business hours / 24x7] | [within X hours] |
| High | [within X business hours] | [within X business hours] |
| Medium | not required before display | visible in console |
| Low | not required | visible in console |

Critical-infrastructure findings: reported to bwCSIRT **the same day**, in addition to the client alert, under the
consent recorded in the agreement.

## 5. Availability

- Client console: [target]% monthly, excluding scheduled maintenance announced [X] days ahead.
- Dependencies outside Blackhalt's control (hosting provider, email delivery provider, third-party data sources)
  are excluded or treated as set out in [section X].

## 6. Support

- Channel: [email / phone]; hours [Mon to Fri, 08:00 to 17:00 CAT].
- Acknowledgement of support requests: [X business hours].

## 7. Client responsibilities

- Keep the alert contact current; maintain the DNS TXT verification record.
- Act on alerts under its own incident process; Blackhalt advises but does not remediate client systems.
- Tell Blackhalt promptly when a domain is no longer owned or authorised.

## 8. Data

- Retention: redacted excerpts [30 days]; findings and alerts [contract + 12 months]; audit log [5 years].
- Personal data handled under the DPA. Blackhalt notifies the client of a breach affecting client data within
  [X hours] of becoming aware.

## 9. Remedies

- Service credits: [none during pilot / X% of monthly fee per missed target, capped at Y%].
- Exclusive remedy and liability cap: [for counsel].

## 10. Pilot terms

- During the pilot, targets are **best-effort** unless the pilot agreement says otherwise. [For counsel to confirm.]

## Open questions for counsel

1. Whether service credits are appropriate at all during a pilot.
2. Wording that limits liability for third-party data accuracy and for "listed / claimed" findings.
3. Consent wording for same-day reporting to bwCSIRT, and for referrals to the Botswana Police Service.
4. Interaction with the Data Protection Act 2024 breach-notification duties (client as controller vs Blackhalt).
5. Cross-border processing (hosting region) and required safeguards.
6. Whether the Cybercrime and Computer Related Crimes Act 2018 needs specific representations about passive
   collection.

Issued by Blackhalt, Botswana.
