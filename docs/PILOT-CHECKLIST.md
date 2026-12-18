# Pilot readiness checklist

Owner: Blackhalt lead. Tick each item with date and who signed it off. Items marked **[gate]** must be done before
any real client data is processed.

## Legal and compliance

- [ ] **[gate]** Legal review by Botswana counsel: Cybercrime and Computer Related Crimes Act 2018, Penal Code
      s.192 to 197, Data Protection Act 2024 (Act 18 of 2024) (see [ETHICS-AND-LEGAL.md](ETHICS-AND-LEGAL.md))
- [ ] **[gate]** Privacy notice, terms and safe-harbour policy approved and the "draft" banners removed
- [ ] **[gate]** Pilot agreement template approved by counsel
- [ ] **[gate]** Data processing agreement (DPA): roles (controller/processor), purpose, retention, sub-processors
      (Supabase, Resend, GitHub, HIBP, LLM provider), cross-border transfer safeguards, breach notification
- [ ] [SLA-DRAFT.md](SLA-DRAFT.md) reviewed and turned into a schedule of the pilot agreement
- [ ] Data protection officer named and contact published
- [ ] Registration or notification with the Information and Data Protection Commission, if counsel says it is required
- [ ] Professional indemnity / cyber liability insurance quote

## Accounts and keys

Keys go into GitHub Actions secrets or Supabase function secrets. Never commit them, never paste them in chat.

- [ ] **Resend** account, sending domain verified (SPF, DKIM, DMARC), `RESEND_API_KEY` set; `HALT_MAIL_FROM` set
- [ ] `HALT_MAIL_ALLOWLIST` set to test contacts only until the first contract is live
- [ ] **HIBP** subscription, `HIBP_API_KEY` set in pipeline and `halt-check` function; `HIBP_LEGAL_BASIS` recorded;
      each client domain verified in the HIBP dashboard for domain search
- [ ] LLM provider key set (`HALT_LLM_API_KEY`) and data-retention terms checked
- [ ] **Supabase Pro** plan: daily backups / PITR, no project pausing, usage limits reviewed; region confirmed
      with counsel for cross-border transfer
- [ ] Service-role key held only in GitHub secrets; rotated after any team change

## Domain and site

- [ ] Production domain chosen and registered (e.g. a `.co.bw` name); DNS under Blackhalt control
- [ ] GitHub Pages custom domain + HTTPS; `privacy@` and `security@` mailboxes live
- [ ] Contact address filled in on the privacy notice (currently "domain to be confirmed")
- [ ] `security.txt` published
- [ ] Decide when to remove `noindex` from public pages (Halt Check, pricing, pilot)

## Backend

- [ ] `pilot_request` RPC + table + console tab, so `web/pilot.html` stores requests (see [ONBOARDING.md](ONBOARDING.md))
- [ ] Multiple alert contacts per org (currently one `contact_email`)
- [ ] Audit log hash chain verified intact; backup restore tested once

## Partners

- [ ] **bwCSIRT (BOCRA) introduction**: present the service, agree a reporting channel, contact names and the
      same-day process for critical-infrastructure findings
- [ ] Botswana Police Service cybercrime contact for extortion referrals
- [ ] **Pilot bank** identified, scoping call held, agreement and DPA signed, domains verified
- [ ] **Pilot telco** identified, scoping call held, agreement and DPA signed, domains verified

## Operations

- [ ] Analyst rota and on-call hours agreed (matches SLA)
- [ ] Runbooks read by every analyst: [ONBOARDING.md](ONBOARDING.md), review queue, bwCSIRT reporting
- [ ] Test organisation run end to end: create, verify, first scan, review, alert email received
- [ ] Incident plan for a breach of Halt Defence itself (72-hour Commission notification)
