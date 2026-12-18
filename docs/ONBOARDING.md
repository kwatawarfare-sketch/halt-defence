# Client onboarding runbook (Halt Watch)

For Blackhalt **admins** using the console (`web/console.html`). Every step below goes through an audited
security-definer RPC or the `admin-users` edge function, so each action lands in the hash-chained audit log.

> Do not onboard a real client until the items in [PILOT-CHECKLIST.md](PILOT-CHECKLIST.md) marked
> "before first client" are done: legal review, signed pilot agreement and DPA, and the bwCSIRT channel.

## 0. Before you start

- The client has a **signed pilot agreement and DPA** (see [SLA-DRAFT.md](SLA-DRAFT.md) for the service-level draft).
- You hold the list of domains the client owns or is authorised to have monitored, in writing.
- You know who receives alerts (one nominated contact email for now; see step 6).
- You know whether the client is **critical infrastructure** (airports, government, energy, water, telecoms,
  financial system). That flag drives same-day bwCSIRT reporting and must match the contract.
- Pilot requests from `web/pilot.html` arrive via the `pilot_request` RPC once it is deployed (see "Backend gaps").

## 1. Create the organisation

Console → **Clients** → *Onboard a client*.

| Field | What to enter |
|---|---|
| Organisation | Legal or trading name as in the contract |
| Sector | bank, telco, utility, aviation, health, … |
| Alert contact name / email | The client's nominated alert recipient |
| Critical infrastructure | Tick only if the contract records it (enables same-day bwCSIRT deadlines on alerts) |
| Test organisation | Tick for internal or demo orgs. Never for a real client |

Calls `admin_create_org(...)`. Audit action: `org_created`.

## 2. Add domains

On the client's card, *add domain* (e.g. `bank.co.bw`), one per entry. Calls `admin_add_domain(org, domain)`,
which returns a verification token. Audit action: `domain_added`.

Domains must be lower-case registrable names (`^[a-z0-9.-]+\.[a-z]{2,}$`). Each domain can belong to one org only.

## 3. Verify each domain

Nothing is monitored until a domain is verified. Send the client its record exactly as shown in the
*Verification* column:

```
TXT  halt-verify=<token>
```

The client publishes it on the apex domain **or** on `_halt-verify.<domain>`. As an alternative they can host
`https://<domain>/.well-known/halt-verify.txt` containing the token. The pipeline (`intel/watch.py`) checks
pending domains on each run and marks them verified with `verify_method = dns_txt | http_file`.

To check from your machine:

```bash
dig +short TXT bank.co.bw
dig +short TXT _halt-verify.bank.co.bw
```

**Verify by contract** (button on the card) is only for clients who cannot change DNS. It needs the authority
reference (contract or signed letter, minimum 10 characters), calls `admin_verify_domain`, and is audited as
`domain_verified_manual`. Keep the signed letter on file.

## 4. Create the client user(s)

Console → **Users** → *Create a user*: email, name, role **client**, organisation.

- The `admin-users` function creates the account with a temporary password **shown once**. Hand it over in
  person or by a separate channel (phone, Signal). Never email it alongside the username.
- The user must set a new password (12+ characters) at first sign-in. Magic-link sign-in also works.
- Clients see only their own org's alerts and domains (RLS). There is no public sign-up.

## 5. First watch run

The Watch step runs hourly in the `intel-pipeline` GitHub Action. To run it now: GitHub → Actions →
*intel-pipeline* → *Run workflow* → mode `watch` (or `hourly`).

After the run, check:

- **Clients** tab: domain shows `yes · dns_txt` (or `http_file` / `contract`).
- **Review queue**: any findings for the client, with severity.
- **Audit log**: the run's entries, and "Hash chain intact".

Expect a quiet first run for many clients. Record the date of the first run in the client file.

## 6. Alert routing

- Low and medium findings appear in the client's console.
- **High and critical alerts wait for an analyst.** In the *Review queue*, *Approve* queues an email to the
  org's alert contact in the **Outbox**; *Dismiss* closes it. Both are audited with your note.
- **Critical infrastructure:** the alert shows a bwCSIRT deadline. Report to bwCSIRT through the agreed channel,
  then *Log bwCSIRT report* with their reference.
- **Pilot mode:** while `HALT_MAIL_ALLOWLIST` is set, only allow-listed addresses are emailed; others show
  `blocked` in the Outbox. Add the client's contact to the allow-list (GitHub repo variable) only once the contract
  is live. Without `RESEND_API_KEY` mail stays `queued`.
- To pause monitoring (contract lapsed, client request): *Pause Watch* on the client card (`admin_set_watch`).

## 7. Handover checklist

- [ ] Org created with correct sector and critical-infrastructure flag
- [ ] All contracted domains added and verified (method recorded)
- [ ] Client user(s) created, temporary password handed over out of band
- [ ] Alert contact on the mail allow-list (pilot) and a test alert received
- [ ] First watch run completed and reviewed
- [ ] bwCSIRT reporting route confirmed (critical infrastructure only)

## Backend gaps

- **Pilot requests:** `web/pilot.html` calls RPC `pilot_request(p_org_name, p_sector, p_domains text[],
  p_contact_name, p_contact_role, p_contact_email)`. It does not exist yet; until it does, the page shows a
  "copy these details" box and stores nothing. A console tab to list requests is also needed.
- **One alert contact per org:** `orgs.contact_email` is a single address. Multiple recipients or per-severity
  routing need a contacts table.
