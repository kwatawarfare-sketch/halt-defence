# Pricing model: options and inputs

> Working paper for the owner. **No figures are chosen here.** The public page (`web/pricing.html`) says
> "Pricing on request during pilot" and must not show numbers or currency until the owner decides.

## Plans (fixed)

| Plan | Audience | Price position |
|---|---|---|
| Halt Check | Public | Free, permanently |
| Halt Watch | Organisations | On request during pilot |
| Halt Intel + Disclose | Enterprise, critical infrastructure | On request during pilot |

## Structure options for Halt Watch

| Option | How it works | For | Against |
|---|---|---|---|
| A. Per verified domain | Fee per monitored domain, per month or year | Simple; scales with scope | Clients consolidate domains; one domain can be a whole bank |
| B. Tiered by organisation size | Bands by staff count or customer base | Tracks value and exposure | Needs a reliable size measure; disputes on band edges |
| C. Flat subscription + add-ons | One base fee; add-ons for extra domains, extra contacts, briefings | Easy to sell and budget | Base fee may under- or over-charge |
| D. Sector tiers | Price set by sector (finance, telco, government, other) | Reflects regulatory weight and analyst load | Can feel arbitrary to the client |
| E. Analyst-hours bundle | Platform fee + a block of analyst hours | Honest about the real cost driver | Harder to compare; invites hour-counting |

Recommended to evaluate: **C with a sector multiplier**, because analyst review of high/critical alerts is the main
cost and critical-infrastructure clients carry same-day bwCSIRT duties. This is a suggestion only.

## Halt Intel + Disclose

- Annual enterprise contract, priced per engagement.
- Disclose: Blackhalt runs the desk; **the client funds and pays any bounties** directly, under its own published
  terms. Blackhalt never pays researchers on a client's behalf as a ransom substitute and never negotiates with
  extortionists. Any desk fee must not be tied to finding counts in a way that rewards extortion.
- Same-day bwCSIRT reporting for critical infrastructure is part of the service, not an upsell.

## Pilot pricing options

1. Free pilot for a fixed period, then convert.
2. Discounted pilot credited against the first year.
3. Paid pilot at cost (covers analyst time only).

Pilot length and conversion terms go in the pilot agreement.

## Inputs needed from the owner

- [ ] Billing currency and whether VAT (confirm the current rate with the accountant) is shown inclusive or exclusive
- [ ] Billing period: monthly, annual, or both; payment terms
- [ ] Which structure (A to E, or a mix)
- [ ] Cost base: Supabase Pro, Resend, HIBP subscription, LLM usage, hosting, analyst salary per hour
- [ ] Target margin and minimum contract value
- [ ] Analyst capacity: alerts reviewed per analyst-day, and hours of coverage (business hours vs extended)
- [ ] Pilot terms: length, price option (1 to 3), conversion discount
- [ ] Discounts: NGOs, education, multi-year, SADC regional clients
- [ ] Whether public prices will ever be published, or stay "on request"
- [ ] Response-time commitments per tier (feeds [SLA-DRAFT.md](SLA-DRAFT.md))

## Not allowed in any pricing

- Prices that depend on buying data, paying criminals, or negotiating ransoms.
- Charging the public for Halt Check.
- Bundling "takedowns" or offensive actions. Halt Defence is passive and read-only.
