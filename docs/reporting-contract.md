# SenderStack reporting contract

This document is the source of truth for how collected evidence becomes a
user-facing claim. It applies to the browser interface, API responses, saved
history, JSON exports, and CSV exports.

## Required states

Every source or scan stage must resolve to one of these states:

| State | Meaning | Allowed user-facing claim |
| --- | --- | --- |
| `complete` with findings | The source ran and returned evidence | Describe the evidence with its strength, source, and checked date |
| `complete` without findings | The source ran successfully and returned no qualifying evidence | “No signal detected in the checked evidence” |
| `partial` | Some bounded work completed, but coverage was incomplete | Describe returned evidence and state what was not covered |
| `unavailable` | The source was attempted but failed, rejected, or timed out | “Source unavailable”; never “not found” |
| `not-configured` | An optional integration was intentionally not run | “Not checked”; never “not found” |

For website collection, a direct CAPTCHA/browser challenge is `unavailable`
until a rendered fallback succeeds. `recovered` means exactly one rendered page
was inspected; it is not complete-site coverage. A missing Spider secret,
authentication principal, or quota is shown as not inspected, and zero
website-signal counts cannot be presented as confirmed absence.

Source and collection warnings are separate from configuration, posture, and
safety findings. A source outage must not lower a domain security grade or
create a false absence/removal.

A client transport failure is not proof that a scan failed. The browser must
use the latest successful stage response as authoritative and reconcile the
saved scan state after an interrupted request before presenting a terminal
failure. A completed saved result must be displayed even when its final response
was interrupted.

## Evidence requirements

Each reportable finding should retain:

- the entity or setting observed;
- plain-language meaning and why it matters;
- state, confidence, and severity where applicable;
- source, query, record type, matched fingerprint, and raw value;
- first-seen, last-seen, observed-at, and checked-at dates when available; and
- the before/after values for a saved change.

Indicative correlations, path probes, shared analytics identifiers, shared
hosting, archive observations, and CVE keyword matches must be labeled as
leads. They are not proof of ownership, current exposure, or vulnerability.

## Change reporting

A removal is reported only when the current scan successfully covered the
source that previously produced the item. If that source failed or was not run,
the change state is `comparison_withheld`.

Saved domain reports include the current scan comparison and the accumulated
dated change timeline. Historical-only observations remain distinct from
currently confirmed observations.

## Report completeness

The interface leads with a small evidence-backed executive summary, then groups
details by user task. Dense raw evidence stays collapsed, with one disclosure
open at a time where practical. Exports preserve the complete result even when
the browser renders a bounded preview.

The report must expose:

- configuration findings and source/collection warnings separately;
- DNS question and answer coverage;
- GHunt lookup status and any GHunt surface warnings;
- the checked date and available first/last-seen dates;
- the full underlying security posture findings;
- complete mail-security fields and raw positive DNS answers;
- saved change history; and
- complete JSON and flattened CSV exports.

## Privacy

Domain scans use public DNS and bounded public HTTPS requests. A blocked-page
Spider fallback receives a public URL and returns one rendered response;
SenderStack stores normalized evidence only and discards raw traffic, cookies,
credentials, header values, and literal payload values. Email lookup uses
only the user-authenticated local GHunt bridge. The Google session and derived
credentials remain on the user&apos;s device; SenderStack stores only normalized
public Google evidence and check dates. A bridge failure is reported as a
failure, never as a clean empty result.
