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
- source-by-source email lookup coverage;
- the checked date and available first/last-seen dates;
- the full underlying security posture findings;
- complete mail-security fields and raw positive DNS answers;
- saved change history; and
- complete JSON and flattened CSV exports.

## Privacy

Domain scans use public DNS and bounded public HTTPS requests. Email exposure
lookups send the complete address to HIBP and configured exact-address sources
shown before the lookup starts. Gravatar receives only the MD5 hash computed
locally. SenderStack does not send an email or authenticate to the target
account. Optional sources that are disabled are reported as `not-configured`.
