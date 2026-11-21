# Security Center data contract

`GET /security-center/summary` is an authenticated, read-only snapshot. It does
not enqueue analysis, create reports, run retention cleanup, or invoke Ollama.

The metrics use these definitions:

- `unknown_senders`: distinct participant identities in the account's visible
  Unknown chats, including empty conversations, excluding saved contacts.
- `threat_reports`: retained reports with a persisted final assessment of
  `Threat Detected`. Provisional model categories do not count as threats.
- `threat_messages`: distinct source message identities among those reports.
  Historical reports use the message ID in their immutable snapshot when the
  source analysis is gone. History without a source message identity falls back
  to its stable analysis ID, so duplicate reports for that analysis count once.
- `high_risk_messages`: the same distinct identity rule, restricted to final
  threat assessments with `High` or `Critical` risk.
- `reports`: all unexpired report records owned by the recipient. Saving a
  sender as a contact, clearing a chat, or deleting a chat does not erase report
  history. Explicit report deletion and the existing 30-day retention policy
  continue to apply. `/reports` uses this same retained history scope.

`recent_activity` contains at most five persisted report snapshots, ordered by
analysis date, analysis time, and stable report ID descending. Each entry has
`activity_id: "report:<report_id>"` and the actual `report_id`; it never chooses
a result by filename, approximate time, or the latest mutable job. Missing or
malformed snapshots remain unavailable. Processing `status` is independent of
`outcome`, so a complete threat report remains completed. Warning strings are
deduplicated across warnings, limitations, and processing errors.

An explicit message analysis refresh updates its existing analysis and retained
report in place, preserving their IDs. It does not recreate a report the user
has explicitly deleted. The activity feed follows the refreshed stored report;
a successful refresh need not increase the report total.

`active_jobs` contains at most twelve visible, incoming unknown-sender queued
or running jobs across the account, with running jobs first. It includes real
message/chat IDs and persisted stages. `active_job_count` counts all matching
jobs, even when the returned list is bounded. Running percentages count completed
stages; they do not measure token generation or time remaining. Queued jobs, capacity waits, and
jobs without trustworthy stage data have a null percentage. No terminal job appears active.

`trend_buckets` contains seven calendar dates in the application's IST timezone.
`reports` is the retained report count on each date; `threat_messages` (also
named `threats`) and `high_risk_messages` use the distinct identity rules above.
`unknown_senders` in a trend bucket means distinct senders with retained reports
that day, not an invented historical snapshot of the Unknown chat list.

`GET /health` separately reports `database`, `ollama_service_status`,
`model_status`, and the configured `model`. The Ollama check lists installed
models and requires the exact configured tag. `inference_status: "not_checked"`
explicitly means health polling has not tested inference.

`GET /settings/security` and partial `PATCH /settings/security` read and persist
account-owned booleans: `ai_protection_enabled`,
`unknown_sender_scanning_enabled`, and `security_notifications_enabled`.
Defaults preserve existing protection. Changes gate future automatic enqueue
and queued automatic jobs; running analyses can finish. An explicit user
refresh of an unknown-sender message remains available. Enabling protection
does not silently enqueue previously skipped messages. Notification preferences
control frontend security notifications and do not disable security report
storage. `saved_contact_analysis_enabled` and
`saved_contact_analysis_supported` always remain false. A request to enable
saved-contact analysis returns 422, and saved-contact eligibility is checked
again before sender content is inspected.

The settings migration creates an additive account settings table and a recent
report lookup index. It does not delete or recreate application data.
