### Changed

- `hermes-migrate-parity --waive-runtime-churn` also covers, at `post-cutover` only, what a running gateway rewrites: live state files, `cron/output` growth and rotation, scheduler-owned cron fields (needs `stable_payload_sha256` from the current `hermes-migrate-baseline` on both hosts) and credential `request_count` growth.
