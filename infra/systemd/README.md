# Prepared systemd units (NOT enabled)

`droidtrace-backup.service` + `droidtrace-backup.timer` are **prepared,
not enabled** artifacts: they describe a daily scheduled backup of every
case whose newest bundle is older than 24 hours. Enabling them is an
explicit deployment decision (the retention and RPO choices belong to the
operator, not to this repository).

What must be verified before enabling:

1. The ExecStart paths point at THIS deployment's Compose project (rename
   `droidtrace-*` project / copy paths as needed).
2. `/app/backup_run.py` exists inside the API image, or the unit is reworked
   to the image-agnostic form documented in its comments:
   `docker exec -i <api-container> python - < /opt/droidtrace/scripts/backup_run.py`.
3. `journalctl -u droidtrace-backup.service` shows the drill's JSON verdicts
   PASS for a manual `systemctl start droidtrace-backup.service`.
4. A periodic **restore drill** (`scripts/backup_drill.py`) is still run by
   a human at a documented cadence: a backup nobody has restored is not a
   backup, only a hope.

These units were written against Docker Compose v2 and unit-tested only by
inspection; they are not part of any automated test run.
