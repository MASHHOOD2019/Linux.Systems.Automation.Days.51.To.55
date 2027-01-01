# Linux Systems Automation - Days 51 to 55

Linux systems automation for plant and server reliability: safe deploys, verified backups, disk and log guardians.

## Day 52: Disk Pressure Guardian (Bash)

[`day-52-disk-pressure-guardian/`](day-52-disk-pressure-guardian/) - the
classic plant-server outage is not the application dying, it is the disk
filling with logs nobody bounded, or inodes exhausting on millions of
small files while `df -h` still looks comfortable.

Research basis: production Linux guidance pairs logrotate/journald size
caps with dual-metric alerting on bytes and inodes, dry-run verification
before rotation changes, and never deleting a log a daemon holds open
(the space is not freed and the evidence is gone). Sources:
https://tfx.us/blog/linux-disk-logrotate-inode-monitoring-best-practices/
and https://linuxmanaged.com/en/blog/logrotate-log-journald-full-disk-raid

Design: dry-run unless `--apply` is explicit; only rotated logs
(`*.log.*` by default) are candidates, the active log is never touched;
directories must be absolute, real and never `/`; symlinked files and
directories are refused, never followed; the newest `--keep-min`
candidates per directory always survive so recent evidence is kept; an
flock turns concurrent cron runs away; an optional filesystem-usage
threshold keeps retention generous in normal times and prunes only
under real pressure. Every run reports candidates, bytes and inodes
freed in machine-readable form. Exit codes separate usage errors (2),
refused unsafe targets (3) and lock contention (4).

Tests: 14/14 shell tests pass in a temp directory.

```bash
cd day-52-disk-pressure-guardian
./test_guardian.sh
./guardian.sh --dir /var/log/myapp --max-age-days 14 --keep-min 3 --threshold-pct 85
```

![Day 52 actual test output](docs/screenshots/day-52-output.svg)

## Day 54: TLS Certificate Expiry Watchdog (Bash)

[`day-54-cert-expiry-watchdog/`](day-54-cert-expiry-watchdog/) - Internal services such as plant dashboards, historian web UIs and MQTT-over-TLS brokers keep running when a certificate expires, clients simply stop connecting, so the failure is silent until someone notices. This watchdog scans PEM certificate files with openssl, classifies each one by days left, and returns a monitoring-friendly exit code so cron or a systemd timer can alert weeks before the outage instead of after it.

Research basis: Staged alerting at 30, 14, 7 and 1 days before expiry is the commonly recommended schedule, because automated renewal normally happens around 30 days out, so a certificate still inside 30 days means the renewal job itself needs checking, while 7 days leaves time to renew by hand before a weekend. Let's Encrypt certificates last 90 days and certbot renews at 30 days or fewer remaining, which makes the 30/7 defaults here a direct fit for ACME-managed services and a sensible starting point for manual commercial renewals that need purchase and validation time. The fields that drive alerting are notAfter, the SAN list and the issuer chain, and the SAN list matters because a wildcard certificate can cover subdomains while not covering the bare name. Self-signed and internal certificates are the ones most often forgotten, since no public CA or transparency log reminds anyone they exist. Sources: https://zuzia.app/learn/notifications-monitoring-ssl/ and https://certfleet.net/blog/how-to-monitor-ssl-certificate-expiration/

Design: The script deliberately avoids `set -e` (it uses `set -u` and `pipefail` with explicit checks) so one corrupt certificate is reported as UNREADABLE and never aborts the scan of the rest, because a watchdog that dies on the first bad file hides every other expiry. Statuses are OK, WARN, CRITICAL, EXPIRED, NOT_YET_VALID and UNREADABLE, mapped to exit codes 0, 1, 2 and 3 with error taking precedence, so an unparseable file can never masquerade as healthy. Thresholds are configurable but validated (warn must exceed critical), days-left uses floor division so a certificate expired an hour ago reports -1 rather than 0, and CN/SAN extraction is best-effort so a certificate without those fields still gets an expiry verdict. A flock single-instance guard makes overlapping cron runs fail fast instead of interleaving, and the optional state file is written to a temp file in the same directory and renamed into place so readers never see a partial snapshot. Output is human, TSV or JSON, with the summary kept off stdout for the machine-readable formats. A `--now-epoch` option evaluates expiry as of any date, which serves both deterministic tests and "what breaks by the shutdown date?" checks.

Tests: 33/33 assertions passing against real openssl-generated certificates: healthy, WARN and CRITICAL bands, EXPIRED and NOT_YET_VALID via time injection (OpenSSL 3.0 cannot backdate certificates), unreadable and missing files, scan continuing past a bad file, directory scan counts, empty directory, invalid thresholds, custom thresholds, JSON and TSV shape, CN/SAN extraction, atomic state file with no temp leftovers, and the flock guard rejecting a second concurrent run.

```bash
cd day-54-cert-expiry-watchdog
./cert_watchdog.sh --dir /etc/ssl/certs --state-file /var/lib/cert-watchdog/state.tsv
./cert_watchdog.sh --warn-days 45 --critical-days 14 --format json /etc/ssl/private/dashboard.pem
bash test_cert_watchdog.sh
```

![Day 54 actual test output](docs/screenshots/day-54-output.svg)

## Contributors

- **Mashhood Ali** ([@MASHHOOD2019](https://github.com/MASHHOOD2019)) - author and maintainer.

## License

MIT. See [LICENSE](LICENSE).
