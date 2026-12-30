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

## Contributors

- **Mashhood Ali** ([@MASHHOOD2019](https://github.com/MASHHOOD2019)) - author and maintainer.

## License

MIT. See [LICENSE](LICENSE).
