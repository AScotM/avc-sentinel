# AVC Sentinel

Read-only SELinux audit intelligence for Fedora and RHEL-compatible Linux systems. Standard-library Go CLI targeting Go 1.27.

## Build

Install Go and the distribution's `audit` and `libselinux-utils` packages. Audit records must be accessible to the invoking user.

```bash
go build -o avc-sentinel .
sudo ./avc-sentinel
```

## Usage

```bash
sudo ./avc-sentinel --since yesterday
sudo ./avc-sentinel --process httpd --permission read
sudo ./avc-sentinel --source httpd_t --target default_t
sudo ./avc-sentinel --mode permissive
sudo ./avc-sentinel --watch --interval 5s
sudo ./avc-sentinel --json > report.json
sudo ./avc-sentinel --csv > alerts.csv
./avc-sentinel --input testdata/audit.log --no-color
go test ./...
```

Run `--help` for all options. Live acquisition invokes `ausearch -m AVC,USER_AVC,SELINUX_ERR,USER_SELINUX_ERR -ts today --raw` without a shell. Offline input accepts raw audit records and ignores the time-window options. Watch mode reruns the query and displays a fresh cumulative report, not a streaming tail.

## Interpretation

Records are grouped by audit timestamp, serial and node when available. Event counts represent unique matching events; denial counts represent individual denied AVC records. Permission totals can exceed denial counts because one record may contain multiple permissions. Paths from associated PATH records are candidates, not proof of the denied object. Current host enforcement mode is distinct from historical per-record mode. Missing permissive fields remain unknown. No matches does not prove that no denials occurred: audit coverage, rotation and policy dontaudit rules can affect visibility.

The tool does not modify SELinux policy, labels, booleans or audit configuration. Reports may contain sensitive paths, process names and raw audit data; review before sharing. CSV is intended for data processing; import fields as text in spreadsheet applications.

## License

GPL-3.0-or-later.
