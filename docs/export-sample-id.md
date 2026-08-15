# Laporan Analisis RedLog

- **Waktu Dibuat:** 2026-12-26T21:42:42.111322
- **Total Baris:** 16
- **Event Terparsing:** 16
- **Baris Dilewati:** 0

## Distribusi Sumber

| Source IP | Jumlah |
|---|---:|
| auth | 7 |
| nginx | 6 |
| firewall | 3 |

## Jumlah Severity

| Severity | Jumlah |
|---|---:|
| HIGH | 3 |
| MEDIUM | 1 |
| LOW | 0 |

## Temuan

| Severity | ID Rule | Source IP | Jumlah | Ringkasan |
|---|---|---|---:|---|
| HIGH | IP-001 | 203.0.113.45 | 14 | 203.0.113.45 muncul di 3 sumber log dan melakukan probing pada sensitive path. |
| HIGH | BF-001 | 203.0.113.45 | 11 | 11 authentication failure atau response 401/403 dari 203.0.113.45 terjadi dalam 60 detik. |
| HIGH | UA-001 | 203.0.113.45 | 5 | 203.0.113.45 menghasilkan 5 request Nginx dengan user-agent mencurigakan: Mozilla/5.0 hydra, nikto/2.5.0, python-requests/2.31.0, sqlmap/1.8.2. |
| MEDIUM | IP-001 | 198.51.100.27 | 2 | 198.51.100.27 muncul di 2 sumber log. |

## IP Teratas

| Source IP | Jumlah |
|---|---:|
| 203.0.113.45 | 14 |
| 198.51.100.27 | 2 |

## Timeline

| Waktu | Jumlah |
|---|---:|
| 2026-06-14T21:10:00 | 14 |
| 2026-06-14T21:11:00 | 2 |
