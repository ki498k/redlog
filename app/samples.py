SAMPLE_AUTH_LOG = """\
Jun 14 21:10:01 redlog sshd[2147]: Failed password for invalid user admin from 203.0.113.45 port 51101 ssh2
Jun 14 21:10:02 redlog sshd[2148]: Failed password for root from 203.0.113.45 port 51102 ssh2
Jun 14 21:10:03 redlog sshd[2149]: Failed password for deploy from 203.0.113.45 port 51103 ssh2
Jun 14 21:10:04 redlog sshd[2150]: Invalid user oracle from 203.0.113.45 port 51104
Jun 14 21:10:05 redlog sshd[2151]: Failed password for ubuntu from 203.0.113.45 port 51105 ssh2
Jun 14 21:10:06 redlog sshd[2152]: Failed password for root from 203.0.113.45 port 51106 ssh2
Jun 14 21:11:10 redlog sshd[2190]: Accepted password for operator from 198.51.100.27 port 51210 ssh2"""

SAMPLE_NGINX_LOG = '''\
203.0.113.45 - - [14/Jun/2026:21:10:08 +0000] "GET /.env HTTP/1.1" 403 287 "-" "sqlmap/1.8.2"
203.0.113.45 - - [14/Jun/2026:21:10:09 +0000] "GET /wp-admin HTTP/1.1" 401 172 "-" "nikto/2.5.0"
203.0.113.45 - - [14/Jun/2026:21:10:10 +0000] "GET /phpmyadmin HTTP/1.1" 403 172 "-" "Mozilla/5.0 hydra"
203.0.113.45 - - [14/Jun/2026:21:10:11 +0000] "POST /login HTTP/1.1" 401 91 "-" "python-requests/2.31.0"
203.0.113.45 - - [14/Jun/2026:21:10:12 +0000] "GET /admin HTTP/1.1" 403 172 "-" "sqlmap/1.8.2"
198.51.100.27 - operator [14/Jun/2026:21:11:12 +0000] "GET / HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'''

SAMPLE_FIREWALL_LOG = """\
Jun 14 21:10:00 redlog kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=203.0.113.45 DST=192.0.2.10 LEN=60 PROTO=TCP SPT=51100 DPT=22
Jun 14 21:10:07 redlog kernel: [UFW DROP] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=203.0.113.45 DST=192.0.2.10 LEN=60 PROTO=TCP SPT=51107 DPT=22
Jun 14 21:10:13 redlog iptables: DROP IN=eth0 SRC=203.0.113.45 DST=192.0.2.10 PROTO=TCP SPT=51108 DPT=443"""

SAMPLE_MIXED_LOG = "\n".join(
    (SAMPLE_AUTH_LOG, SAMPLE_NGINX_LOG, SAMPLE_FIREWALL_LOG)
)
