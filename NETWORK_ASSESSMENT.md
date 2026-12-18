# Deep Network Assessment & CVE Intelligence Guide (`v2.1.0`)

## Port Enumeration & Risk Levels

- **Mode 1 (`default_ports` / `all_ports`)**: Supports Profile A (`--top-ports 1000`) and Profile B (`-p-`), automatic `-sS` SYN scan when raw sockets (`CAP_NET_RAW` / Admin+Npcap) are available or `-sT` connect fallback, plus conservative UDP top-port assessment (`DNS`, `DHCP`, `TFTP`, `NTP`, `NetBIOS`, `SNMP`, `IPsec`, `SSDP`, `mDNS`).
- **Mode 2 (`IP|port1,port2`) & Nmap/Nessus Import (`POST /api/scans/import/{preview,launch}`)**: Skips redundant full port scans and proceeds directly to `-sV -sC` service verification, CVE correlation, protocol checks, and all-port HTTP/HTTPS probing; supports importing Nmap (`-oN`, `-oX`, `-oG`) and Nessus (`.csv`, `.nessus`) files with scope filtering and follow-up scanning.
- **Specific CVE Testing (`specific_cve`)**: Accepts verified `CVE-YYYY-NNNN` identifiers to run targeted non-DoS `nuclei -id` checks alongside Mode 1, Mode 2, Deep Network Audit, and Import Follow-Up.
- **Telnet Exposure Reporting (`CWE-319`)**: Every reachable TCP Telnet listener (including silent/bannerless ports) produces a verifiable exposure finding.
- **Risk Scaling (`LOW` / `MEDIUM` / `HIGH`)**:
  - `LOW`: `-T2`, max `10 pps`, `default and safe and not (brute or exploit or dos or intrusive)` NSE scripts, passive banner audit.
  - `MEDIUM`: `-T3`, max `25 pps`, `default,safe,vuln and not (dos or exploit or brute or intrusive)`, active non-destructive config audits.
  - `HIGH`: Explicitly confirmed (`approve_high_risk_intrusive=true`), `default,discovery,safe,version,vuln and not (dos or exploit or brute)`, deep protocol checks.

## 30+ Supported Service Categories

Non-standard port detection via Nmap service names (never assuming port number alone) covers:
- **Microsoft / AD**: `SMB` (signing, anonymous share listing via `smbclient`), `NetBIOS` (`NBNS 137/udp`), `RPC` (`rpcinfo`), `LDAP`/`LDAPS` (anonymous bind & `namingContexts` via `ldapsearch`), `Kerberos` (`AS-REQ` TCP 88), `RDP` (`X.224` NLA check), `WinRM` (`5985/5986`).
- **Linux / Infra**: `SSH`/`SFTP` (`ssh-audit` KEX/ciphers), `FTP`/`FTPS` (`USER anonymous`, `AUTH TLS`, bounce posture), `Telnet`, `VNC` (`RFB SecurityType`), `NFS` (`showmount -e`), `TFTP` (`69/udp`), `SNMP` (explicit user-supplied strings only — zero guessing), `DHCP` / `IKE/IPsec` (`500/udp`), `DNS` (`AXFR` + open recursion `dns-recursion`).
- **Databases**: `MySQL`/`MariaDB`, `PostgreSQL` (`trust` auth probe), `MSSQL`, `Oracle TNS` (`1521`), `MongoDB` (`isMaster`), `Redis` (`PING`/`INFO` unauth), `Elasticsearch` (`9200`), `Memcached` (`stats` / `11211`).
- **Messaging & Container APIs**: `SMTP` (`STARTTLS`/`VRFY`), `POP3`/`IMAP`, `MQTT` (`CONNACK`), `AMQP`, `SIP` (`OPTIONS`), `Docker HTTP API` (`2375`), `Kubernetes API` (`6443`/`10250`).

## CVE Version Intelligence (`VersionIntelService`)

Extracts normalized `(vendor, product, version, cpe)` tuples from Nmap XML `<cpe>`/banners and HTTP `Server` headers, applies distributor backport detection (`Ubuntu`, `Debian`, `el8/el9`, `Alpine`) to prevent false certainty, assigns calibrated confidence (`confirmed`, `likely_affected`, `potentially_affected`, `not_enough_information`), and caches results in `cve_intel_cache` for offline reuse.
