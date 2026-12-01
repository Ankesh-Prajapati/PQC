# pqc_scan.sh

A Bash scanner for Post-Quantum Cryptography (PQC) readiness assessments. Give it a list of IPs, hostnames, CIDRs or URLs. For each open port it collects the cryptography in use (TLS, SSH, RDP, SMB, VNC, IKE/IPsec and common UDP services), saves everything to plain text evidence files, and flags what is weak today and what is quantum-vulnerable.

Version 2.4.3. Tested on Kali Linux.

## What it checks

For every target it records:

* Open TCP ports, service versions and OS (nmap), plus nmap's crypto scripts.
* TLS: protocol versions (SSLv2/SSLv3/TLS 1.0 to 1.3), cipher suites, key exchange groups, and whether a hybrid ML-KEM group (for example X25519MLKEM768) is accepted.
* Certificates: key type and size, signature algorithm, expiry, issuer, SAN, self-signed status. Raw certificates are saved as PEM files.
* SSH: key exchange algorithms (including mlkem768x25519 and sntrup761x25519), host keys, ciphers and MACs. The server's KEXINIT is read directly, so it works even when nmap cannot fingerprint the service.
* RDP security layer, SMB dialects and signing, VNC security types.
* IKE/IPsec proposals on UDP 500, and common UDP services (SNMP, OpenVPN, NTP, RADIUS and others).
* HTTP security headers (HSTS, redirects) on web ports.

Each finding is tagged:

* `[High]` / `[Medium]` / `[Low]` for weaknesses that matter today (deprecated protocols, weak ciphers, SHA-1 certificates, cleartext services, SNMPv1/v2c, and so on).
* `[PQC]` for quantum-vulnerable cryptography (classical RSA, ECDHE, ECDSA, EdDSA or Diffie-Hellman key exchange, and certificates that a future quantum computer could break).

Each service is given a class:

* `A` quantum-vulnerable: classical key exchange only. Safe today, migrate before large quantum computers arrive.
* `B` weak today: a deprecated protocol, weak cipher or key, SHA-1, an expired or self-signed certificate, or cleartext.
* `C` symmetric and strong (AES, ChaCha20, SHA-2).
* `D` post-quantum: an ML-KEM key exchange is in use and no quantum-vulnerable keys were seen.
* `U` unknown or not observable from the network. Confirm with the owner.

## Requirements

Install on Kali with:

```
sudo apt update
sudo apt install -y nmap openssl ssh-audit ike-scan curl
```

Needed:

* `nmap` (7.9+)
* `openssl` 3.5 or newer for ML-KEM tests. Kali ships 3.5+. Point the script at a specific build with `OPENSSL_BIN` if needed.
* `ssh-keyscan` and `ssh-keygen` (from openssh-client)
* `curl`

Optional but recommended:

* `ssh-audit` for extra SSH detail
* `ike-scan` for IKE/IPsec (UDP 500)
* `testssl.sh` for deep TLS detail (enabled with `-t`)

Run as root (`sudo`) for SYN scans, OS detection and UDP. Without root it falls back to a TCP connect scan and skips UDP and OS detection.

## Quick start

Put your targets in a file, one per line:

```
192.168.1.10
192.168.1.0/24
server.example.com
https://portal.example.com/login
```

Then run:

```
sudo bash pqc_scan.sh -i targets.txt
```

This scans all 65535 TCP ports plus common UDP services, and writes a folder per target.

## Input list formats

One entry per line. Blank lines and lines starting with `#` are ignored. Supported:

* IP address: `192.168.1.10`
* IP with port: `192.168.1.10:8443`
* CIDR range: `192.168.1.0/24` (live hosts are discovered first, then scanned)
* Hostname: `server.example.com` (resolved to its IP)
* URL: `https://portal.example.com/login` (scans that web service, its certificate and headers)

Pass `-i` more than once to scan several lists in one run. Each list gets its own folder, named after the list file.

## Options

```
-i FILE   target list (repeat -i for several lists)
-o DIR    base folder for output (default: current folder)
-p SPEC   nmap TCP port spec, for example 22,443 or 1-1024 (default: all 65535 ports)
-F        fast: scan about 48 common service ports (web, mail, directory, DB, mgmt, RDP, VNC)
-A        for URL entries, also scan all services of that host (default: the URL port plus 80)
-j N      hosts scanned in parallel (default 4)
-t        also run testssl.sh on every TLS port (slower, very detailed)
-n        skip all UDP scanning
-R        skip the reachability pre-check (scan every host, even one that looks down)
-T SEC    timeout per handshake in seconds (default 8)
-h        help
```

### Common runs

Full assessment of a whitelisted scope:

```
sudo bash pqc_scan.sh -i serverip.txt -i switchip.txt -i applications.txt
```

Fast pass of common service ports only:

```
sudo bash pqc_scan.sh -F -i targets.txt
```

Targeted ports with deep TLS detail:

```
sudo bash pqc_scan.sh -p 443,8443,3389 -t -i targets.txt
```

## Output

For each list, a folder named after the list file holds:

```
<list>/
  00_LIST_SUMMARY.txt       readable summary of every target, plus a run report
  summary.csv               one row per open port, 18 cryptography columns
  scan.log                  timestamped log
  MANIFEST_SHA256.txt       SHA-256 of every file, for evidence integrity
  unreachable.txt           hosts that were down or unreachable (ready to re-run)
  not_resolved.txt          names that did not resolve (ready to re-run)
  <target>/                 one folder per IP, hostname or URL
```

Inside each target folder:

```
00_SUMMARY.txt                  readable summary and findings for this host
01_ports_services_nmap.txt      open ports, service versions, OS, nmap crypto scripts
10_tls_<port>.txt               TLS: handshake, versions, cipher suites, ML-KEM / PQC key exchange
11_certificates_<port>.txt      certificate chain decoded
12_http_<port>.txt              HTTP(S) headers: redirects, HSTS
13_tls_wrapped_<port>_<svc>.txt TLS inside another protocol (RDP, MSSQL) as seen by nmap
14_testssl_<port>.txt           testssl.sh output (only with -t)
20_ssh_<port>.txt               SSH key exchange, host keys, ciphers, MACs
30_rdp_<port>.txt               RDP security layer
31_smb_<port>.txt               SMB dialects and signing
32_vnc_<port>.txt               VNC security types
40_other_<port>_<svc>.txt       cleartext, not observable, or unknown services
50_ike_udp500.txt               IKE / IPsec VPN proposals (root only)
51_udp_services.txt             UDP services: SNMP, IKE/IPsec, OpenVPN, NTP, RADIUS (root only)
certs/                          raw certificates as PEM files
```

The `summary.csv` columns are: Target, IP, Hostname(s), Port, Service, Product/Version, Encryption, Protocols, PQC Key Exchange, Key Exchange Groups/KEX, Ciphers, MACs, Certificate/Host Keys, Class, High/Medium count, PQC issues, Weaknesses, Evidence file.

## Reading the results

Start with `<list>/00_LIST_SUMMARY.txt`. It ends with a RUN REPORT that accounts for every target:

```
RUN REPORT - every target accounted for:
  Targets in list          : 50
  Reachable & scanned      : 46
  Reachable, no open ports : 1
  Unreachable / host down  : 2   -> unreachable.txt
  Name not resolved        : 1   -> not_resolved.txt
  Accounted for            : 50 of 50
```

If "Accounted for" does not match the total, something was missed. Hosts in `unreachable.txt` can be re-run later.

Then open a target's `00_SUMMARY.txt` for its per-port findings, and the numbered files for the raw evidence behind each one.

## Speed and firewalls

The TCP scan runs in two phases: a fast sweep to find open ports, then service and crypto enumeration on the open ports only.

Timing is adaptive by default. nmap backs off when it sees packet loss, which is the safe choice on a fragile or IPS-protected path.

Scanning all 65535 ports is the default and is the right choice once your scanner IP is whitelisted. If the IP is not whitelisted, an IPS can throttle a wide scan and make it crawl, or even block the host while the scan runs. In that case:

* Use `-F` or a small `-p` list to send far fewer packets.
* Go gentle with the environment variables below.
* A filtered port will not show whatever the range. Filtered means the firewall or path blocks it, not that the scan range was too small. Widening the ports does not help.

## Environment variables

```
OPENSSL_BIN     path to an openssl 3.5+ build (default: openssl on PATH)
NMAP_TIMING     nmap timing template, for example -T2 to go gentle (default -T4)
MAXRATE         cap packets per second (gentle)
MINRATE         force a minimum packet rate (faster on robust networks, can overwhelm an IPS)
SWEEP_RETRIES   retries in the discovery sweep (default 2)
HOST_TIMEOUT    per-host scan cap (default 60m for all-ports, 20m otherwise)
PROGRESS_EVERY  seconds between progress-bar updates (default 10)
REACH_T1 REACH_T2  reachability probe timeouts
REACH_R1 REACH_R2  reachability probe retries
UDP_PORTS       UDP ports to scan (default: a curated service list)
```

Gentle run for a fragile or IPS-protected path:

```
NMAP_TIMING=-T2 MAXRATE=100 sudo -E bash pqc_scan.sh -R -j 1 -p 22,443,3389,1433,3306,5432 -i hosts.txt
```

## Scope and limitations

* It reports what the network shows. Cryptography at rest, inside databases, in HSMs, in application code and in internal libraries is not visible to a network scan and has to come from the system owners.
* A hybrid ML-KEM key exchange reported as "YES" means the service accepted that group during the scan. A certificate or SSH host key can still be classical even when the key exchange is post-quantum.
* OS detection can report "not determined" on a host that filters most ports.
* IPv6 targets are not supported.
* Full UDP (all 65535 ports) is not scanned. It is slow and unreliable, so only a curated list of service ports is checked.

## Authorized use only

This tool scans systems for cryptographic weaknesses. Run it only against systems you own or have written permission to test. The scan reads handshakes, banners and certificates. It does not attempt logins, exploitation or brute force. You are responsible for staying within your authorized scope.

## License

MIT. See LICENSE.
