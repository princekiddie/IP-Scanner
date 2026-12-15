# 📜 Changelog

## v1.2.0 — Dependency-free rewrite
Rewritten using only Python's built-in modules: no Scapy, no netifaces,
no installation and no administrator rights. Runs on Windows, Linux and macOS.
`ip_conflict_scanner.py` is replaced by `ip_scanner.py`.

### Scanning
- Ping sweep with 50 threads and a live loading bar
- Default range read from the real subnet mask (e.g. /22 routers)
- Input: single IP, range, third-octet range (`192.168.1-10`), `/16` (`192.168.*`),
  CIDR and hostnames; large scans ask for confirmation
- Devices that block ping are found through the ARP table ("Via: ARP")
- Public addresses need a permission confirmation (max 256);
  `scanme` shortcut for the Nmap test host

### Identification
- Ports 22, 53, 80, 443, 445, 3389 and SSH banners
- Exact OS only (no guessing): Windows build via SMB/NTLM, Linux via SSH banner,
  Apple model via mDNS, this device via /etc/os-release, router via routing table
- Hostnames via reverse DNS, NetBIOS (UDP 137) and mDNS (UDP 5353)

### Security
- Change alerts between scans: [MAC CHANGED], [NEW], [GONE], [MOVED]
- MAC conflict detection (one MAC on several IPs) and loop detection (DUP! replies)
- Route trace to the ISP with labelled hops

### Logging and output
- scan_results.csv: rolling log of the last 4 scans, reset every 24 hours,
  with a backup warning
- scan_report.txt: aligned device table plus change alerts
- Box tables that fit the terminal width, statistics summary, device cards

### Interface
- Pisces banner with princekiddie signature, boxed menu and prompts
- -h / --help opens README.md (created automatically if missing)
- Clean exit on Ctrl+C

## v1.0.0 — Initial Release
- Added ARP scanning
- Multi-threaded scanning
- OS Fingerprinting
- Logging system
- Conflict detection
