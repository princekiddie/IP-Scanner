# Advanced IP Scanner v1.2

Network scanner built with Python's built-in modules only (no Scapy, nothing to install).
Runs on Windows, Linux and macOS. No sudo/administrator rights needed.

## Run

    python ip_scanner.py          (Windows)
    python3 ip_scanner.py         (Linux / macOS)
    python3 ip_scanner.py -h      show this help
    python3 ip_scanner.py --help  show this help

## What to type at "Network to scan"

    (press Enter)               your whole network, read from your real subnet
                                mask (e.g. 192.168.4.0/24, or /22 on some routers)
    192.168.4.1                 one host
    192.168.4.1-50              range in the 4th octet (.1 to .50)
    192.168.4.250-192.168.5.3   range between two full IPs
    192.168.4                   all of 192.168.4.x (254 hosts)
    192.168.1-10                3rd-octet range: 192.168.1.x to 192.168.10.x
    10.0.0-3.1-50               ranges in both octets (.1-.50 in 10.0.0-3)
    192.168.*                   every 192.168.x.x, a whole /16 (65,024 hosts)
    192.168.0.0/22              CIDR notation
    scanme                      test scan of scanme.nmap.org (no permission prompt)
    scanme.nmap.org             a hostname (see 'Scanning outside your network')

Limits:
    up to 4,096 addresses     scans straight away
    4,097 to 65,536           asks "Continue? (y/N)" first, with a time estimate
    more than 65,536 (/16)    refused (e.g. 10.* or 10.0.0.0/8)

50 threads means 50 hosts are checked at the same time, not 50 in total.

## Scanning outside your network (hostnames and public IPs)

You can type a hostname, e.g. scanme.nmap.org. It is resolved to an IP
address (DNS lookup) and that host is scanned.

Any public (internet) address shows a Permission box and needs "y".
Public scans are limited to 256 addresses. Private ranges (10.x,
172.16-31.x, 192.168.x) are not limited this way.

    scanme.nmap.org    the Nmap project allows anyone to scan this one host
                       for practice (do not scan it repeatedly). Type
                       "scanme" for a test scan: no permission prompt
    your own servers   only with permission from whoever owns them

Outside your own network, MAC addresses show "Unknown": ARP only works
inside the local network, so routers do not pass MAC addresses on.

Scanning networks or hosts without permission can be illegal
(in the UK: Computer Misuse Act 1990).

## What it checks

    Reachability   ping (correct options for Windows or Linux)
    Ports          22 SSH, 53 DNS, 80 HTTP, 443 HTTPS, 445 SMB, 3389 RDP
    SSH banner     reads the OS name, e.g. Ubuntu, Debian, Raspbian
    MAC address    from the ARP table (arp -a or /proc/net/arp)
    Hostname       reverse DNS, then NetBIOS (Windows, UDP 137),
                   then mDNS (Apple/Linux/printers, UDP 5353)

## How the OS is found (no guessing)

Only an OS that the device itself reports is shown. Otherwise: Unknown.

    This device      read from your own system (e.g. Kali GNU/Linux Rolling)
    Windows          asked over SMB (port 445): exact build and PC name,
                     e.g. Windows 10 22H2 (build 10.0.19045)
    Linux            from the SSH banner (port 22), e.g. Ubuntu 22.04
    Apple            from mDNS device-info, e.g. macOS (MacBookPro18,3)
    Router (gateway) the default gateway in your routing table
    Unknown          the device announced nothing (common for phones)

## Security checks between scans

Each scan is compared with the previous scan in scan_results.csv
(only addresses inside the current scan's range are compared):

    [MAC CHANGED]  same IP, different MAC address. Can mean an IP conflict,
                   ARP spoofing (someone pretending to be that device, often
                   the router) or a replaced device. Investigate first.
    [NEW]          a device that was not there last scan (e.g. a rogue device)
    [GONE]         a device that stopped responding
    [MOVED]        same MAC, new IP (normal when DHCP gives a new address)

Alerts are shown after each scan and saved in scan_report.txt.

## Devices that block ping

Some devices (often Windows PCs, smart TVs) have a firewall that ignores
ping. The ping still makes your computer ask for their MAC address (ARP),
so after the sweep the scanner reads the ARP table and checks any device
in the scan range that did not answer ping. These show "ARP" in the Via
column and "UP (ARP only)" in the CSV. ARP only works inside your own
network, so this cannot find silent devices outside it.

## Menu

    1. Security alerts     changes since last scan, MAC conflicts, loops
    2. Check a specific IP  a card with everything known about one device
    3. Show statistics     the full device table and a summary
    4. Trace route to ISP
    5. Exit

## Trace route to ISP (option 4)

Sends pings with TTL 1, 2, 3 ... so each router on the way replies.
Stops at the first public address (your ISP).

    Your router / LAN    first hop, your own router
    Private network      private address after your router: either your own
                         second router (double NAT) or your ISP's private network
    ISP network (CGNAT)  100.64.0.0/10, shared ISP address space
    ISP / Internet       public address, your ISP or beyond
    *                    router did not reply (common with ISPs)

## Output files

    scan_results.csv     the scan log: the last 4 scans, each starting with a
                         heading line, e.g. Scan #6,2026-12-15 15:06:00,6 device(s) UP
                         (open in Excel or Google Sheets)
    scan_report.txt      the latest scan as a table with aligned columns
                         (overwritten each scan)

Loop column: "No" = normal. "YES" = duplicate ping replies, which can mean
a network loop or two devices using the same IP.

## Scan log rotation (scan_results.csv)

The scan log is a rolling log (also called a circular buffer or ring buffer):

    Retention window   the log keeps only the last 4 scans (MAX_SCANS = 4)
    FIFO rotation      first in, first out: when a 5th scan is saved, the
                       oldest scan is overwritten (Scan #1 is replaced)
    Sequence number    scan numbers keep counting: Scan #5, #6, #7, #8 ...
                       so the log always shows Scan #N-3 to Scan #N
    Log cycle          the cycle starts with the first scan and lasts
                       24 hours (CYCLE_HOURS = 24). Its start time is the
                       "Cycle started" line at the top of the file
    Cycle reset        the first scan after 24 hours clears the log and
                       numbering restarts at Scan #1 (a new cycle)

Example after 6 scans in one cycle:

    Cycle started,2026-12-15 09:00:00
    Scan #3 ...    Scan #4 ...    Scan #5 ...    Scan #6 ...

To keep more scans or a longer cycle, change MAX_SCANS or CYCLE_HOURS
at the top of the script.

## Daily backup (important)

When a new 24-hour cycle begins, the scan log is cleared (data is
overwritten, not archived). The scanner shows a Warning box and waits for
Enter before continuing; press Ctrl+C to stop and back up first.

Back up the log EVERY DAY before the first scan of the second day:

    Linux / macOS:
        cp scan_results.csv backup/scan_results_$(date +%F).csv
    Windows (PowerShell):
        Copy-Item scan_results.csv "backup\scan_results_$(Get-Date -Format yyyy-MM-dd).csv"

Tips:
    - keep backups in a separate folder (backup/) or on another drive
    - name each backup with the date (ISO 8601, e.g. 2026-12-15)
    - for audits or incident response, keep backups for as long as your
      organisation's log retention policy requires

## Notes

- Your own machine shows MAC "Unknown": a computer is never in its own ARP table.
- Devices with a firewall that blocks ping (common on Windows) may not appear.
- Phones often use a private (random) MAC: the second character is 2, 6, A or E.
- Run it in a terminal (not the VS Code Debug Console) to see the colours.

## Legal

Only scan networks you own or have permission to scan.
ISP routers are shown by the route trace but never scanned.
