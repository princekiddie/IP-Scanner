"""
Advanced IP Scanner v1.2  -  by princekiddie
https://github.com/princekiddie/IP-Scanner

Built-in Python modules only (no Scapy, nothing to install).
Runs on Windows, Linux and macOS without administrator rights.

Finds devices (ping + ARP), open ports, SSH banners, exact OS and hostnames,
IP/MAC conflicts, network loops and changes since the last scan, traces the
route to the ISP, and logs every scan to CSV.

Usage:  python3 ip_scanner.py        (python ip_scanner.py on Windows)
Help:   python3 ip_scanner.py -h     (opens README.md)
"""

import os
import socket
import subprocess
import csv
import ipaddress
import shutil
import platform
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

PORTS = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 3389: "RDP"}
MAX_ADDRESSES = 65536          # hard limit: one /16 (e.g. 192.168.*)
CONFIRM_ABOVE = 4096           # ask before scanning more than this
MAX_PUBLIC = 256               # most public (internet) addresses allowed in one scan
TEST_HOST = "scanme.nmap.org"   # the Nmap project lets anyone scan this one host
FIELDS = ["ip", "status", "mac", "hostname", "os", "open_ports", "loop"]


BLUE = "\033[94m"
CYAN = "\033[96m"
GREEN = "\033[92m"
BOLD = "\033[1m"
RESET = "\033[0m"

BANNER = [
    ("                .  o  .  o  .  o  .", BLUE),
    ("          o                             o", BLUE),
    ("      .       ~  ~  ~   ><((((º>            .", CYAN),
    ("    o      ~                           ~      o", BLUE),
    ("   .    ~                                 ~    .", BLUE),
    ("   o   ~          A D V A N C E D          ~   o", GREEN),
    ("   .   ~        I P   S C A N N E R        ~   .", GREEN),
    ("   o    ~                                 ~    o", BLUE),
    ("    .      ~                           ~      .", BLUE),
    ("      o            <º))))><   ~  ~  ~       o", CYAN),
    ("          .                             .", BLUE),
    ("                o  .  o  .  o  .  o", BLUE),
]


DEPTH = [25, 26, 32, 38, 44, 45, 51, 87, 123, 159, 195]   # deep blue -> glowing aqua


def gradient(text):
    """Deep blue at the edges, bright aqua in the middle: a depth effect."""
    out = ""
    middle = (len(text) - 1) / 2
    for i, ch in enumerate(text):
        closeness = 1 - abs(i - middle) / max(middle, 1)
        shade = DEPTH[round(closeness * (len(DEPTH) - 1))]
        out += f"\033[1;38;5;{shade}m{ch}"
    return out + RESET


def show_banner(version="v1.2"):
    if os.name == "nt":
        os.system("")                      # turns on colours in the Windows terminal
    width = shutil.get_terminal_size().columns
    print()
    for line, colour in BANNER:
        print(colour + line.ljust(51).center(width) + RESET)
    signature = "~ ≈ ><> princekiddie <>< ≈ ~"
    print(" " * max((width - len(signature)) // 2, 0) + gradient(signature))
    print()
    tagline = f"{version}  |  Reachability • Ports • SSH • Conflicts • Loops"
    print(BOLD + tagline.center(width) + RESET)
    print(("─" * min(width, 66)).center(width))
    print()


def farewell(stopped=False):
    """Pisces sign-off, in the same depth colours as the signature."""
    width = shutil.get_terminal_size().columns
    first = "Scan stopped. The fish swim home." if stopped else "The tide is calm. Scan complete."
    second = "><((((º>  Swim safe, Pisces ♓  <º))))><"
    print(RESET)
    print(GREEN + first.center(width) + RESET)
    print(" " * max((width - len(second)) // 2, 0) + gradient(second))
    print()


def box(rows, title=""):
    width = shutil.get_terminal_size().columns
    inner = max([39] + [len(row) + 3 for row in rows])     # grow to fit the longest line
    top = "┌" + (f"─ {title} " if title else "")
    top = top + "─" * (inner + 1 - len(top)) + "┐"
    print(CYAN + top.center(width) + RESET)
    for row in rows:
        print(CYAN + ("│  " + row.ljust(inner - 2) + "│").center(width) + RESET)
    print(CYAN + ("└" + "─" * inner + "┘").center(width) + RESET)
    return (width - (inner + 2)) // 2


def show_device_info(my_ip):
    box([
        f"This device : {my_ip}",
        f"Hostname    : {socket.gethostname()}",
        f"System      : {'Windows' if os.name == 'nt' else 'Linux/macOS'}",
    ], "Device")
    print()


def get_local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except OSError:
        ip = None
    s.close()
    return ip


def is_valid_ip(ip):
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit() or int(part) < 0 or int(part) > 255:
            return False
    return True


def octet_values(part, last):
    """'4' -> [4], '1-10' -> 1..10, '*' -> all (1-254 for the last octet)."""
    if part == "*":
        return list(range(1, 255)) if last else list(range(0, 256))
    if "-" in part:
        low, high = part.split("-", 1)
        low, high = int(low), int(high)
    else:
        low = high = int(part)
    if not (0 <= low <= high <= 255):
        raise ValueError(part)
    return list(range(low, high + 1))


def parse_targets(text):
    """
    Turn what the user typed into a list of IPs. None if invalid or too big.
      192.168.4.1                 one host
      192.168.4.1-50              range in the 4th octet
      192.168.4.250-192.168.5.3   range between two full IPs
      192.168.1-10                3rd-octet range: 192.168.1.x to 192.168.10.x
      192.168.*                   every 192.168.x.x (a whole /16)
      192.168.0.0/22              CIDR
    """
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.num_addresses > MAX_ADDRESSES:
                return None
            return [str(ip) for ip in network.hosts()]
        sides = text.split("-", 1)
        if len(sides) == 2 and sides[0].count(".") == 3 and sides[1].count(".") == 3:   # IP - IP
            start_text, end_text = text.split("-", 1)
            start = ipaddress.ip_address(start_text.strip())
            end = ipaddress.ip_address(end_text.strip())
            if end < start or int(end) - int(start) + 1 > MAX_ADDRESSES:
                return None
            return [str(ipaddress.ip_address(n)) for n in range(int(start), int(end) + 1)]
        parts = text.split(".")
        while len(parts) < 4 and parts[-1] == "*":               # 192.168.* -> 192.168.*.*
            parts.append("*")
        if len(parts) == 3:                                      # 192.168.1-10 -> .x hosts
            parts.append("*")
        if len(parts) != 4:
            return None
        values = [octet_values(p, i == 3) for i, p in enumerate(parts)]
        total = len(values[0]) * len(values[1]) * len(values[2]) * len(values[3])
        if total > MAX_ADDRESSES:
            return None
        return [f"{a}.{b}.{c}.{d}" for a in values[0] for b in values[1]
                for c in values[2] for d in values[3]]
    except ValueError:
        return None


def hex_to_ip(value):
    """Linux /proc/net/route stores addresses as little-endian hex."""
    return ".".join(str(b) for b in reversed(bytes.fromhex(value)))


def mask_to_prefix(mask):
    return sum(bin(int(octet)).count("1") for octet in mask.split("."))


def get_local_network(my_ip):
    """Find this machine's real network (IP + subnet mask). Falls back to /24."""
    prefix = None
    if os.name == "nt":
        output = subprocess.run(["ipconfig"], capture_output=True, text=True).stdout
        lines = output.splitlines()
        for i, line in enumerate(lines):
            if my_ip in line:
                for nxt in lines[i + 1:i + 4]:
                    value = nxt.split(":")[-1].strip()
                    if "mask" in nxt.lower() and is_valid_ip(value):
                        prefix = mask_to_prefix(value)
                        break
                break
    elif os.path.exists("/proc/net/route"):
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 7 and parts[1] != "00000000":
                    network = ipaddress.ip_network(f"{hex_to_ip(parts[1])}/{hex_to_ip(parts[7])}", strict=False)
                    if ipaddress.ip_address(my_ip) in network:
                        prefix = network.prefixlen
                        break
    else:
        output = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
        for line in output.splitlines():
            if f"inet {my_ip} " in line and "netmask" in line:
                prefix = bin(int(line.split("netmask")[1].split()[0], 16)).count("1")
                break
    if prefix is None or prefix < 16:
        prefix = 24                       # unknown, or too big to use as a default
    return ipaddress.ip_network(f"{my_ip}/{prefix}", strict=False)


def resolve_hostname(text):
    """'scanme.nmap.org' -> '45.33.32.156'. None if it is not a hostname."""
    if any(ch in text for ch in "/-*") or not any(ch.isalpha() for ch in text):
        return None
    try:
        return socket.gethostbyname(text)
    except OSError:
        return None


def is_public(ip):
    return not ipaddress.ip_address(ip).is_private


def get_targets(my_ip):
    network = get_local_network(my_ip)
    default = str(network)
    while True:
        pad = box([f"Default : {default} ({network.num_addresses - 2:,} hosts)",
                   f"Test    : scanme  ({TEST_HOST})",
                   "Help    : -h or --help"], "Network to scan")
        text = input(" " * pad + GREEN + "▶ IP or range (Enter = default): " + RESET).strip()
        print()
        if text in ("-h", "--help"):
            show_help()
            continue
        if text == "":
            text = default
        pre_approved = text.lower() in ("scanme", TEST_HOST)
        if pre_approved:
            text = TEST_HOST
        resolved = resolve_hostname(text)
        if resolved:
            print(f"{text} resolved to {resolved}\n")
            text = resolved
        elif any(ch.isalpha() for ch in text):
            print(f"'{text}' could not be found. Check the name and your internet connection.\n")
            continue
        targets = parse_targets(text)
        if targets is None:
            print(f"'{text}' is not valid. Type -h for help.\n")
            continue
        public = sum(1 for ip in targets if is_public(ip))
        if public > MAX_PUBLIC:
            print(f"{public:,} public addresses selected. The limit outside private "
                  f"networks is {MAX_PUBLIC}. Type -h for help.\n")
            continue
        if pre_approved:
            print(GREEN + f"{TEST_HOST} is approved for practice scans by the Nmap project." + RESET)
            print("Please scan it once, not repeatedly.\n")
        elif public:
            pad = box(["Target is OUTSIDE private networks.",
                       "Only scan with written permission,",
                       "e.g. your servers, scanme.nmap.org.",
                       "Unauthorised scanning can be illegal."], "Permission")
            answer = input(" " * pad + GREEN + "▶ I have permission to scan this (y/N): " + RESET).strip().lower()
            print()
            if answer != "y":
                continue
        if len(targets) > CONFIRM_ABOVE:
            minutes = max(1, round(len(targets) / 50 * 1.2 / 60))
            pad = box([f"{len(targets):,} addresses selected.",
                       f"This may take about {minutes} minute(s)",
                       "and sends a lot of network traffic."], "Large scan")
            answer = input(" " * pad + GREEN + "▶ Continue? (y/N): " + RESET).strip().lower()
            print()
            if answer != "y":
                continue
        return targets


def read_ttl(output):
    """Find the number after 'ttl=' in ping output (Windows prints TTL=)."""
    lower = output.lower()
    if "ttl=" not in lower:
        return None
    digits = ""
    for ch in lower[lower.index("ttl=") + 4:]:
        if not ch.isdigit():
            break
        digits += ch
    return int(digits) if digits else None


def check_reachability(ip):
    if os.name == "nt":
        command = ["ping", "-n", "1", "-w", "1000", ip]
    else:
        command = ["ping", "-c", "2", "-i", "0.2", "-W", "1", ip]
    try:
        result = subprocess.run(command, capture_output=True, text=True)
    except FileNotFoundError:
        raise SystemExit("Error: the 'ping' command was not found. Install it (e.g. sudo apt install iputils-ping).")
    up = result.returncode == 0
    duplicate = "DUP!" in result.stdout
    return up, duplicate, read_ttl(result.stdout)


def check_port(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    try:
        result = s.connect_ex((ip, port))
    except OSError:
        result = 1
    s.close()
    return result == 0


def scan_ports(ip):
    open_ports = []
    for port in PORTS:
        if check_port(ip, port):
            open_ports.append(port)
    return open_ports


def ssh_banner(ip):
    try:
        s = socket.create_connection((ip, 22), timeout=1)
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()
        return banner
    except OSError:
        return ""


# ---------- Exact OS from SMB (Windows tells us its version) ----------

def le(value, size):
    return value.to_bytes(size, "little")


def der(tag, content):
    """Wrap content in an ASN.1 DER tag + length (used by SPNEGO)."""
    n = len(content)
    if n < 128:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def smb2_header(command, message_id):
    return (b"\xfeSMB" + le(64, 2) + le(0, 2) + le(0, 4) + le(command, 2) + le(1, 2)
            + le(0, 4) + le(0, 4) + le(message_id, 8) + le(0, 4) + le(0, 4)
            + le(0, 8) + b"\x00" * 16)


def smb_send(sock, packet):
    sock.sendall(b"\x00" + len(packet).to_bytes(3, "big") + packet)
    head = sock.recv(4)
    size = int.from_bytes(head[1:4], "big")
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


WINDOWS_BUILDS = {
    26100: "Windows 11 24H2 / Server 2025", 22631: "Windows 11 23H2", 22621: "Windows 11 22H2",
    22000: "Windows 11 21H2", 20348: "Windows Server 2022", 19045: "Windows 10 22H2",
    19044: "Windows 10 21H2", 17763: "Windows 10 1809 / Server 2019",
    14393: "Windows 10 1607 / Server 2016", 9600: "Windows 8.1 / Server 2012 R2",
    9200: "Windows 8 / Server 2012", 7601: "Windows 7 SP1 / Server 2008 R2",
}


def windows_name(major, minor, build):
    name = WINDOWS_BUILDS.get(build)
    if name is None and major == 10:
        name = "Windows 11" if build >= 22000 else "Windows 10"
    return f"{name or 'Windows'} (build {major}.{minor}.{build})"


def smb_info(ip):
    """
    Ask a Windows/Samba machine on port 445 for its exact version and name.
    Returns (os_name, computer_name) or (None, None).
    """
    ntlm_negotiate = (b"NTLMSSP\x00" + le(1, 4) + le(0xA2088205, 4)
                      + b"\x00" * 16 + b"\x00" * 8)
    ntlm_oid = bytes.fromhex("2b0601040182370202 0a".replace(" ", ""))
    token = der(0x60, der(0x06, bytes.fromhex("2b0601050502"))
                + der(0xA0, der(0x30, der(0xA0, der(0x30, der(0x06, ntlm_oid)))
                                + der(0xA2, der(0x04, ntlm_negotiate)))))
    negotiate = (smb2_header(0, 0) + le(36, 2) + le(2, 2) + le(1, 2) + le(0, 2)
                 + le(0, 4) + b"\x00" * 16 + le(0, 8) + le(0x0202, 2) + le(0x0210, 2))
    setup_body = (le(25, 2) + b"\x00" + b"\x01" + le(0, 4) + le(0, 4)
                  + le(64 + 24, 2) + le(len(token), 2) + le(0, 8))
    setup = smb2_header(1, 1) + setup_body + token
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    try:
        sock.connect((ip, 445))
        if not smb_send(sock, negotiate).startswith(b"\xfeSMB"):
            return None, None
        reply = smb_send(sock, setup)
    except OSError:
        return None, None
    finally:
        sock.close()
    start = reply.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if start == -1:
        return None, None
    chal = reply[start:]
    if len(chal) < 56:
        return None, None
    major, minor, build = chal[48], chal[49], int.from_bytes(chal[50:52], "little")
    os_name = windows_name(major, minor, build) if major >= 5 else None
    computer = None
    info_len = int.from_bytes(chal[40:42], "little")
    info_off = int.from_bytes(chal[44:48], "little")
    pairs = chal[info_off:info_off + info_len]
    pos = 0
    while pos + 4 <= len(pairs):
        av_id = int.from_bytes(pairs[pos:pos + 2], "little")
        av_len = int.from_bytes(pairs[pos + 2:pos + 4], "little")
        if av_id == 0:
            break
        if av_id == 1:                              # NetBIOS computer name
            computer = pairs[pos + 4:pos + 4 + av_len].decode("utf-16-le", errors="ignore")
        pos += 4 + av_len
    return os_name, computer


# ---------- Exact OS from SSH and Apple mDNS ----------

SSH_VERSIONS = {
    ("ubuntu", "9.6p1"): "Ubuntu 24.04", ("ubuntu", "8.9p1"): "Ubuntu 22.04",
    ("ubuntu", "8.2p1"): "Ubuntu 20.04", ("debian", "9.2p1"): "Debian 12",
    ("debian", "8.4p1"): "Debian 11", ("debian", "7.9p1"): "Debian 10",
}


def os_from_ssh(banner):
    """Read the OS the SSH server announces, e.g. 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.10'."""
    if not banner:
        return None
    parts = banner.replace("SSH-2.0-", "").split()
    openssh = parts[0].replace("OpenSSH_", "") if parts else ""
    if len(parts) < 2:
        return f"Unknown (SSH {parts[0]})" if parts else None
    distro = parts[1].split("-")[0]
    exact = SSH_VERSIONS.get((distro.lower(), openssh))
    return exact or f"{distro} (OpenSSH {openssh})"


def apple_model(ip, hostname):
    """Ask an Apple device for its model through mDNS (_device-info)."""
    if not hostname or hostname == "Unknown":
        return None
    name = f"{hostname.split('.')[0]}._device-info._tcp.local"
    question = b"".join(len(p).to_bytes(1, "big") + p.encode() for p in name.split("."))
    query = b"\x00\x02\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question + b"\x00\x00\x10\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    try:
        s.sendto(query, (ip, 5353))
        data = s.recv(2048)
    except OSError:
        return None
    finally:
        s.close()
    marker = data.find(b"model=")
    if marker == -1:
        return None
    length = data[marker - 1]
    model = data[marker + 6:marker - 1 + 1 + length].decode(errors="ignore")
    for prefix, system in (("iPhone", "iOS"), ("iPad", "iPadOS"), ("AppleTV", "tvOS"),
                           ("Watch", "watchOS"), ("Mac", "macOS"), ("iMac", "macOS")):
        if model.startswith(prefix):
            return f"{system} ({model})"
    return f"Apple ({model})"


def this_device_os():
    """Exact OS name of the machine running the scanner."""
    if os.name == "nt":
        return f"Windows {platform.release()} (build {platform.version()})"
    if os.path.exists("/etc/os-release"):
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    return f"{platform.system()} {platform.release()}"


def exact_os(info, gateway):
    """Only report an OS the device itself announces. Otherwise 'Unknown'."""
    if 445 in info["open_ports"]:
        name, computer = smb_info(info["ip"])
        if computer and info["hostname"] == "Unknown":
            info["hostname"] = computer
        if name:
            return name
    ssh_os = os_from_ssh(info["ssh_banner"])
    if ssh_os:
        return ssh_os
    apple = apple_model(info["ip"], info["hostname"])
    if apple:
        return apple
    if info["ip"] == gateway:
        return "Router (gateway)"
    return "Unknown"


def netbios_name(ip):
    """Ask a Windows PC for its name (NetBIOS node status, UDP 137)."""
    query = (b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
             b"\x20" + b"CK" + b"AA" * 15 + b"\x00\x00\x21\x00\x01")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    try:
        s.sendto(query, (ip, 137))
        data = s.recv(1024)
    except OSError:
        return None
    finally:
        s.close()
    if len(data) < 57:
        return None
    count = data[56]
    for i in range(count):
        entry = data[57 + i * 18: 57 + (i + 1) * 18]
        if len(entry) < 18:
            break
        name, suffix, group = entry[:15], entry[15], entry[16] & 0x80
        if suffix == 0 and not group:
            return name.decode(errors="ignore").strip()
    return None


def read_dns_name(data, pos):
    """Read a DNS name (handles compression pointers)."""
    labels = []
    for _ in range(50):
        length = data[pos]
        if length == 0:
            break
        if length >= 0xC0:
            pos = ((length & 0x3F) << 8) | data[pos + 1]
            continue
        labels.append(data[pos + 1:pos + 1 + length].decode(errors="ignore"))
        pos += length + 1
    return ".".join(labels)


def mdns_name(ip):
    """Ask Apple/Linux/printer devices for their name (mDNS, UDP 5353)."""
    reverse = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    question = b"".join(len(p).to_bytes(1, "big") + p.encode() for p in reverse.split("."))
    query = b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question + b"\x00\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    try:
        s.sendto(query, (ip, 5353))
        data = s.recv(2048)
    except OSError:
        return None
    finally:
        s.close()
    try:
        if int.from_bytes(data[6:8], "big") == 0:      # no answers
            return None
        pos = 12
        for _ in range(int.from_bytes(data[4:6], "big")):   # skip questions
            while data[pos] != 0 and data[pos] < 0xC0:
                pos += data[pos] + 1
            pos += 2 if data[pos] >= 0xC0 else 1
            pos += 4
        while data[pos] != 0 and data[pos] < 0xC0:         # answer name
            pos += data[pos] + 1
        pos += 2 if data[pos] >= 0xC0 else 1
        pos += 10                                          # type, class, ttl, length
        name = read_dns_name(data, pos)
        return name[:-6] if name.endswith(".local") else name or None
    except IndexError:
        return None


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        pass
    return netbios_name(ip) or mdns_name(ip) or "Unknown"


def get_mac_table():
    macs = {}
    try:
        output = subprocess.run(["arp", "-a"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        # Linux without the 'arp' tool: read the kernel's ARP table instead
        output = ""
        if os.path.exists("/proc/net/arp"):
            with open("/proc/net/arp") as f:
                output = f.read()
    for line in output.splitlines():
        parts = line.replace("(", " ").replace(")", " ").split()
        ip = None
        mac = None
        for part in parts:
            if is_valid_ip(part):
                ip = part
            elif part.count("-") == 5 or part.count(":") == 5:
                mac = part.replace("-", ":").lower()
        if ip and mac and is_real_mac(mac):
            macs[ip] = mac
    return macs


def is_real_mac(mac):
    """Skip incomplete (00:00..), broadcast (ff:ff..) and multicast (01:00:5e..) entries."""
    mac = ":".join(part.zfill(2) for part in mac.split(":"))
    return (mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")
            and not mac.startswith("01:00:5e") and not mac.startswith("33:33"))


def check_host(ip):
    up, duplicate, ttl = check_reachability(ip)
    if not up:
        return None
    return probe_host(ip, duplicate, ttl, "ping")


def probe_host(ip, duplicate=False, ttl=None, found_by="ping"):
    """Ports, SSH banner and name for one host that is known to be there."""
    open_ports = scan_ports(ip)
    banner = ssh_banner(ip) if 22 in open_ports else ""
    return {
        "ip": ip,
        "status": "UP" if found_by == "ping" else "UP (ARP only)",
        "found_by": found_by,
        "hostname": get_hostname(ip),
        "open_ports": open_ports,
        "ssh_banner": banner,
        "ttl": ttl,
        "os": "Unknown",
        "duplicate_reply": duplicate,
        "mac": "Unknown",
    }


def get_gateway():
    """The router's IP, read from the operating system's routing table."""
    if os.name == "nt":
        output = subprocess.run(["route", "print", "0.0.0.0"], capture_output=True, text=True).stdout
        for line in output.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "0.0.0.0" and is_valid_ip(parts[2]):
                return parts[2]
    elif os.path.exists("/proc/net/route"):
        with open("/proc/net/route") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000":
                    raw = bytes.fromhex(parts[2])
                    return ".".join(str(b) for b in reversed(raw))
    return None


def show_progress(done, total, found):
    """Loading bar: [██████░░░░]  60%  612/1022  5 UP"""
    size = 30
    filled = int(size * done / total)
    bar = "█" * filled + "░" * (size - filled)
    print(f"\r{CYAN}[{bar}]{RESET} {done / total:4.0%}  {done}/{total}  {GREEN}{found} UP{RESET}",
          end="", flush=True)


def scan_network(ips, my_ip):
    print(f"Scanning {len(ips)} host(s) with 50 threads...")
    hosts = {}
    pool = ThreadPoolExecutor(max_workers=50)
    try:
        for done, result in enumerate(pool.map(check_host, ips), start=1):
            if result:
                hosts[result["ip"]] = result
            show_progress(done, len(ips), len(hosts))
        print()
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)   # stop queued checks at once
        raise
    pool.shutdown()
    macs = get_mac_table()
    target_set = set(ips)
    silent = [ip for ip in macs if ip in target_set and ip not in hosts and ip != my_ip]
    if silent:
        print(f"{len(silent)} device(s) did not answer ping but are in the ARP table. Checking them...")
        with ThreadPoolExecutor(max_workers=50) as arp_pool:
            for result in arp_pool.map(lambda ip: probe_host(ip, found_by="ARP"), silent):
                hosts[result["ip"]] = result
    hosts = dict(sorted(hosts.items(), key=lambda item: ipaddress.ip_address(item[0])))
    gateway = get_gateway()
    for ip, info in hosts.items():
        info["mac"] = macs.get(ip, "Unknown")
        if ip == my_ip:
            info["mac"] = "This device"
            info["hostname"] = socket.gethostname()
            info["os"] = this_device_os()
        else:
            info["os"] = exact_os(info, gateway)
    return hosts


CGNAT = ipaddress.ip_network("100.64.0.0/10")   # shared ISP address space


def hop_command(target, ttl):
    """One ping that only travels 'ttl' routers before it expires."""
    if os.name == "nt":
        return ["ping", "-n", "1", "-i", str(ttl), "-w", "1000", target]
    return ["ping", "-c", "1", "-t", str(ttl), "-W", "1", target]


def reply_from(output):
    """Find the IP after the word 'from' in ping output (Windows or Linux)."""
    for line in output.splitlines():
        lower = line.lower()
        if "from " in lower:
            word = line[lower.index("from ") + 5:].split()[0]
            word = word.strip(":()")
            if is_valid_ip(word):
                return word
    return None


def describe_hop(ip, hop_number):
    address = ipaddress.ip_address(ip)
    if address in CGNAT:
        return "ISP network (carrier NAT)"
    if address.is_private:
        return "Your router / LAN" if hop_number == 1 else "Private network"
    return "ISP / Internet"


def trace_to_isp(target="8.8.8.8", max_hops=15):
    print(f"Tracing route to the ISP (towards {target})...")
    route = []
    for ttl in range(1, max_hops + 1):
        try:
            result = subprocess.run(hop_command(target, ttl), capture_output=True, text=True)
        except FileNotFoundError:
            print("Error: the 'ping' command was not found.")
            return route
        hop_ip = reply_from(result.stdout)
        if hop_ip is None:
            print(f"  {ttl:>2}  *                 (no reply)")
            continue
        label = describe_hop(hop_ip, ttl)
        route.append((ttl, hop_ip, label))
        print(f"  {ttl:>2}  {hop_ip:<16}  {label}")
        if label == "ISP / Internet" or hop_ip == target:
            break
    return route


def previous_scan(filename="scan_results.csv"):
    """Return (heading, {ip: mac}) for the last scan in the log, or (None, {})."""
    if not os.path.exists(filename):
        return None, {}
    _, blocks = read_log(filename)
    if not blocks:
        return None, {}
    block = blocks[-1]
    devices = {row[0]: row[2] for row in block[2:] if len(row) > 2}
    return block[0], devices


def compare_scans(hosts, targets, filename="scan_results.csv"):
    """
    Compare this scan with the last one in the log.
    Only addresses inside this scan's range are compared.
    Returns a list of (tag, message) alerts.
    """
    heading, before = previous_scan(filename)
    if heading is None:
        return [], None
    in_range = set(targets)
    before = {ip: mac for ip, mac in before.items() if ip in in_range}
    now = {ip: info["mac"] for ip, info in hosts.items()}
    real = lambda mac: ":" in mac
    alerts = []
    # MOVED first: same MAC, new IP (e.g. a new DHCP lease). Not reported again as NEW/GONE.
    old_ip_of = {mac: ip for ip, mac in before.items() if real(mac)}
    moved_from, moved_to = set(), set()
    for ip, mac in now.items():
        old_ip = old_ip_of.get(mac)
        if real(mac) and old_ip and old_ip != ip and old_ip not in now:
            alerts.append(("MOVED", f"{mac} moved from {old_ip} to {ip} (new DHCP address)"))
            moved_from.add(old_ip)
            moved_to.add(ip)
    for ip in sorted(set(now) - set(before) - moved_to, key=ipaddress.ip_address):
        alerts.append(("NEW", f"{ip} joined the network ({now[ip]})"))
    for ip in sorted(set(before) - set(now) - moved_from, key=ipaddress.ip_address):
        alerts.append(("GONE", f"{ip} is no longer responding (was {before[ip]})"))
    for ip in sorted(set(before) & set(now), key=ipaddress.ip_address):
        if real(before[ip]) and real(now[ip]) and before[ip] != now[ip]:
            alerts.append(("MAC CHANGED", f"{ip}: {before[ip]} -> {now[ip]} "
                                          "(IP conflict, ARP spoofing or replaced device)"))
    order = {"MAC CHANGED": 0, "NEW": 1, "GONE": 2, "MOVED": 3}     # most serious first
    alerts.sort(key=lambda alert: order[alert[0]])
    return [(tag, msg) for tag, msg in alerts], heading


def show_changes(result):
    alerts, heading = result if result else ([], None)
    if heading is None:
        print("First scan in this log: nothing to compare yet.\n")
        return
    since = f"since {heading[0]} ({heading[1]})"
    if not alerts:
        print(GREEN + f"No changes {since}." + RESET + "\n")
        return
    colour = {"NEW": GREEN, "GONE": BLUE, "MOVED": CYAN, "MAC CHANGED": "\033[91m"}
    print(BOLD + f"Changes {since}:" + RESET)
    for tag, msg in alerts:
        print(f"  {colour[tag]}[{tag}]{RESET} {msg}")
    print()


def get_conflicts(hosts):
    """One MAC address answering for several IPs."""
    seen, found = {}, []
    for ip, info in hosts.items():
        mac = info["mac"]
        if ":" not in mac:
            continue
        if mac in seen:
            found.append(f"{mac} is used by {seen[mac]} and {ip} (IP conflict or ARP spoofing)")
        else:
            seen[mac] = ip
    return found


def get_loops(hosts):
    return [f"{ip} sent duplicate replies (network loop or duplicate IP)"
            for ip, info in hosts.items() if info["duplicate_reply"]]


def find_conflicts(hosts):
    for message in get_conflicts(hosts):
        print("\033[91mWARNING:\033[0m " + message)


def find_loops(hosts):
    for message in get_loops(hosts):
        print("\033[91mWARNING:\033[0m " + message)


MAX_SCANS = 4          # scans kept in the CSV (oldest is overwritten)
CYCLE_HOURS = 24       # after this, numbering restarts at Scan #1
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def read_log(filename):
    """
    Read the CSV log. Returns (cycle_start, blocks).
    Each block is a list of CSV rows that starts with a 'Scan #N' row.
    """
    if not os.path.exists(filename):
        return None, []
    with open(filename, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    if rows and rows[0] and rows[0][0] == "timestamp":       # older version's file
        os.replace(filename, filename.replace(".csv", "_old.csv"))
        print(f"Old-format results moved to {filename.replace('.csv', '_old.csv')}")
        return None, []
    cycle_start = None
    blocks = []
    for row in rows:
        if row and row[0] == "Cycle started":
            cycle_start = datetime.strptime(row[1], TIME_FORMAT)
        elif row and row[0].startswith("Scan #"):
            blocks.append([row])
        elif row and blocks:
            blocks[-1].append(row)
    return cycle_start, blocks


def cycle_expired(cycle_start):
    return cycle_start is None or (datetime.now() - cycle_start).total_seconds() >= CYCLE_HOURS * 3600


def check_cycle(filename="scan_results.csv"):
    """Warn the user before a new 24-hour cycle clears the log."""
    cycle_start, blocks = read_log(filename)
    if blocks and cycle_expired(cycle_start):
        pad = box([f"The {CYCLE_HOURS}-hour log cycle has ended.",
                   "The scan log will be CLEARED.",
                   f"Back up {filename} now.",
                   "See README: Daily backup."], "Warning")
        input(" " * pad + GREEN + "▶ Press Enter to continue (Ctrl+C to stop): " + RESET)
        print()


def save_results(hosts, filename="scan_results.csv"):
    cycle_start, blocks = read_log(filename)
    now = datetime.now()
    if cycle_expired(cycle_start):
        cycle_start, blocks = now, []
        scan_number = 1
    else:
        scan_number = int(blocks[-1][0][0].replace("Scan #", "")) + 1 if blocks else 1

    new_block = [[f"Scan #{scan_number}", now.strftime(TIME_FORMAT), f"{len(hosts)} device(s) UP"], FIELDS]
    for ip, info in hosts.items():
        new_block.append([ip, info["status"], info["mac"], info["hostname"], info["os"],
                          " ".join(str(p) for p in info["open_ports"]),
                          "YES" if info["duplicate_reply"] else "No"])
    blocks = (blocks + [new_block])[-MAX_SCANS:]          # keep only the newest scans

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Cycle started", cycle_start.strftime(TIME_FORMAT),
                         f"keeps last {MAX_SCANS} scans, resets after {CYCLE_HOURS} hours"])
        for block in blocks:
            writer.writerow([])
            writer.writerows(block)
    print(f"Scan #{scan_number} saved to {filename}")


TABLE_HEADERS = ["IP", "MAC", "OS", "Ports", "Hostname", "Loop", "Via"]


def table_rows(hosts):
    rows = []
    for ip, info in hosts.items():
        rows.append([
            ip,
            info["mac"],
            info["os"],
            " ".join(str(p) for p in info["open_ports"]) or "-",
            info["hostname"],
            "YES" if info["duplicate_reply"] else "No",
            info.get("found_by", "ping"),
        ])
    return rows


def make_grid(headers, rows, max_width=None, shrink=None):
    """Box table that fits max_width. Only the columns in 'shrink' are shortened with '…'."""
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    if max_width:
        room = max_width - (3 * len(widths) + 1)          # borders and padding
        flexible = shrink if shrink is not None else list(range(len(widths)))
        while sum(widths) > room:
            widest = max(flexible, key=lambda i: widths[i])
            if widths[widest] <= 8:
                break
            widths[widest] -= 1

    def fit(text, width):
        return text if len(text) <= width else text[:width - 1] + "…"

    def line(left, middle, right):
        return left + middle.join("─" * (w + 2) for w in widths) + right

    def cells(values):
        return "│" + "│".join(f" {fit(v, w).ljust(w)} " for v, w in zip(values, widths)) + "│"

    lines = [line("┌", "┬", "┐"), cells(headers), line("├", "┼", "┤")]
    lines += [cells(row) for row in rows]
    lines.append(line("└", "┴", "┘"))
    return lines


def make_table(hosts, max_width=None):
    # IP, MAC, Ports and Loop always show in full; OS and Hostname may be shortened
    return make_grid(TABLE_HEADERS, table_rows(hosts), max_width, shrink=[2, 4])


def print_grid(lines):
    width = shutil.get_terminal_size().columns
    for text in lines:
        print(CYAN + text.center(width) + RESET)


def print_table(hosts):
    if not hosts:
        print("No devices found.")
        return
    print_grid(make_table(hosts, shutil.get_terminal_size().columns - 1))


def print_statistics(hosts):
    if not hosts:
        print("No devices found.")
        return
    total = len(hosts)
    rows = [["Devices UP", str(total), "100%"]]
    for name in sorted(set(info["os"] for info in hosts.values())):
        count = sum(1 for info in hosts.values() if info["os"] == name)
        rows.append([f"OS: {name}", str(count), f"{count / total:.0%}"])
    for port, label in PORTS.items():
        count = sum(1 for info in hosts.values() if port in info["open_ports"])
        if count:
            rows.append([f"Port {port} open ({label})", str(count), f"{count / total:.0%}"])
    arp_only = sum(1 for info in hosts.values() if info.get("found_by") == "ARP")
    rows.append(["Found by ARP only (no ping)", str(arp_only), f"{arp_only / total:.0%}"])
    named = sum(1 for info in hosts.values() if info["hostname"] != "Unknown")
    rows.append(["Hostname found", str(named), f"{named / total:.0%}"])
    loops = sum(1 for info in hosts.values() if info["duplicate_reply"])
    rows.append(["Loop / duplicate reply", str(loops), "OK" if loops == 0 else "CHECK"])
    macs = [info["mac"] for info in hosts.values() if ":" in info["mac"]]
    conflicts = len(macs) - len(set(macs))
    rows.append(["MAC conflicts", str(conflicts), "OK" if conflicts == 0 else "CHECK"])
    print_grid(make_grid(["Statistic", "Count", "Share"], rows,
                         shutil.get_terminal_size().columns - 1))


def save_report(hosts, changes=None, filename="scan_report.txt"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(filename, "w", encoding="utf-8") as f:
        f.write(f"Advanced IP Scanner report - {timestamp}\n")
        f.write(f"Devices UP: {len(hosts)}\n\n")
        f.write("\n".join(make_table(hosts)) + "\n")
        alerts, heading = changes if changes else ([], None)
        if heading:
            f.write(f"\nChanges since {heading[0]} ({heading[1]}):\n")
            for tag, msg in alerts or [("OK", "no changes")]:
                f.write(f"  [{tag}] {msg}\n")
    print(f"Report saved to {filename}")


def show_menu():
    return box(["1. Security alerts",
                "2. Check a specific IP",
                "3. Show statistics",
                "4. Trace route to ISP",
                "5. Exit"], "IP Scanner Menu")


def show_alerts(hosts, changes):
    """Everything that needs attention, in one place."""
    alerts, heading = changes if changes else ([], None)
    rows = []
    for tag, msg in alerts:
        rows.append(f"[{tag}] {msg}")
    rows += [f"[CONFLICT] {msg}" for msg in get_conflicts(hosts)]
    rows += [f"[LOOP] {msg}" for msg in get_loops(hosts)]
    if heading is None:
        rows.append("First scan in this log: no earlier scan to compare.")
    if not rows:
        rows.append("All clear: no changes, conflicts or loops.")
    width = shutil.get_terminal_size().columns - 4
    for row in rows:
        colour = "\033[91m" if row.startswith(("[MAC CHANGED]", "[CONFLICT]", "[LOOP]")) else GREEN
        line = ""
        for word in row.split():                  # wrap long alerts instead of cutting them
            if line and len(line) + 1 + len(word) > width:
                print("  " + colour + line + RESET)
                line = "    " + word
            else:
                line = f"{line} {word}" if line else word
        print("  " + colour + line + RESET)
    print()


def show_device_card(info):
    ports = ", ".join(f"{p} {PORTS[p]}" for p in info["open_ports"]) or "none of the checked ports"
    mac = info["mac"]
    if ":" in mac and mac[1].lower() in "26ae":
        mac += "  (private/random MAC)"
    rows = [
        f"IP        : {info['ip']}",
        f"Status    : {info['status']}",
        f"Found by  : {info.get('found_by', 'ping')}",
        f"MAC       : {mac}",
        f"Hostname  : {info['hostname']}",
        f"OS        : {info['os']}",
        f"Open ports: {ports}",
    ]
    if info.get("ssh_banner"):
        rows.append(f"SSH       : {info['ssh_banner']}")
    if info.get("ttl"):
        rows.append(f"Ping TTL  : {info['ttl']}")
    rows.append(f"Loop      : {'YES - duplicate replies' if info['duplicate_reply'] else 'No'}")
    box(rows, info["ip"])
    print()


def query_results(hosts, changes=None):
    while True:
        print()
        pad = show_menu()
        choice = input(" " * pad + GREEN + "▶ Choose (1-5): " + RESET).strip()
        print()
        if choice == "1":
            show_alerts(hosts, changes)
        elif choice == "2":
            ip = input(" " * pad + GREEN + "▶ IP address: " + RESET).strip()
            print()
            if not is_valid_ip(ip):
                print(f"'{ip}' is not a valid IP address.")
            elif ip in hosts:
                show_device_card(hosts[ip])
            else:
                print(f"{ip} was not found (DOWN or not scanned).")
        elif choice == "3":
            print_table(hosts)
            print_statistics(hosts)
        elif choice == "4":
            trace_to_isp()
        elif choice == "5":
            farewell()
            break
        else:
            print("Invalid choice. Please enter 1-5.")


HELP_TEXT = """# Advanced IP Scanner v1.2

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
        Copy-Item scan_results.csv "backup\\scan_results_$(Get-Date -Format yyyy-MM-dd).csv"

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
"""


def show_help():
    readme = os.path.join(os.path.dirname(os.path.abspath(__file__)), "README.md")
    if not os.path.exists(readme):
        with open(readme, "w", encoding="utf-8") as f:
            f.write(HELP_TEXT)
    try:
        if os.name == "nt":
            os.startfile(readme)
        elif sys.platform == "darwin":
            subprocess.Popen(["open", readme])
        else:
            subprocess.Popen(["xdg-open", readme],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(GREEN + f"Help opened: {readme}" + RESET + "\n")
    except (OSError, AttributeError):
        print(HELP_TEXT)


def main():
    if "-h" in sys.argv or "--help" in sys.argv:
        show_help()
        return
    show_banner()
    my_ip = get_local_ip()
    if my_ip is None:
        print("Could not find your IP address. Are you connected to a network?")
        return
    show_device_info(my_ip)
    check_cycle()
    targets = get_targets(my_ip)
    if targets is None:
        return
    hosts = scan_network(targets, my_ip)
    print(f"{len(hosts)} device(s) are UP")
    changes = compare_scans(hosts, targets)
    find_conflicts(hosts)
    find_loops(hosts)
    show_changes(changes)
    save_results(hosts)
    save_report(hosts, changes)
    print_statistics(hosts)
    query_results(hosts, changes)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        farewell(stopped=True)
        sys.exit(0)
