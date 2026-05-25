from scapy.all import *
from scapy.layers.http import HTTPRequest
from collections import defaultdict
from datetime import datetime
from colorama import Fore, Style, init

import requests
import threading
import time

# ============================================
# INIT
# ============================================

init(autoreset=True)

print(Fore.CYAN + "=" * 70)
print(Fore.CYAN + "        NetSpecter IDS - Advanced Network Monitor")
print(Fore.CYAN + "=" * 70)

# ============================================
# SETTINGS
# ============================================

SUSPICIOUS_PORTS = [23, 2323, 4444, 1337, 3389]

SERVICES = {
    20: "FTP DATA",
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    5353: "mDNS",
    3389: "RDP"
}

# ============================================
# GLOBALS
# ============================================

traffic_stats = defaultdict(int)
connection_counter = defaultdict(int)
geo_cache = {}
mac_vendor_cache = {}

packet_counter = 0
alert_counter = 0

last_reset = time.time()

# ============================================
# HELPERS
# ============================================

def save_log(text):

    with open("traffic.log", "a", encoding="utf-8") as log:
        log.write(text + "\n")


def color_print(text, color=Fore.WHITE):

    print(color + text + Style.RESET_ALL)


def is_private_ip(ip):

    return (
        ip.startswith("192.168.") or
        ip.startswith("10.") or
        ip.startswith("172.")
    )


# ============================================
# GEO LOOKUP
# ============================================

def geo_lookup(ip):

    if ip in geo_cache:
        return geo_cache[ip]

    try:

        response = requests.get(
            f"http://ip-api.com/json/{ip}",
            timeout=2
        )

        data = response.json()

        country = data.get("country", "Unknown")
        isp = data.get("isp", "Unknown")

        geo_cache[ip] = (country, isp)

        return country, isp

    except:

        geo_cache[ip] = ("Unknown", "Unknown")

        return "Unknown", "Unknown"


# ============================================
# MAC VENDOR LOOKUP
# ============================================

def mac_vendor_lookup(mac):

    oui = mac[:8].upper()

    if oui in mac_vendor_cache:
        return mac_vendor_cache[oui]

    vendors = {
        "B4:69:21": "Intel",
        "E4:75:DC": "Cisco / Router",
        "3C:52:82": "Apple",
        "F4:F5:D8": "Samsung",
    }

    vendor = vendors.get(oui, "Unknown Vendor")

    mac_vendor_cache[oui] = vendor

    return vendor


# ============================================
# RISK SCORE
# ============================================

risk_scores = defaultdict(int)

def increase_risk(ip, value):

    risk_scores[ip] += value

    if risk_scores[ip] >= 50:

        color_print(
            f"[RISK] {ip} Risk Score = {risk_scores[ip]}",
            Fore.RED
        )


# ============================================
# TOP TALKERS
# ============================================

def print_top_talkers():

    color_print("\n[TOP TALKERS]", Fore.CYAN)

    top = sorted(
        traffic_stats.items(),
        key=lambda x: x[1],
        reverse=True
    )[:5]

    for ip, count in top:

        print(f"{ip} -> {count} packets")


# ============================================
# LIVE STATS
# ============================================

def live_stats():

    while True:

        time.sleep(10)

        color_print("\n" + "=" * 70, Fore.GREEN)

        print(f"Total Packets : {packet_counter}")
        print(f"Total Alerts  : {alert_counter}")
        print(f"Known Devices : {len(traffic_stats)}")

        print_top_talkers()

        color_print("=" * 70 + "\n", Fore.GREEN)


# ============================================
# LAYER INFO
# ============================================

def print_layers(packet):

    color_print("[LAYER INFO]", Fore.YELLOW)

    if packet.haslayer(Ether):
        print("Layer 2 -> Ethernet")

    if packet.haslayer(ARP):
        print("Layer 2 -> ARP")

    if packet.haslayer(IP):
        print("Layer 3 -> IP")

    if packet.haslayer(ICMP):
        print("Layer 3 -> ICMP")

    if packet.haslayer(TCP):
        print("Layer 4 -> TCP")

    if packet.haslayer(UDP):
        print("Layer 4 -> UDP")

    if packet.haslayer(DNS):
        print("Layer 7 -> DNS")

    if packet.haslayer(HTTPRequest):
        print("Layer 7 -> HTTP")


# ============================================
# DETECTION ENGINE
# ============================================

def detect(packet):

    global packet_counter
    global alert_counter
    global last_reset

    packet_counter += 1

    if time.time() - last_reset > 10:

        connection_counter.clear()

        last_reset = time.time()

    timestamp = datetime.now().strftime("%H:%M:%S")

    # ========================================
    # ARP
    # ========================================

    if packet.haslayer(ARP):

        src_ip = packet[ARP].psrc
        dst_ip = packet[ARP].pdst

        text = f"[{timestamp}] [ARP] {src_ip} is asking about {dst_ip}"

        color_print(text, Fore.MAGENTA)

        save_log(text)

        print_layers(packet)

        print("-" * 60)

        return

    # ========================================
    # IP
    # ========================================

    if packet.haslayer(IP):

        src = packet[IP].src
        dst = packet[IP].dst

        traffic_stats[src] += 1

        # ====================================
        # TCP
        # ====================================

        if packet.haslayer(TCP):

            sport = packet[TCP].sport
            dport = packet[TCP].dport

            connection_counter[src] += 1

            text = f"[{timestamp}] [TCP] {src}:{sport} -> {dst}:{dport}"

            color_print(text, Fore.WHITE)

            save_log(text)

            # =================================
            # MAC
            # =================================

            if packet.haslayer(Ether):

                src_mac = packet[Ether].src
                dst_mac = packet[Ether].dst

                vendor = mac_vendor_lookup(src_mac)

                mac_text = f"[MAC] {src_mac} ({vendor}) -> {dst_mac}"

                color_print(mac_text, Fore.BLUE)

                save_log(mac_text)

            # =================================
            # GEO
            # =================================

            if not is_private_ip(src):

                country, isp = geo_lookup(src)

                geo_text = f"[GEO] {src} | {country} | {isp}"

                color_print(geo_text, Fore.CYAN)

                save_log(geo_text)

            # =================================
            # SERVICES
            # =================================

            if dport in SERVICES:

                service_text = f"[SERVICE] {SERVICES[dport]} Traffic"

                color_print(service_text, Fore.GREEN)

                save_log(service_text)

            # =================================
            # TLS
            # =================================

            if dport == 443:

                tls_text = "[TLS] Encrypted HTTPS Traffic"

                color_print(tls_text, Fore.LIGHTBLUE_EX)

                save_log(tls_text)

            # =================================
            # HTTP
            # =================================

            if packet.haslayer(HTTPRequest):

                try:

                    host = packet[HTTPRequest].Host.decode()
                    path = packet[HTTPRequest].Path.decode()

                    http_text = f"[HTTP] Host={host} Path={path}"

                    color_print(http_text, Fore.YELLOW)

                    save_log(http_text)

                except:
                    pass

            # =================================
            # DNS
            # =================================

            if packet.haslayer(DNS):

                try:

                    query = packet[DNS].qd.qname.decode()

                    dns_text = f"[DNS] Query={query}"

                    color_print(dns_text, Fore.LIGHTMAGENTA_EX)

                    save_log(dns_text)

                except:
                    pass

            # =================================
            # SUSPICIOUS PORTS
            # =================================

            if dport in SUSPICIOUS_PORTS:

                alert_counter += 1

                increase_risk(src, 10)

                alert_text = f"[ALERT] Suspicious Port Detected: {dport}"

                color_print(alert_text, Fore.RED)

                save_log(alert_text)

            # =================================
            # PORT SCAN
            # =================================

            if connection_counter[src] > 50:

                alert_counter += 1

                increase_risk(src, 20)

                scan_text = f"[ALERT] Possible Port Scan from {src}"

                color_print(scan_text, Fore.RED)

                save_log(scan_text)

            # =================================
            # LARGE PACKET
            # =================================

            if len(packet) > 1500:

                warning = f"[WARNING] Large Packet ({len(packet)} bytes)"

                color_print(warning, Fore.YELLOW)

                save_log(warning)

            print_layers(packet)

            print("-" * 60)


# ============================================
# START
# ============================================

threading.Thread(
    target=live_stats,
    daemon=True
).start()

color_print("Starting Packet Capture...", Fore.GREEN)

sniff(
    prn=detect,
    store=False
)