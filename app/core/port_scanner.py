import socket

COMMON_PORTS = {
    20: "FTP Data",
    21: "FTP Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
}

def scan_common_ports(host: str) -> dict:
    open_ports = []

    if not host:
        return {
            "host": host,
            "open_ports": [],
            "error": "No host entered."
        }

    for port, service in COMMON_PORTS.items():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.4)

        try:
            result = sock.connect_ex((host, port))

            if result == 0:
                open_ports.append({
                    "port": port,
                    "service": service
                })

        finally:
            sock.close()

    return {
        "host": host,
        "open_ports": open_ports,
        "total_open": len(open_ports)
    }
