import ipaddress

def calculate_subnet(cidr_input: str) -> dict:
    if not cidr_input:
        raise ValueError("Please enter an IPv4 address with CIDR, for example 192.168.1.10/24.")

    try:
        interface = ipaddress.ip_interface(cidr_input)
        network = interface.network
    except ValueError:
        raise ValueError("Invalid input. Use this format: 192.168.1.10/24")

    hosts = list(network.hosts())

    first_host = str(hosts[0]) if hosts else "N/A"
    last_host = str(hosts[-1]) if hosts else "N/A"

    return {
        "input": cidr_input,
        "ip_address": str(interface.ip),
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address),
        "subnet_mask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "cidr": f"/{network.prefixlen}",
        "total_addresses": network.num_addresses,
        "usable_hosts": max(network.num_addresses - 2, 0),
        "first_host": first_host,
        "last_host": last_host,
        "is_private": interface.ip.is_private,
    }
