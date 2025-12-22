import socket


def resolve_dns(domain: str) -> None:
    """basic dns lookup for a domain"""
    print(f"[+] dns reconnaissance for: {domain}")
    try:
        # get ip address (A record)
        ip = socket.gethostbyname(domain)
        print(f"  [A] {ip}")

        # get fully qualified domain name
        name, alias, addresslist = socket.gethostbyaddr(ip)
        print(f"  [PTR] {name}")
        if alias:
            print(f"  aliases: {', '.join(alias)}")

    # networking exception raised when there is an address-related
    # error during name resolution
    except socket.gaierror:
        print(f"  [!] could not resolve {domain}")
    except Exception as e:
        print(f"  [error] {e}")
