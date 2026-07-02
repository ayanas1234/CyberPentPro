import nmap
import sys


SCAN_PROFILES = {
    '1': {
        'name': 'Quick Scan',
        'args': '-sV --top-ports 100 -T3',
        'time': '~1 min',
        'sudo': False
    },
    '2': {
        'name': 'Deep Scan',
        'args': '-sV -p- -T3',
        'time': '~5 min',
        'sudo': False
    },
    '3': {
        'name': 'Full Scan',
        'args': '-sV -sC -O -p- -T3',
        'time': '~8 min',
        'sudo': True
    },
    '4': {
        'name': 'Aggressive Scan',
        'args': '-A -p- -T3',
        'time': '~10 min',
        'sudo': True
    },
    '5': {
        'name': 'Stealth Scan',
        'args': '-sS -sV --top-ports 1000 -T2',
        'time': '~15 min',
        'sudo': True
    },
    '6': {
        'name': 'Vulnerability Scan',
        'args': '-sV -sC --script vuln -p- -T3',
        'time': '~10 min',
        'sudo': True
    },
    '7': {
        'name': 'UDP Scan',
        'args': '-sU --top-ports 100 -T3',
        'time': '~10 min',
        'sudo': True
    },
    '8': {
        'name': 'Ultimate Scan',
        'args': '-A -p- --script vuln -T3',
        'time': '~20 min',
        'sudo': True
    },
}


def print_scan_menu():
    print()
    print("  +----+---------------------+-----------+-------+")
    print("  |    |  	   SELECT SCAN TYPE              |")
    print("  +----+---------------------+-----------+-------+")
    print("  | #  | Name                | Time      | Sudo? |")
    print("  +----+---------------------+-----------+-------+")
    for key, profile in SCAN_PROFILES.items():
        sudo = "Yes" if profile['sudo'] else "No"
        print(f"  | {key}  | {profile['name']:<19} | "
              f"{profile['time']:<9} | {sudo:<5} |")
    print("  +----+---------------------+-----------+-------+")
    print()


def get_scan_choice():
    print_scan_menu()
    while True:
        choice = input(
            "  [?] Choose scan type (1-8)"
            " [default=1]: "
        ).strip()

        if choice == "":
            choice = "1"

        if choice in SCAN_PROFILES:
            profile = SCAN_PROFILES[choice]
            print(f"\n  [+] Selected : {profile['name']}")
            print(f"  [+] Args     : {profile['args']}")
            print(f"  [+] Est. Time: {profile['time']}")

            if profile['sudo']:
                print(
                    f"\n  [!] WARNING: '{profile['name']}'"
                    f" requires sudo/root!"
                )
                confirm = input(
                    "  [?] Continue anyway? (y/N): "
                ).strip().lower()
                if confirm != 'y':
                    print("  [*] Scan cancelled.")
                    sys.exit(0)
            print()
            return profile
        else:
            print("  [!] Invalid — enter 1 to 8")


def scan(target, scan_args=None, profile_name=None):
    print("=" * 55)
    print("    CyberPent Pro v1.0 - Scanner")
    print("=" * 55)
    print(f"[*] Target    : {target}")

    if scan_args is None:
        scan_args    = SCAN_PROFILES['1']['args']
        profile_name = SCAN_PROFILES['1']['name']

    print(f"[*] Scan Type : {profile_name}")
    print(f"[*] Nmap Args : {scan_args}")
    print("[*] Starting scan... please wait\n")

    nm = nmap.PortScanner()

    try:
        nm.scan(hosts=target, arguments=scan_args)
    except Exception as e:
        print(f"[ERROR] Scan failed: {e}")
        sys.exit(1)

    results = []

    for host in nm.all_hosts():
        print(f"[+] Host found : {host}")

        try:
            osmatch = nm[host].get('osmatch', [])
            if osmatch:
                os_name = osmatch[0].get(
                    'name', 'Unknown'
                )
                print(f"    OS Detected: {os_name}")
        except Exception:
            pass

        print(f"    {'PORT':<8} {'SERVICE':<12} "
              f"{'VERSION'}")
        print(f"    {'-'*45}")

        for proto in nm[host].all_protocols():
            ports = sorted(nm[host][proto].keys())
            for port in ports:
                state   = nm[host][proto][port]['state']
                service = nm[host][proto][port]['name']
                version = nm[host][proto][port]['version']

                if state == 'open':
                    print(f"    {port:<8} "
                          f"{service:<12} "
                          f"{version}")

                    results.append({
                        'host'   : host,
                        'port'   : port,
                        'proto'  : proto,
                        'service': service,
                        'version': version,
                        'state'  : state,
                    })

        print()

    print(f"[*] Scan complete — "
          f"{len(results)} open ports found\n")
    return results


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 scanner.py <target>")
        sys.exit(1)
    target  = sys.argv[1]
    profile = get_scan_choice()
    results = scan(
        target,
        profile['args'],
        profile['name']
    )
    for r in results:
        print(r)
