REMEDIATION = {
    'ftp': {
        'risk_desc': (
            "FTP transmet les credentials en clair. "
            "Attaque man-in-the-middle possible."
        ),
        'fix': (
            "sudo systemctl stop vsftpd\n"
            "    sudo systemctl disable vsftpd\n"
            "    sudo ufw deny 21\n"
            "    # Remplacer par SFTP:\n"
            "    sudo apt install openssh-server"
        )
    },
    'ssh': {
        'risk_desc': (
            "Version SSH obsolete. "
            "Brute-force ou exploits possibles."
        ),
        'fix': (
            "sudo apt update && "
            "sudo apt upgrade openssh-server\n"
            "    # Désactiver root login:\n"
            "    # PermitRootLogin no dans sshd_config\n"
            "    # PasswordAuthentication no"
        )
    },
    'telnet': {
        'risk_desc': (
            "Telnet transmet mots de passe en clair. "
            "Interception triviale sur le réseau."
        ),
        'fix': (
            "sudo systemctl stop telnet\n"
            "    sudo systemctl disable telnet\n"
            "    sudo ufw deny 23\n"
            "    # Utiliser SSH uniquement"
        )
    },
    'smtp': {
        'risk_desc': (
            "Service SMTP non patché. "
            "Exécution de commandes distantes possible."
        ),
        'fix': (
            "sudo apt update && "
            "sudo apt upgrade postfix\n"
            "    # Si inutilisé:\n"
            "    sudo systemctl disable postfix\n"
            "    sudo ufw deny 25"
        )
    },
    'http': {
        'risk_desc': (
            "Serveur web non chiffré. "
            "Man-in-the-middle et exploits web."
        ),
        'fix': (
            "sudo apt upgrade apache2\n"
            "    # Activer HTTPS:\n"
            "    sudo a2enmod ssl\n"
            "    sudo ufw deny 80\n"
            "    sudo ufw allow 443"
        )
    },
    'mysql': {
        'risk_desc': (
            "Base de données exposée sur le réseau. "
            "Accès non autorisé possible."
        ),
        'fix': (
            "sudo ufw deny 3306\n"
            "    # Lier MySQL au localhost:\n"
            "    # bind-address = 127.0.0.1\n"
            "    # dans /etc/mysql/mysql.conf.d/mysqld.cnf\n"
            "    sudo systemctl restart mysql"
        )
    },
    'vnc': {
        'risk_desc': (
            "VNC exposé permet accès bureau distant. "
            "Authentification faible possible."
        ),
        'fix': (
            "sudo ufw deny 5900\n"
            "    # Si nécessaire, utiliser SSH tunnel:\n"
            "    # ssh -L 5900:localhost:5900 user@host"
        )
    },
    'rpcbind': {
        'risk_desc': (
            "RPC portmapper expose services internes. "
            "Utilisable pour amplification d'attaques."
        ),
        'fix': (
            "sudo systemctl stop rpcbind\n"
            "    sudo systemctl disable rpcbind\n"
            "    sudo ufw deny 111"
        )
    },
    'exec': {
        'risk_desc': (
            "CRITIQUE: rexec permet exécution "
            "de commandes distantes sans authentification."
        ),
        'fix': (
            "URGENT - Bloquer immédiatement:\n"
            "    sudo ufw deny 512\n"
            "    sudo iptables -A INPUT -p tcp "
            "--dport 512 -j DROP"
        )
    },
    'login': {
        'risk_desc': (
            "rlogin permet connexion distante "
            "sans authentification forte."
        ),
        'fix': (
            "sudo ufw deny 513\n"
            "    # Commenter 'login' dans /etc/inetd.conf\n"
            "    sudo systemctl restart inetd"
        )
    },
    'netbios-ssn': {
        'risk_desc': (
            "NetBIOS/SMB expose partages réseau. "
            "Vulnérable EternalBlue et similaires."
        ),
        'fix': (
            "sudo ufw deny 139\n"
            "    sudo ufw deny 445\n"
            "    # Désactiver SMBv1"
        )
    },
    'nfs': {
        'risk_desc': (
            "NFS peut exposer des partages "
            "sans authentification."
        ),
        'fix': (
            "sudo ufw deny 2049\n"
            "    # Restreindre dans /etc/exports\n"
            "    sudo exportfs -ra"
        )
    },
    'bindshell': {
        'risk_desc': (
            "BACKDOOR DÉTECTÉ: Port 1524 donne "
            "accès root immédiat sans authentification."
        ),
        'fix': (
            "URGENCE - Fermer immédiatement:\n"
            "    sudo ufw deny 1524\n"
            "    sudo iptables -A INPUT -p tcp "
            "--dport 1524 -j DROP\n"
            "    # Investiguer le système"
        )
    },
    'distccd': {
        'risk_desc': (
            "Distcc daemon permet exécution "
            "de code distant sans authentification."
        ),
        'fix': (
            "sudo systemctl stop distccd\n"
            "    sudo systemctl disable distccd\n"
            "    sudo ufw deny 3632"
        )
    },
    'irc': {
        'risk_desc': (
            "Service IRC peut servir de canal "
            "command-and-control pour malware."
        ),
        'fix': (
            "sudo ufw deny 6667\n"
            "    sudo ufw deny 6697\n"
            "    sudo systemctl stop ircd"
        )
    },
    'X11': {
        'risk_desc': (
            "X11 exposé permet capture d'écran "
            "et injection de frappes clavier."
        ),
        'fix': (
            "sudo ufw deny 6000\n"
            "    # X11Forwarding no dans sshd_config"
        )
    },
}

DEFAULT_REMEDIATION = {
    'risk_desc': (
        "Service exposé avec vulnérabilité connue. "
        "Accès non autorisé possible."
    ),
    'fix': (
        "sudo apt update && sudo apt upgrade\n"
        "    # Si inutilisé:\n"
        "    sudo ufw deny {port}\n"
        "    sudo systemctl disable <service>"
    )
}


def analyze_with_ai(scan_results, target):
    print("[*] Generating security analysis...")

    total  = len(scan_results)
    counts = {
        'CRITICAL': 0, 'HIGH': 0,
        'MEDIUM'  : 0, 'LOW' : 0
    }

    for r in scan_results:
        risk = str(r.get('risk_level', '')).upper()
        if   'CRITICAL' in risk: counts['CRITICAL'] += 1
        elif 'HIGH'     in risk: counts['HIGH']     += 1
        elif 'MEDIUM'   in risk: counts['MEDIUM']   += 1
        else                   : counts['LOW']      += 1

    vuln_results = [
        r for r in scan_results
        if r.get('cve_id', 'None') != 'None'
    ]

    vuln_results.sort(
        key=lambda x: x.get('cvss_score', 0),
        reverse=True
    )

    if   counts['CRITICAL'] > 0: overall = 'CRITICAL'
    elif counts['HIGH']     > 0: overall = 'HIGH'
    elif counts['MEDIUM']   > 0: overall = 'MEDIUM'
    else                       : overall = 'LOW'

    lines = []

    lines.append("=" * 55)
    lines.append("       SECURITY ANALYSIS REPORT")
    lines.append("=" * 55)
    lines.append(f"Target : {target}")
    lines.append(f"Ports  : {total} open")
    lines.append(
        f"Risk   : {counts['CRITICAL']} CRITICAL | "
        f"{counts['HIGH']} HIGH | "
        f"{counts['MEDIUM']} MEDIUM | "
        f"{counts['LOW']} LOW"
    )
    lines.append("=" * 55)

    lines.append("\nEXECUTIVE SUMMARY:")
    lines.append("-" * 40)
    if counts['CRITICAL'] > 0:
        lines.append(
            f"Target {target} is CRITICALLY EXPOSED. "
            f"{counts['CRITICAL']} critical and "
            f"{counts['HIGH']} high severity "
            f"vulnerabilities detected. "
            f"Immediate action required."
        )
    elif counts['HIGH'] > 0:
        lines.append(
            f"Target {target} presents HIGH risk. "
            f"{counts['HIGH']} high severity "
            f"vulnerabilities require urgent attention."
        )
    else:
        lines.append(
            f"Target {target} presents MODERATE risk. "
            f"{counts['MEDIUM']} medium severity "
            f"vulnerabilities detected."
        )

    if vuln_results:
        lines.append("\nVULNERABILITY ANALYSIS:")
        lines.append("-" * 40)

        for r in vuln_results:
            service = r.get('service', 'unknown')
            port    = r.get('port',    '?')
            cve     = r.get('cve_id',  'N/A')
            score   = r.get('cvss_score', 0)
            risk    = str(
                r.get('risk_level', '')
            ).upper()
            version = r.get('version', '')

            rem = REMEDIATION.get(
                service.lower(),
                DEFAULT_REMEDIATION
            )

            lines.append(
                f"\n[{risk}] Port {port} "
                f"({service.upper()}) "
                f"| CVE: {cve} | CVSS: {score}"
            )
            if version:
                lines.append(
                    f"  Version : {version}"
                )
            lines.append(
                f"  RISK    : {rem['risk_desc']}"
            )
            lines.append(
                f"  FIX     :\n"
                f"    {rem['fix']}"
            )

    lines.append("\nPRIORITY ACTIONS:")
    lines.append("-" * 40)

    priority = [
        r for r in vuln_results
        if 'CRITICAL' in str(
            r.get('risk_level', '')
        ).upper()
        or r.get('cvss_score', 0) >= 9.0
    ]
    if not priority:
        priority = vuln_results[:3]

    for i, r in enumerate(priority[:5], 1):
        service  = r.get('service', 'unknown')
        port     = r.get('port',    '?')
        rem      = REMEDIATION.get(
            service.lower(), DEFAULT_REMEDIATION
        )
        fix_line = rem['fix'].split('\n')[0].strip()
        lines.append(
            f"{i}. Port {port} "
            f"({service.upper()}): {fix_line}"
        )

    services = [
        r.get('service', '').lower()
        for r in scan_results
    ]

    lines.append("\nSECURITY HARDENING:")
    lines.append("-" * 40)

    hardening = []
    hardening.append(
        "Enable firewall:\n"
        "  sudo ufw enable\n"
        "  sudo ufw default deny incoming"
    )

    if any(s in services
           for s in ['telnet', 'ftp',
                     'exec', 'login']):
        hardening.append(
            "Disable legacy protocols:\n"
            "  sudo apt remove telnet ftp\n"
            "  Use SSH for all remote access"
        )

    if 'mysql' in services:
        hardening.append(
            "Secure database:\n"
            "  sudo mysql_secure_installation"
        )

    hardening.append(
        "Update ALL packages:\n"
        "  sudo apt update && "
        "sudo apt upgrade -y"
    )

    for i, h in enumerate(hardening, 1):
        lines.append(f"{i}. {h}")

    lines.append("\n" + "=" * 55)
    lines.append(f"OVERALL RISK LEVEL: {overall}")
    lines.append("=" * 55)

    analysis = '\n'.join(lines)
    print("[+] Security analysis complete!\n")
    return analysis


def print_ai_analysis(analysis):
    if not analysis:
        return
    print()
    print("╔══════════════════════════════════════════════╗")
    print("║         AI SECURITY ANALYSIS                 ║")
    print("║         powered by CyberPent Pro             ║")
    print("╚══════════════════════════════════════════════╝")
    print()
    print(analysis)
    print()
    print("-" * 55)
