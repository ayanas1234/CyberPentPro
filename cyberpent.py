import sys
import os
import time
import re
from datetime import datetime

from scanner     import scan, get_scan_choice
from cve_lookup  import lookup_all
from pdf_report  import generate
from csv_export  import export_csv
from ai_analysis import (analyze_with_ai,
                          print_ai_analysis)
from exploit     import run_exploits

# ─── COLORS ────────────────────────────────────────
RED     = '\033[91m'
GREEN   = '\033[92m'
YELLOW  = '\033[93m'
BLUE    = '\033[94m'
MAGENTA = '\033[95m'
CYAN    = '\033[96m'
WHITE   = '\033[97m'
RESET   = '\033[0m'
BOLD    = '\033[1m'
DIM     = '\033[2m'

# ─── COLORED PRINT HELPERS ─────────────────────────
def info(msg):
    print(f"{BLUE}{BOLD}[*]{RESET} {msg}")

def success(msg):
    print(f"{GREEN}{BOLD}[+]{RESET} {msg}")

def warn(msg):
    print(f"{YELLOW}{BOLD}[!]{RESET} {msg}")

def error(msg):
    print(f"{RED}{BOLD}[!]{RESET} {msg}")

def step(n, total, msg):
    print(f"\n{CYAN}{'─' * 52}{RESET}")
    print(f"{CYAN}{BOLD}[STEP {n}/{total}]{RESET} {WHITE}{BOLD}{msg}{RESET}")
    print(f"{CYAN}{'─' * 52}{RESET}")


def print_banner():
    print()
    print(f"{CYAN}{BOLD}╔══════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}                                              {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}         {RED}{BOLD}  CyberPent Pro  v1.0{RESET}                {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}          {WHITE}Internal Pentest Scanner{RESET}            {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}                                              {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}  {YELLOW}{BOLD}Features:{RESET}                                   {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}   {GREEN}v{RESET} Network & Port Scanning (8 profiles)     {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}   {GREEN}v{RESET} Automatic CVE Lookup                     {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}   {GREEN}v{RESET} Risk Score (CRITICAL/HIGH/MEDIUM/LOW)    {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}   {GREEN}v{RESET} Exploit Module (vsftpd/distcc/bindshell) {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}   {GREEN}v{RESET} AI Security Analysis (Local)             {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}   {GREEN}v{RESET} Professional PDF/CSV Report              {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}                                              {CYAN}{BOLD}║{RESET}")
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════╝{RESET}")
    print()


def print_usage():
    print(f"{YELLOW}Usage:{RESET}")
    print(f"  python3 cyberpent.py {CYAN}<target>{RESET}")
    print()
    print(f"{YELLOW}Examples:{RESET}")
    print(f"  python3 cyberpent.py {CYAN}192.168.1.1{RESET}")
    print(f"  python3 cyberpent.py {CYAN}192.168.1.0/24{RESET}")
    print()


def validate_target(target):
    pattern = (
        r'^\d{1,3}\.\d{1,3}\.\d{1,3}'
        r'\.\d{1,3}(\/\d{1,2})?$'
    )
    if not re.match(pattern, target):
        return False
    parts = target.split('/')[0].split('.')
    for part in parts:
        if int(part) > 255:
            return False
    return True


def print_summary(results, pdf_file,
                  csv_file, start_time):

    counts = {
        'CRITICAL': 0, 'HIGH': 0,
        'MEDIUM'  : 0, 'LOW' : 0
    }

    for r in results:
        risk = r.get('risk_level', '')
        if   'CRITICAL' in risk: counts['CRITICAL'] += 1
        elif 'HIGH'     in risk: counts['HIGH']     += 1
        elif 'MEDIUM'   in risk: counts['MEDIUM']   += 1
        else:                    counts['LOW']      += 1

    elapsed = round(time.time() - start_time, 1)
    hosts   = set(r['host'] for r in results)

    def row(label, value, color=WHITE):
        val_str = str(value)
        pad = 32 - len(val_str)
        print(f"{CYAN}{BOLD}║{RESET}  {DIM}{label:<14}{RESET}: "
              f"{color}{BOLD}{val_str}{RESET}"
              + " " * pad + f"{CYAN}{BOLD}║{RESET}")

    print()
    print(f"{CYAN}{BOLD}╔══════════════════════════════════════════════════╗{RESET}")
    print(f"{CYAN}{BOLD}║{RESET}     {WHITE}{BOLD}             SCAN COMPLETE               {RESET}   {CYAN}{BOLD} ║{RESET}")
    print(f"{CYAN}{BOLD}╠══════════════════════════════════════════════════╣{RESET}")
    row("Time taken",  f"{elapsed}s")
    row("Hosts found", len(hosts))
    row("Open ports",  len(results))
    print(f"{CYAN}{BOLD}╠══════════════════════════════════════════════════╣{RESET}")
    row("CRITICAL",    counts['CRITICAL'], RED)
    row("HIGH",        counts['HIGH'],     YELLOW)
    row("MEDIUM",      counts['MEDIUM'],   MAGENTA)
    row("LOW",         counts['LOW'],      GREEN)
    print(f"{CYAN}{BOLD}╠══════════════════════════════════════════════════╣{RESET}")
    row("PDF Report",  pdf_file[:28])
    row("CSV Export",  csv_file[:28])
    print(f"{CYAN}{BOLD}╚══════════════════════════════════════════════════╝{RESET}")
    print()


def main():
    print_banner()

    if len(sys.argv) < 2:
        error("No target specified")
        print()
        print_usage()
        sys.exit(1)

    target = sys.argv[1]

    if not validate_target(target):
        error(f"Invalid target '{target}'")
        error("Please enter a valid IP or range")
        print()
        print_usage()
        sys.exit(1)

    start_time = time.time()

    info(f"Target     : {CYAN}{BOLD}{target}{RESET}")
    info(f"Start time : {CYAN}{datetime.now().strftime('%H:%M:%S')}{RESET}")

    # ── STEP 1: Scan ──
    step(1, 5, "Running network scan...")
    profile      = get_scan_choice()
    scan_results = scan(
        target,
        profile['args'],
        profile['name']
    )

    if not scan_results:
        warn("No open ports found on target")
        warn("Make sure target is reachable")
        sys.exit(0)

    # ── STEP 2: CVE Lookup ──
    step(2, 5, "Looking up CVEs...")
    enriched_results = lookup_all(scan_results)

    # ── STEP 3: Exploitation ──
    step(3, 5, "Exploitation Module")

    exploit_results = {}
    exploit_choice  = input(
        f"\n  {YELLOW}{BOLD}[?]{RESET} "
        f"Run exploit module? "
        f"{DIM}(y/N){RESET}: "
    ).strip().lower()

    if exploit_choice == 'y':
        exploit_results = run_exploits(
            target, enriched_results
        )
    else:
        info("Exploitation skipped\n")

    # ── STEP 4: AI Analysis ──
    step(4, 5, "Running AI analysis...")
    ai_analysis = analyze_with_ai(
        enriched_results, target
    )
    print_ai_analysis(ai_analysis)

    # ── STEP 5: Reports ──
    step(5, 5, "Generating reports...")

    pdf_file = generate(
        enriched_results,
        target,
        ai_analysis,
        exploit_results
    )
    success(f"PDF saved : {CYAN}{pdf_file}{RESET}")

    csv_file = export_csv(enriched_results, target)
    success(f"CSV saved : {CYAN}{csv_file}{RESET}")

    print_summary(
        enriched_results,
        pdf_file,
        csv_file,
        start_time
    )


if __name__ == "__main__":
    main()
