import requests
import time


def get_risk_level(cvss_score):
    if   cvss_score >= 9.0: return "CRITICAL"
    elif cvss_score >= 7.0: return "HIGH"
    elif cvss_score >= 4.0: return "MEDIUM"
    elif cvss_score  > 0.0: return "LOW"
    else:                   return "UNKNOWN"


def lookup_cve(service, version=""):
    keyword = service
    if version and version != "":
        keyword = f"{service} {version}"

    url = ("https://services.nvd.nist.gov"
           "/rest/json/cves/2.0")

    params = {
        'keywordSearch'  : keyword,
        'resultsPerPage' : 3
    }

    try:
        response = requests.get(
            url, params=params, timeout=10
        )

        if response.status_code != 200:
            return []

        data = response.json()

        if data['totalResults'] == 0:
            return []

        cve_list = []

        for item in data['vulnerabilities']:
            cve = item['cve']

            cve_id = cve['id']

            description = "No description"
            for desc in cve.get('descriptions', []):
                if desc['lang'] == 'en':
                    description = desc['value'][:150]
                    break

            cvss_score = 0.0
            try:
                cvss_score = (
                    cve['metrics']
                    ['cvssMetricV31'][0]
                    ['cvssData']['baseScore']
                )
            except Exception:
                try:
                    cvss_score = (
                        cve['metrics']
                        ['cvssMetricV30'][0]
                        ['cvssData']['baseScore']
                    )
                except Exception:
                    try:
                        cvss_score = (
                            cve['metrics']
                            ['cvssMetricV2'][0]
                            ['cvssData']['baseScore']
                        )
                    except Exception:
                        cvss_score = 0.0

            risk_level = get_risk_level(cvss_score)

            cve_list.append({
                'cve_id'     : cve_id,
                'cvss_score' : cvss_score,
                'risk_level' : risk_level,
                'description': description
            })

        return cve_list

    except requests.exceptions.Timeout:
        print(f"    [!] Timeout for {service}")
        return []
    except Exception as e:
        print(f"    [!] CVE error for {service}: {e}")
        return []


def lookup_all(scan_results):
    print("[*] Looking up CVEs for found services...\n")

    enriched = []

    for result in scan_results:
        service = result['service']
        version = result['version']
        port    = result['port']

        print(f"    [->] Checking {service}"
              f" (port {port})...")

        cves = lookup_cve(service, version)

        if cves:
            top = cves[0]

            if   'CRITICAL' in top['risk_level']:
                color = '\033[91m'
            elif 'HIGH'     in top['risk_level']:
                color = '\033[93m'
            elif 'MEDIUM'   in top['risk_level']:
                color = '\033[94m'
            else:
                color = '\033[92m'
            reset = '\033[0m'

            print(
                f"    [!] Found: {top['cve_id']} "
                f"| Score: {top['cvss_score']} "
                f"| {color}{top['risk_level']}{reset}"
            )

            result['cve_id']      = top['cve_id']
            result['cvss_score']  = top['cvss_score']
            result['risk_level']  = top['risk_level']
            result['description'] = top['description']
            result['all_cves']    = cves

        else:
            print(f"    [v] No CVE found for {service}")
            result['cve_id']      = 'None'
            result['cvss_score']  = 0.0
            result['risk_level']  = 'LOW'
            result['description'] = 'No known vulnerabilities'
            result['all_cves']    = []

        enriched.append(result)
        time.sleep(1)

    print()
    return enriched


if __name__ == "__main__":
    fake = [
        {'host': '192.168.1.1', 'port': 22,
         'service': 'ssh',   'version': 'OpenSSH 7.4'},
        {'host': '192.168.1.1', 'port': 80,
         'service': 'http',  'version': 'Apache 2.4.6'},
        {'host': '192.168.1.1', 'port': 3306,
         'service': 'mysql', 'version': 'MySQL 5.7'},
    ]
    results = lookup_all(fake)
    for r in results:
        print(f"\n{r['host']}:{r['port']} "
              f"→ {r['cve_id']} "
              f"({r['risk_level']})")
