import csv
import os
from datetime import datetime


def export_csv(scan_results, target):
    os.makedirs('reports', exist_ok=True)

    now      = datetime.now()
    filename = (
        f"reports/pentest_report_"
        f"{now.strftime('%Y-%m-%d_%H-%M')}.csv"
    )

    fieldnames = [
        'host', 'port', 'protocol',
        'service', 'version',
        'cve_id', 'cvss_score',
        'risk_level', 'description'
    ]

    with open(filename, 'w',
              newline='',
              encoding='utf-8') as csvfile:

        writer = csv.DictWriter(
            csvfile, fieldnames=fieldnames
        )
        writer.writeheader()

        for r in scan_results:
            writer.writerow({
                'host'       : r.get('host',        'N/A'),
                'port'       : r.get('port',        'N/A'),
                'protocol'   : r.get('proto',       'tcp'),
                'service'    : r.get('service',     'N/A'),
                'version'    : r.get('version',     'N/A'),
                'cve_id'     : r.get('cve_id',      'None'),
                'cvss_score' : r.get('cvss_score',   0.0),
                'risk_level' : r.get('risk_level',  'LOW'),
                'description': r.get('description', 'N/A'),
            })

    return filename
