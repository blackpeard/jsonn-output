import json
from pathlib import Path

# === Input/Output ===
INPUT_JSON = "trivy.json"
OUTPUT_FILE = "trivy_hacker_report.html"

# === Load JSON ===
with open(INPUT_JSON, "rb") as f:
    raw = f.read()
try:
    data = json.loads(raw.decode("utf-8"))
except UnicodeDecodeError:
    data = json.loads(raw.decode("utf-16"))

# === Extract vulnerabilities ===
vulnerabilities = []
for result in data.get("Results", []):
    for vuln in result.get("Vulnerabilities", []):
        vulnerabilities.append({
            "Severity": vuln.get("Severity", "UNKNOWN"),
            "VulnerabilityID": vuln.get("VulnerabilityID", ""),
            "PkgName": vuln.get("PkgName", ""),
            "InstalledVersion": vuln.get("InstalledVersion", ""),
            "FixedVersion": vuln.get("FixedVersion", ""),
            "Title": vuln.get("Title", ""),
            "Description": vuln.get("Description", ""),
            "References": ", ".join(vuln.get("References", []))
        })

# === Count severities ===
severity_levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
severity_counts = {s: 0 for s in severity_levels}
for v in vulnerabilities:
    severity_counts[v["Severity"]] = severity_counts.get(v["Severity"], 0) + 1
total_vulns = sum(severity_counts.values())

# === HTML Report ===
html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Nangia SCA&SBOM Report</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<link rel="stylesheet" type="text/css" href="https://cdn.datatables.net/1.13.6/css/dataTables.bootstrap5.min.css"/>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2"></script>
<script src="https://code.jquery.com/jquery-3.7.0.min.js"></script>
<script src="https://cdn.datatables.net/1.13.6/js/jquery.dataTables.min.js"></script>
<script src="https://cdn.datatables.net/1.13.6/js/dataTables.bootstrap5.min.js"></script>

<style>
/* Hacker Theme */
body {{
    background-color: #0f0f0f;
    color: #00ff99;
    font-family: 'Courier New', Courier, monospace;
}}
h2, h5, h3 {{
    text-shadow: 0 0 5px #00ff99;
}}
.card-severity {{
    text-align: center;
    padding: 15px;
    border-radius: 8px;
    margin-bottom: 15px;
    border: 2px solid #00ff99;
    box-shadow: 0 0 15px #00ff99;
}}
.critical {{ background: #330000; color:#ff3333; }}
.high {{ background: #332200; color:#ff9933; }}
.medium {{ background: #333300; color:#ffff33; }}
.low {{ background: #003300; color:#33ff33; }}
.unknown {{ background: #222222; color:#aaaaaa; }}
.chart-container {{
    width: 40%;
    margin:auto;
}}
table.dataTable thead th {{
    background-color: #111111 !important;
    color: #00ff99 !important;
    border-bottom: 2px solid #00ff99;
}}
table.dataTable tbody td {{
    color: #00ff99;      /* neon green text */
    background-color: #111; /* dark background for high contrast */
}}
table.dataTable tbody tr:nth-child(even) {{
    background-color: 
}}
.critical-row {{ background-color: #330000 !important; color: #ff3333 !important; }}
.high-row {{ background-color: #332200 !important; color: #ff9933 !important; }}
.medium-row {{ background-color: #333300 !important; color: #ffff33 !important; }}
.low-row {{ background-color: #003300 !important; color: #33ff33 !important; }}
.unknown-row {{ background-color: #111111 !important; color: #aaaaaa !important; }}
a {{ color: #00ff99; text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="container mt-4">
    <h2 class="text-center mb-4">💀 Nangia Dashboard for SCA&SBOM</h2>

    <div class="row text-center mb-4">
        <div class="col card-severity critical">
            <h5>CRITICAL</h5>
            <h3>{severity_counts['CRITICAL']}</h3>
        </div>
        <div class="col card-severity high">
            <h5>HIGH</h5>
            <h3>{severity_counts['HIGH']}</h3>
        </div>
        <div class="col card-severity medium">
            <h5>MEDIUM</h5>
            <h3>{severity_counts['MEDIUM']}</h3>
        </div>
        <div class="col card-severity low">
            <h5>LOW</h5>
            <h3>{severity_counts['LOW']}</h3>
        </div>
        <div class="col card-severity unknown">
            <h5>UNKNOWN</h5>
            <h3>{severity_counts['UNKNOWN']}</h3>
        </div>
    </div>

    <div class="chart-container mt-4 mb-4">
        <canvas id="severityChart"></canvas>
    </div>

    <div class="table-responsive">
        <table id="vulnTable" class="table table-striped table-hover">
            <thead class="table-dark">
                <tr>
                    <th>Severity</th>
                    <th>Vulnerability ID</th>
                    <th>Package</th>
                    <th>Installed</th>
                    <th>Fixed</th>
                    <th>Title</th>
                    <th>Description</th>
                    <th>References</th>
                </tr>
            </thead>
            <tbody>
"""

# Add vulnerabilities with row colors
for v in vulnerabilities:
    row_class = v['Severity'].lower() + '-row'
    html_content += f"""
<tr class="{row_class}">
    <td>{v['Severity']}</td>
    <td>{v['VulnerabilityID']}</td>
    <td>{v['PkgName']}</td>
    <td>{v['InstalledVersion']}</td>
    <td>{v['FixedVersion']}</td>
    <td>{v['Title']}</td>
    <td>{v['Description'][:200]}...</td>
    <td><a href="{v['References'].split(', ')[0]}" target="_blank">Link</a></td>
</tr>
"""

html_content += f"""
            </tbody>
        </table>
    </div>
</div>

<script>
// Hacker-style chart
const ctx = document.getElementById('severityChart').getContext('2d');

const gradientCritical = ctx.createLinearGradient(0,0,0,400);
gradientCritical.addColorStop(0,'#ff3333'); gradientCritical.addColorStop(1,'#660000');
const gradientHigh = ctx.createLinearGradient(0,0,0,400);
gradientHigh.addColorStop(0,'#ff9933'); gradientHigh.addColorStop(1,'#664400');
const gradientMedium = ctx.createLinearGradient(0,0,0,400);
gradientMedium.addColorStop(0,'#ffff33'); gradientMedium.addColorStop(1,'#666600');
const gradientLow = ctx.createLinearGradient(0,0,0,400);
gradientLow.addColorStop(0,'#33ff33'); gradientLow.addColorStop(1,'#006600');
const gradientUnknown = ctx.createLinearGradient(0,0,0,400);
gradientUnknown.addColorStop(0,'#aaaaaa'); gradientUnknown.addColorStop(1,'#222222');

new Chart(ctx, {{
    type: 'doughnut',
    plugins: [ChartDataLabels],
    data: {{
        labels: ['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'],
        datasets: [{{
            data: [{severity_counts['CRITICAL']},{severity_counts['HIGH']},{severity_counts['MEDIUM']},{severity_counts['LOW']},{severity_counts['UNKNOWN']}],
            backgroundColor: [gradientCritical, gradientHigh, gradientMedium, gradientLow, gradientUnknown],
            borderColor: '#00ff99',
            borderWidth: 2,
            hoverOffset: 15
        }}]
    }},
    options: {{
        responsive: true,
        cutout: '60%',
        rotation: -90,
        plugins: {{
            legend: {{ position: 'bottom', labels: {{ color:'#00ff99' }} }},
            title: {{ display: true, text: 'Vulnerability Severity Distribution', color:'#00ff99', font: {{ size: 20 }} }},
            datalabels: {{
                color: '#00ff99',
                font: {{ weight: 'bold', size: 14 }},
                formatter: (value, context) => {{
                    const total = context.chart.data.datasets[0].data.reduce((a,b)=>a+b,0);
                    const percent = total === 0 ? 0 : Math.round((value/total)*100);
                    return value + ' (' + percent + '%)';
                }}
            }},
            tooltip: {{
                bodyColor: '#00ff99',
                backgroundColor: '#111',
                callbacks: {{
                    label: function(context) {{
                        const total = context.dataset.data.reduce((a,b)=>a+b,0);
                        const percent = total === 0 ? 0 : Math.round((context.raw/total)*100);
                        return context.label + ': ' + context.raw + ' (' + percent + '%)';
                    }}
                }}
            }}
        }}
    }}
}});

// DataTable initialization
$(document).ready(function() {{
    $('#vulnTable').DataTable({{
        "pageLength": 10,
        "lengthMenu": [5,10,25,50,100],
        "order": [[0, "asc"]],
        "language": {{
            "search": "_INPUT_",
            "searchPlaceholder": "Search vulnerabilities..."
        }}
    }});
}});
</script>
</body>
</html>
"""

# Save HTML
Path(OUTPUT_FILE).write_text(html_content, encoding="utf-8")
print(f"[+] Hacker-style report generated: {OUTPUT_FILE}")
