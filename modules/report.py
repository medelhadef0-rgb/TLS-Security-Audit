import json
import html
from pathlib import Path
from datetime import datetime, timezone


def generate_reports(results, output_dir):

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # Generate JSON report
    json_file = output_path / "report.json"

    report_data = {
        "project": "TLS Security Audit",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_websites": len(results),
        "results": results
    }

    with open(json_file, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    # Generate HTML report
    html_file = output_path / "report.html"

    rows = []

    for result in results:

        website = html.escape(result["website"])
        certificate = result["certificate"]
        tls = result["tls_versions"]
        problems = result["problems"]

        trusted = certificate.get("trusted")
        expired = certificate.get("expired")

        if trusted and not expired:
            cert_status = "VALID"
        else:
            cert_status = "WARNING"

        tls_text = "<br>".join(
            f"{html.escape(version)}: {html.escape(status)}"
            for version, status in tls.items()
        )

        if problems:
            problems_text = "<br>".join(
                html.escape(problem) for problem in problems
            )
        else:
            problems_text = "No detected problems"

        rows.append(f"""
        <tr>
            <td>{website}</td>
            <td>{cert_status}</td>
            <td>{html.escape(str(certificate.get('issuer')))}</td>
            <td>{html.escape(str(certificate.get('not_after')))}</td>
            <td>{tls_text}</td>
            <td>{problems_text}</td>
        </tr>
        """)

    generated_at = html.escape(report_data["generated_at"])

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TLS Security Audit Report</title>

<style>
body {{
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
    margin: 0;
    padding: 30px;
}}

.container {{
    max-width: 1400px;
    margin: auto;
}}

header {{
    background: #12304a;
    color: white;
    padding: 25px;
    border-radius: 10px;
    margin-bottom: 25px;
}}

h1 {{
    margin: 0 0 10px;
}}

.summary {{
    background: white;
    padding: 20px;
    border-radius: 10px;
    margin-bottom: 25px;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
    font-size: 14px;
}}

th, td {{
    padding: 14px;
    border: 1px solid #e2e8f0;
    text-align: left;
    vertical-align: top;
}}

th {{
    background: #1e3a5f;
    color: white;
}}

tr:nth-child(even) {{
    background: #f8fafc;
}}

footer {{
    margin-top: 25px;
    color: #64748b;
}}

@media (max-width: 800px) {{
    body {{ padding: 10px; }}
    .table-container {{ overflow-x: auto; }}
    table {{ min-width: 1000px; }}
}}
</style>
</head>

<body>
<div class="container">

<header>
    <h1>TLS Security Audit</h1>
    <p>SSL/TLS Certificate and Protocol Security Analysis</p>
</header>

<div class="summary">
    <h2>Audit Summary</h2>
    <p><strong>Total websites audited:</strong> {len(results)}</p>
    <p><strong>Generated at:</strong> {generated_at}</p>
</div>

<h2>Detailed Results</h2>

<div class="table-container">
<table>
<thead>
<tr>
    <th>Website</th>
    <th>Certificate</th>
    <th>Issuer</th>
    <th>Expiration Date</th>
    <th>TLS Versions</th>
    <th>Security Problems</th>
</tr>
</thead>

<tbody>
{''.join(rows)}
</tbody>
</table>
</div>

<footer>
    <p>Generated automatically by TLS Security Audit Project.</p>
</footer>

</div>
</body>
</html>
"""

    with open(html_file, "w", encoding="utf-8") as file:
        file.write(page)

    return json_file, html_file
