from pathlib import Path

from modules.website_reader import load_websites
from modules.certificate import analyse_certificate
from modules.tls_versions import detect_tls_versions
from modules.security_checks import identify_security_problems
from modules.report import generate_reports


def main():

    project_dir = Path(__file__).parent
    websites_file = project_dir / "data" / "websites.txt"
    reports_dir = project_dir / "reports"

    websites = load_websites(websites_file)

    if not websites:
        print("[ERROR] No websites to audit.")
        return

    all_results = []

    print("\n========================================")
    print("          TLS SECURITY AUDIT")
    print("========================================")
    print(f"Websites to audit: {len(websites)}")

    for website in websites:

        print("\n----------------------------------------")
        print(f" WEBSITE: {website}")
        print("----------------------------------------")

        # 1. Certificate analysis
        certificate = analyse_certificate(website)

        print("\n[1] CERTIFICATE ANALYSIS")

        for key, value in certificate.items():
            print(f"{key}: {value}")

        # 2. TLS version detection
        print("\n[2] TLS VERSION DETECTION")

        tls_versions = detect_tls_versions(website)

        for version, status in tls_versions.items():
            print(f"{version}: {status}")

        # 3. Security checks
        print("\n[3] SECURITY PROBLEMS")

        problems = identify_security_problems(
            certificate,
            tls_versions
        )

        if problems:
            for problem in problems:
                print(f"[WARNING] {problem}")
        else:
            print("[OK] No detected security problems.")

        # Save results for final reports
        all_results.append({
            "website": website,
            "certificate": certificate,
            "tls_versions": tls_versions,
            "problems": problems
        })

    # 4. Generate final reports
    print("\n[4] GENERATING FINAL REPORTS")

    try:
        json_file, html_file = generate_reports(
            all_results,
            reports_dir
        )

        print(f"[OK] JSON report: {json_file}")
        print(f"[OK] HTML report: {html_file}")

    except (OSError, TypeError, ValueError) as error:
        print(f"[ERROR] Report generation failed: {error}")

    print("\n========================================")
    print("             AUDIT COMPLETED")
    print("========================================")


if __name__ == "__main__":
    main()
