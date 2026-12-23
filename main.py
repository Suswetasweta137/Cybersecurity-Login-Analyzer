
from collections import Counter
from datetime import datetime

def analyze_logs(filename):
    failed_attempts = Counter()
    successful_attempts = 0
    total_entries = 0

    print("\n===== LOGIN SECURITY LOG ANALYZER =====")

    try:
        with open(filename, "r") as file:
            logs = file.readlines()

        total_entries = len(logs)

        for line in logs:
            parts = line.strip().split(",")

            if len(parts) < 4:
                continue

            username = parts[1]
            ip_address = parts[2]
            status = parts[3]

            if status == "FAILED":
                failed_attempts[ip_address] += 1

            elif status == "SUCCESS":
                successful_attempts += 1

        suspicious_ips = []

        for ip, count in failed_attempts.items():
            if count >= 3:
                suspicious_ips.append(ip)

        report = []
        report.append("===== SECURITY ANALYSIS REPORT =====")
        report.append("Report Date: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
        report.append("Total Log Entries: " + str(total_entries))
        report.append("Successful Logins: " + str(successful_attempts))
        report.append("Failed Logins: " + str(sum(failed_attempts.values())))
        report.append("\nFailed Login Details:")

        for ip, count in failed_attempts.items():
            report.append(ip + " : " + str(count) + " failed attempts")

        report.append("\nSuspicious IP Addresses:")

        if suspicious_ips:
            for ip in suspicious_ips:
                report.append("WARNING: " + ip + " has suspicious login activity")
        else:
            report.append("No suspicious activity detected.")

        print("\n".join(report))

        with open("security_report.txt", "w") as report_file:
            report_file.write("\n".join(report))

        print("\nSecurity report saved successfully!")

    except FileNotFoundError:
        print("Error: Log file not found.")

if __name__ == "__main__":
    analyze_logs("login_logs.txt")
