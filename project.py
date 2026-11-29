def is_valid_timestamp(date_str, time_str):
    if len(date_str) != 10 or date_str[4] != "-" or date_str[7] != "-":
        return False
    if len(time_str) != 8 or time_str[2] != ":" or time_str[5] != ":":
        return False
    date_parts = date_str.split("-")
    time_parts = time_str.split(":")
    for part in date_parts + time_parts:
        if not part.isdigit():
            return False
    return True


def is_valid_ip(ip_str):
    #check ip is valid
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part.isdigit():
            return False
        num = int(part)
        if num < 0 or num > 255:
            return False
    return True


def load_data(filename):
    lines = []
    try:
        with open(filename, "r", encoding="utf-8") as file:
            for line in file:
                clean_line = line.strip()
                if clean_line != "":
                    lines.append(clean_line)
    except FileNotFoundError:
        print("Error: File not found", filename)
    except PermissionError:
        print("Error: Permission denied", filename)
    except OSError as err:
        print("Error reading file", filename, err)
    return lines


def parse_firewall_logs(lines):
    #parse firewall log
    valid_events = []
    malformed_count = 0

    for line in lines:
        parts = line.split()
        if len(parts) != 8:
            malformed_count += 1
            continue

        date_str = parts[0]
        time_str = parts[1]
        action = parts[2]

        if not is_valid_timestamp(date_str, time_str):
            malformed_count += 1
            continue

        if action not in ["ALLOWED", "BLOCKED"]:
            malformed_count += 1
            continue

        fields = {}
        valid_fields = True
        for token in parts[3:]:
            if "=" not in token:
                valid_fields = False
                break
            key, value = token.split("=", 1)
            if value == "":
                valid_fields = False
                break
            fields[key] = value

        if not valid_fields:
            malformed_count += 1
            continue

        required_keys = ["src", "dst", "proto", "port", "bytes"]
        missing_key = False
        for key in required_keys:
            if key not in fields:
                missing_key = True
                break

        if missing_key:
            malformed_count += 1
            continue

        if not is_valid_ip(fields["src"]) or not is_valid_ip(fields["dst"]):
            malformed_count += 1
            continue

        if not fields["port"].isdigit() or not fields["bytes"].isdigit():
            malformed_count += 1
            continue

        event = {
            "timestamp": date_str + " " + time_str,
            "action": action,
            "src": fields["src"],
            "dst": fields["dst"],
            "proto": fields["proto"],
            "port": int(fields["port"]),
            "bytes": int(fields["bytes"])
        }
        valid_events.append(event)

    return valid_events, malformed_count


def parse_auth_logs(lines):
    #parse auth log
    valid_events = []
    malformed_count = 0

    for line in lines:
        parts = line.split()
        if len(parts) != 7:
            malformed_count += 1
            continue

        date_str = parts[0]
        time_str = parts[1]
        event_type = parts[2]

        if not is_valid_timestamp(date_str, time_str):
            malformed_count += 1
            continue

        if event_type not in ["LOGIN_SUCCESS", "LOGIN_FAILED", "ACCOUNT_LOCKED", "LOGOUT"]:
            malformed_count += 1
            continue

        fields = {}
        valid_fields = True
        for token in parts[3:]:
            if "=" not in token:
                valid_fields = False
                break
            key, value = token.split("=", 1)
            if value == "":
                valid_fields = False
                break
            fields[key] = value

        if not valid_fields:
            malformed_count += 1
            continue

        required_keys = ["user", "src", "host", "method"]
        missing_key = False
        for key in required_keys:
            if key not in fields:
                missing_key = True
                break

        if missing_key:
            malformed_count += 1
            continue

        if not is_valid_ip(fields["src"]):
            malformed_count += 1
            continue

        event = {
            "timestamp": date_str + " " + time_str,
            "event": event_type,
            "user": fields["user"],
            "src": fields["src"],
            "host": fields["host"],
            "method": fields["method"]
        }
        valid_events.append(event)

    return valid_events, malformed_count


def get_top_items(counts_dict, limit=5):
    #sort high to low
    items = list(counts_dict.items())
    items.sort(key=lambda item: item[1], reverse=True)
    return items[:limit]


def analyse_data(firewall_events, auth_events, suspicious_ips):
    #analyse firewall events authentication events and ips
    allowed_count = 0
    blocked_count = 0
    unique_src_ips = []
    blocked_src_counts = {}
    blocked_port_counts = {}
    all_port_counts = {}
    suspicious_fw_hits = {}

    for event in firewall_events:
        src_ip = event["src"]
        port = event["port"]
        action = event["action"]

        if src_ip not in unique_src_ips:
            unique_src_ips.append(src_ip)

        if port in all_port_counts:
            all_port_counts[port] += 1
        else:
            all_port_counts[port] = 1

        if action == "ALLOWED":
            allowed_count += 1
        elif action == "BLOCKED":
            blocked_count += 1
            if src_ip in blocked_src_counts:
                blocked_src_counts[src_ip] += 1
            else:
                blocked_src_counts[src_ip] = 1

            if port in blocked_port_counts:
                blocked_port_counts[port] += 1
            else:
                blocked_port_counts[port] = 1

        if src_ip in suspicious_ips:
            if src_ip in suspicious_fw_hits:
                suspicious_fw_hits[src_ip] += 1
            else:
                suspicious_fw_hits[src_ip] = 1

    login_success_count = 0
    login_failed_count = 0
    account_locked_count = 0
    logout_count = 0
    failed_src_counts = {}
    failed_user_counts = {}
    locked_user_counts = {}
    suspicious_auth_hits = {}

    for event in auth_events:
        event_type = event["event"]
        src_ip = event["src"]
        user = event["user"]

        if event_type == "LOGIN_SUCCESS":
            login_success_count += 1
        elif event_type == "LOGIN_FAILED":
            login_failed_count += 1
            if src_ip in failed_src_counts:
                failed_src_counts[src_ip] += 1
            else:
                failed_src_counts[src_ip] = 1

            if user in failed_user_counts:
                failed_user_counts[user] += 1
            else:
                failed_user_counts[user] = 1
        elif event_type == "ACCOUNT_LOCKED":
            account_locked_count += 1
            if user in locked_user_counts:
                locked_user_counts[user] += 1
            else:
                locked_user_counts[user] = 1
        elif event_type == "LOGOUT":
            logout_count += 1

        if src_ip in suspicious_ips:
            if src_ip in suspicious_auth_hits:
                suspicious_auth_hits[src_ip] += 1
            else:
                suspicious_auth_hits[src_ip] = 1

    results = {
        "firewall": {
            "valid_count": len(firewall_events),
            "allowed_count": allowed_count,
            "blocked_count": blocked_count,
            "unique_src_ip_count": len(unique_src_ips),
            "top_blocked_ips": get_top_items(blocked_src_counts, 5),
            "top_blocked_ports": get_top_items(blocked_port_counts, 5),
            "top_targeted_ports": get_top_items(all_port_counts, 5),
            "suspicious_hits": get_top_items(suspicious_fw_hits, len(suspicious_ips))
        },
        "auth": {
            "valid_count": len(auth_events),
            "login_success_count": login_success_count,
            "login_failed_count": login_failed_count,
            "account_locked_count": account_locked_count,
            "logout_count": logout_count,
            "top_failed_ips": get_top_items(failed_src_counts, 5),
            "top_failed_users": get_top_items(failed_user_counts, 5),
            "locked_users": get_top_items(locked_user_counts, 5),
            "suspicious_hits": get_top_items(suspicious_auth_hits, len(suspicious_ips))
        }
    }
    return results


def calculate_risk(results):
    #calculate risk based on suspicious ips
    correlated_ips = []
    fw_ips = dict(results["firewall"]["suspicious_hits"])
    auth_ips = dict(results["auth"]["suspicious_hits"])

    for ip in fw_ips:
        if ip in auth_ips and ip not in correlated_ips:
            correlated_ips.append(ip)

    risk_summary = {
        "suspicious_fw_ip_count": len(fw_ips),
        "suspicious_auth_ip_count": len(auth_ips),
        "cross_log_correlated_ips": correlated_ips
    }
    return risk_summary


def generate_report(results, fw_malformed, auth_malformed, risk_summary):
    #format raw stats
    lines = []
    lines.append("****Investigation Summary****")
    lines.append("")
    lines.append("Firewall Log Summary")
    lines.append("Valid Events: " + str(results["firewall"]["valid_count"]))
    lines.append("Malformed Lines Skipped: " + str(fw_malformed))
    lines.append("ALLOWED Events: " + str(results["firewall"]["allowed_count"]))
    lines.append("BLOCKED Events: " + str(results["firewall"]["blocked_count"]))
    lines.append("Unique Source IPs: " + str(results["firewall"]["unique_src_ip_count"]))
    lines.append("")
    lines.append("Top Blocked Source IPs:")
    for ip, count in results["firewall"]["top_blocked_ips"]:
        lines.append("  " + ip + ": " + str(count))
    lines.append("")
    lines.append("Commonly Targeted Destination Ports:")
    for port, count in results["firewall"]["top_targeted_ports"]:
        lines.append("  Port " + str(port) + ": " + str(count))
    lines.append("")
    lines.append("Top Blocked Destination Ports:")
    for port, count in results["firewall"]["top_blocked_ports"]:
        lines.append("  Port " + str(port) + ": " + str(count))
    lines.append("")
    lines.append("Suspicious IP Matches in Firewall Log:")
    for ip, count in results["firewall"]["suspicious_hits"]:
        lines.append("  " + ip + ": " + str(count))
    lines.append("")
    lines.append("Authentication Log Summary")
    lines.append("Valid Events: " + str(results["auth"]["valid_count"]))
    lines.append("Malformed Lines Skipped: " + str(auth_malformed))
    lines.append("LOGIN_SUCCESS Events: " + str(results["auth"]["login_success_count"]))
    lines.append("LOGIN_FAILED Events: " + str(results["auth"]["login_failed_count"]))
    lines.append("ACCOUNT_LOCKED Events: " + str(results["auth"]["account_locked_count"]))
    lines.append("LOGOUT Events: " + str(results["auth"]["logout_count"]))
    lines.append("")
    lines.append("Top Failed-Login Source IPs:")
    for ip, count in results["auth"]["top_failed_ips"]:
        lines.append("  " + ip + ": " + str(count))
    lines.append("")
    lines.append("Top Targeted Usernames (Failed Logins):")
    for user, count in results["auth"]["top_failed_users"]:
        lines.append("  " + user + ": " + str(count))
    lines.append("")
    lines.append("Locked User Accounts:")
    for user, count in results["auth"]["locked_users"]:
        lines.append("  " + user + ": " + str(count))
    lines.append("")
    lines.append("Suspicious IP Matches in Authentication Log:")
    for ip, count in results["auth"]["suspicious_hits"]:
        lines.append("  " + ip + ": " + str(count))
    lines.append("")
    lines.append("Correlation Summary")
    lines.append("Suspicious IPs in Firewall Log: " + str(risk_summary["suspicious_fw_ip_count"]))
    lines.append("Suspicious IPs in Auth Log: " + str(risk_summary["suspicious_auth_ip_count"]))
    lines.append("Cross-Log Correlated Suspicious IPs: " + ", ".join(risk_summary["cross_log_correlated_ips"]))

    return "\n".join(lines)


def save_report(filename, report_text):
    try:
        with open(filename, "w", encoding="utf-8") as file:
            file.write(report_text + "\n")
    except PermissionError:
        print("Error: Permission denied when writing", filename)
    except OSError as err:
        print("Error writing file", filename, err)


def main():
    #load files
    fw_lines = load_data("firewall.log")
    auth_lines = load_data("authentication.log")
    suspicious_ips = load_data("suspicious_ips.txt")

    #parse logs
    fw_events, fw_malformed = parse_firewall_logs(fw_lines)
    auth_events, auth_malformed = parse_auth_logs(auth_lines)

    #analyze data
    results = analyse_data(fw_events, auth_events, suspicious_ips)
    risk_summary = calculate_risk(results)

    #generate report
    report_text = generate_report(results, fw_malformed, auth_malformed, risk_summary)
    print(report_text)
    save_report("investigation_summary.txt", report_text)


if __name__ == "__main__":
    main()