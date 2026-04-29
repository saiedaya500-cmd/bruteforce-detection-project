import csv
from datetime import datetime
from collections import defaultdict

DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

FAILED_THRESHOLD = 5
WINDOW_SECONDS = 120
SUCCESS_AFTER_FAILURE_WINDOW = 300

TRUSTED_IPS = {
    "192.168.1.10",
    "192.168.1.11",
    "192.168.1.12",
    "192.168.1.15"
}

SENSITIVE_USERS = {
    "admin",
    "root"
}


def load_logs(filename):
    logs = []

    with open(filename, "r", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        for row in reader:
            row["time"] = datetime.strptime(row["time"], DATE_FORMAT)
            row["status"] = row["status"].lower()
            logs.append(row)

    logs.sort(key=lambda x: x["time"])
    return logs


def get_context_score(user, ip, event_time):
    score = 0
    reasons = []

    if ip not in TRUSTED_IPS:
        score += 20
        reasons.append("IP inconnue")

    if user in SENSITIVE_USERS:
        score += 15
        reasons.append("Compte sensible")

    if event_time.hour < 6 or event_time.hour >= 22:
        score += 15
        reasons.append("Heure inhabituelle")

    return score, reasons


def get_severity(score):
    if score >= 90:
        return "CRITIQUE"
    elif score >= 70:
        return "ÉLEVÉ"
    elif score >= 40:
        return "MOYEN"
    else:
        return "FAIBLE"


def create_alert(event_time, user, ip, alert_type, score, description, context_reasons):
    return {
        "time": event_time.strftime(DATE_FORMAT),
        "user": user,
        "ip": ip,
        "type": alert_type,
        "severity": get_severity(score),
        "score": score,
        "description": description,
        "context": ", ".join(context_reasons)
    }


def detect_bruteforce(logs):
    alerts = []
    failed_attempts = defaultdict(list)

    for log in logs:
        if log["status"] == "failed":
            key = (log["user"], log["ip"])
            failed_attempts[key].append(log)

    for (user, ip), attempts in failed_attempts.items():
        left = 0

        for right in range(len(attempts)):
            while (attempts[right]["time"] - attempts[left]["time"]).total_seconds() > WINDOW_SECONDS:
                left += 1

            count = right - left + 1

            if count >= FAILED_THRESHOLD:
                event_time = attempts[right]["time"]
                context_score, reasons = get_context_score(user, ip, event_time)
                score = 50 + context_score

                description = (
                    f"{count} tentatives échouées détectées en moins de "
                    f"{WINDOW_SECONDS} secondes pour l'utilisateur {user}."
                )

                alerts.append(
                    create_alert(
                        event_time,
                        user,
                        ip,
                        "Possible attaque brute force",
                        score,
                        description,
                        reasons
                    )
                )

                break

    return alerts


def detect_success_after_failures(logs):
    alerts = []
    failed_attempts = defaultdict(list)

    for log in logs:
        if log["status"] == "failed":
            key = (log["user"], log["ip"])
            failed_attempts[key].append(log)

    for log in logs:
        if log["status"] == "success":
            user = log["user"]
            ip = log["ip"]
            event_time = log["time"]

            key = (user, ip)
            recent_failures = []

            for failed_log in failed_attempts[key]:
                difference = (event_time - failed_log["time"]).total_seconds()

                if 0 <= difference <= SUCCESS_AFTER_FAILURE_WINDOW:
                    recent_failures.append(failed_log)

            if len(recent_failures) >= 3:
                context_score, reasons = get_context_score(user, ip, event_time)
                score = 70 + context_score

                description = (
                    f"Connexion réussie après {len(recent_failures)} échecs. "
                    f"Cela peut indiquer qu'un mot de passe a été trouvé."
                )

                alerts.append(
                    create_alert(
                        event_time,
                        user,
                        ip,
                        "Succès après plusieurs échecs",
                        score,
                        description,
                        reasons
                    )
                )

    return alerts


def detect_unknown_success(logs):
    alerts = []

    for log in logs:
        if log["status"] == "success" and log["ip"] not in TRUSTED_IPS:
            user = log["user"]
            ip = log["ip"]
            event_time = log["time"]

            context_score, reasons = get_context_score(user, ip, event_time)
            score = 35 + context_score

            description = f"Connexion réussie depuis une adresse IP inconnue : {ip}."

            alerts.append(
                create_alert(
                    event_time,
                    user,
                    ip,
                    "Connexion depuis IP inconnue",
                    score,
                    description,
                    reasons
                )
            )

    return alerts


def analyze_logs(log_file):
    logs = load_logs(log_file)

    alerts = []
    alerts.extend(detect_bruteforce(logs))
    alerts.extend(detect_success_after_failures(logs))
    alerts.extend(detect_unknown_success(logs))

    alerts.sort(key=lambda x: x["score"], reverse=True)
    return alerts


def save_alerts(alerts, output_file):
    fieldnames = [
        "time",
        "user",
        "ip",
        "type",
        "severity",
        "score",
        "description",
        "context"
    ]

    with open(output_file, "w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)