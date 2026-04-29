import csv
from datetime import datetime
from collections import defaultdict

LOG_FILE = "logs.csv"
ALERT_FILE = "alerts.csv"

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


def add_alert(alerts, event_time, user, ip, alert_type, base_score, description, context_reasons):
    severity = get_severity(base_score)

    alert = {
        "time": event_time.strftime(DATE_FORMAT),
        "user": user,
        "ip": ip,
        "type": alert_type,
        "severity": severity,
        "score": base_score,
        "description": description,
        "context": ", ".join(context_reasons)
    }

    alerts.append(alert)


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
            while (
                attempts[right]["time"] - attempts[left]["time"]
            ).total_seconds() > WINDOW_SECONDS:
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

                add_alert(
                    alerts,
                    event_time,
                    user,
                    ip,
                    "Possible attaque brute force",
                    score,
                    description,
                    reasons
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

                add_alert(
                    alerts,
                    event_time,
                    user,
                    ip,
                    "Succès après plusieurs échecs",
                    score,
                    description,
                    reasons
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

            description = (
                f"Connexion réussie depuis une adresse IP inconnue : {ip}."
            )

            add_alert(
                alerts,
                event_time,
                user,
                ip,
                "Connexion depuis IP inconnue",
                score,
                description,
                reasons
            )

    return alerts


def save_alerts(alerts, filename):
    if not alerts:
        print("Aucune alerte détectée.")
        return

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

    with open(filename, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)


def print_alerts(alerts):
    print("\n========== RAPPORT DE DÉTECTION ==========\n")

    if not alerts:
        print("Aucune activité suspecte détectée.")
        return

    for alert in alerts:
        print("------------------------------------------")
        print(f"Date       : {alert['time']}")
        print(f"Utilisateur: {alert['user']}")
        print(f"IP         : {alert['ip']}")
        print(f"Type       : {alert['type']}")
        print(f"Gravité    : {alert['severity']}")
        print(f"Score      : {alert['score']}")
        print(f"Description: {alert['description']}")
        print(f"Contexte   : {alert['context']}")

    print("------------------------------------------")
    print(f"\nNombre total d'alertes : {len(alerts)}")
    print(f"Les alertes sont enregistrées dans : {ALERT_FILE}")


def main():
    logs = load_logs(LOG_FILE)

    alerts = []

    alerts.extend(detect_bruteforce(logs))
    alerts.extend(detect_success_after_failures(logs))
    alerts.extend(detect_unknown_success(logs))

    alerts.sort(key=lambda x: x["score"], reverse=True)

    print_alerts(alerts)
    save_alerts(alerts, ALERT_FILE)


if __name__ == "__main__":
    main()