import os
import re
import time
import logging
import smtplib
from collections import deque
from email.message import EmailMessage
from datetime import datetime


LOG_FILE = "sample_logs/auth.log"
ALERT_LOG_FILE = "alerts.log"

PATTERNS = [
    r"failed",
    r"invalid",
    r"unauthorized",
    r"error",
    r"denied",
    r"403",
    r"401"
]

THRESHOLD = 5
TIME_WINDOW = 10


logging.basicConfig(
    filename=ALERT_LOG_FILE,
    level=logging.WARNING,
    format="%(asctime)s - %(levelname)s - %(message)s"
)


suspicious_events = deque()


def is_valid_log_line(line):
    """Check whether a log line contains usable text."""

    return bool(line and line.strip())


def detect_suspicious_activity(line):
    """Detect suspicious activity using regular expressions."""

    for pattern in PATTERNS:
        if re.search(pattern, line, re.IGNORECASE):
            return True

    return False


def get_category(line):
    """Classify the suspicious event as Security or System."""

    security_patterns = [
        r"failed",
        r"invalid",
        r"unauthorized",
        r"401",
        r"403"
    ]

    for pattern in security_patterns:
        if re.search(pattern, line, re.IGNORECASE):
            return "Security"

    return "System"


def create_alert_message(line):
    """Create an alert containing timestamp, log line and category."""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    category = get_category(line)

    return (
        f"Timestamp: {timestamp}\n"
        f"Category: {category}\n"
        f"Log line: {line.strip()}"
    )


def send_email_alert(subject, message):
    """Send an optional SMTP email alert."""

    smtp_server = os.getenv("SMTP_SERVER")
    smtp_port = os.getenv("SMTP_PORT")
    sender_email = os.getenv("ALERT_EMAIL")
    sender_password = os.getenv("ALERT_EMAIL_PASSWORD")
    receiver_email = os.getenv("ALERT_RECEIVER")

    if not all([
        smtp_server,
        smtp_port,
        sender_email,
        sender_password,
        receiver_email
    ]):
        return

    try:
        smtp_port = int(smtp_port)

        email = EmailMessage()
        email["Subject"] = subject
        email["From"] = sender_email
        email["To"] = receiver_email
        email.set_content(message)

        with smtplib.SMTP(smtp_server, smtp_port) as server:
            server.starttls()
            server.login(sender_email, sender_password)
            server.send_message(email)

        logging.info("Email alert sent successfully.")

    except (smtplib.SMTPException, ValueError) as error:
        logging.error(f"Email alert failed: {error}")
        print(f"[EMAIL ERROR] Unable to send email alert: {error}")


def generate_alert(line):
    """Generate console, log and optional email alerts."""

    message = create_alert_message(line)

    print("\n[ALERT]")
    print(message)

    logging.warning(message.replace("\n", " | "))

    send_email_alert(
        "Security Alert - Suspicious Activity",
        message
    )


def check_threshold():
    """Check for repeated suspicious activity within the time window."""

    current_time = time.time()

    while suspicious_events:
        if current_time - suspicious_events[0] > TIME_WINDOW:
            suspicious_events.popleft()
        else:
            break

    if len(suspicious_events) >= THRESHOLD:

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        message = (
            f"Timestamp: {timestamp}\n"
            f"Category: Security\n"
            f"{THRESHOLD} suspicious events detected "
            f"within {TIME_WINDOW} seconds."
        )

        print("\n[HIGH PRIORITY]")
        print(message)

        logging.warning(
            "HIGH PRIORITY ALERT | " + message.replace("\n", " | ")
        )

        send_email_alert(
            "HIGH PRIORITY Security Alert",
            message
        )

        suspicious_events.clear()


def monitor_log():
    """Continuously monitor only new log entries."""

    if not os.path.exists(LOG_FILE):
        print(f"Error: Log file not found: {LOG_FILE}")
        return

    try:
        with open(LOG_FILE, "r") as log_file:

            # Start monitoring from the end of the existing file.
            log_file.seek(0, 2)

            print(f"Monitoring: {LOG_FILE}")
            print("Waiting for new log entries...")
            print("Threshold: 5 suspicious events within 10 seconds.")
            print("Press Ctrl+C to stop.\n")

            while True:

                line = log_file.readline()

                if not line:
                    time.sleep(1)
                    continue

                if not is_valid_log_line(line):
                    logging.info(
                        "Ignored empty or malformed log line."
                    )
                    continue

                if detect_suspicious_activity(line):

                    suspicious_events.append(time.time())

                    generate_alert(line)

                    check_threshold()

    except PermissionError:
        print("Error: Permission denied while accessing the log file.")

    except KeyboardInterrupt:
        print("\nLog monitoring stopped.")

    except Exception as error:
        print(f"Error while monitoring log file: {error}")
        logging.error(f"Monitoring error: {error}")


if __name__ == "__main__":
    monitor_log()