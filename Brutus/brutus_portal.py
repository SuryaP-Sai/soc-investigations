import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

# ---------------- Patterns ----------------
failed   = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
accepted = re.compile(r"sshd\[(\d+)\]: Accepted password for (\S+) from (\S+) port (\d+)")
closed   = re.compile(r"sshd\[(\d+)\]: pam_unix\(sshd:session\): session closed")
useradd  = re.compile(r"new user: name=([^,]+), UID=(\d+).*?from=(\S+)")
usermod  = re.compile(r"usermod\[\d+\]: add '([^']+)' to group '([^']+)'")
sudo_cmd = re.compile(r"sudo:\s+(\S+) : .*?USER=(\S+) ; COMMAND=(.+)$")

PRIVILEGED = ("sudo", "wheel", "admin")


# ---------------- Parse the log once ----------------
def parse(path, year):
    data = {
        "failed_per_ip": Counter(),               # ip -> number of failed logins
        "users_per_ip": defaultdict(Counter),     # ip -> {username: attempts}
        "sessions": [],                           # finished and open sessions
        "new_users": [],                          # (time, user, uid, origin)
        "group_adds": [],                         # (time, user, group)
        "sudo": [],                               # (time, user, run_as, command)
    }
    open_sessions = {}                            # pid -> (login_time, user, ip, port)

    with open(path, errors="replace") as f:
        for line in f:
            try:
                stamp = " ".join(line.split()[:3])
                time = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
            except ValueError:
                continue                          # skip blank or odd lines

            m = failed.search(line)
            if m:
                user, ip = m.groups()
                data["failed_per_ip"][ip] += 1
                data["users_per_ip"][ip][user] += 1

            m = accepted.search(line)
            if m:
                pid, user, ip, port = m.groups()
                open_sessions[pid] = (time, user, ip, port)

            m = closed.search(line)
            if m:
                pid = m.group(1)
                if pid in open_sessions:
                    start, user, ip, port = open_sessions.pop(pid)
                    secs = (time - start).total_seconds()
                    label = "TOOL CHECK" if secs <= 2 else "INTERACTIVE"
                    data["sessions"].append((start, time, user, ip, pid, secs, label))

            m = useradd.search(line)
            if m:
                user, uid, origin = m.groups()
                data["new_users"].append((time, user, uid, origin))

            m = usermod.search(line)
            if m:
                user, group = m.groups()
                data["group_adds"].append((time, user, group))

            m = sudo_cmd.search(line)
            if m:
                user, run_as, command = m.groups()
                data["sudo"].append((time, user, run_as, command.strip()))

    # Logins that never logged a close are still open at the end of the log
    for pid, (start, user, ip, port) in open_sessions.items():
        data["sessions"].append((start, None, user, ip, pid, None, "OPEN (no close logged)"))

    data["sessions"].sort(key=lambda s: s[0])
    return data


# ---------------- Menu options ----------------
def show_failed_per_ip(data):
    print("\nFailed logins per IP")
    print("-" * 40)
    if not data["failed_per_ip"]:
        print("None found")
    for ip, count in data["failed_per_ip"].most_common():
        print(f"{ip:<18} {count}")


def show_users_per_ip(data):
    print("\nUsernames targeted per IP")
    print("-" * 40)
    if not data["users_per_ip"]:
        print("None found")
    for ip, users in data["users_per_ip"].items():
        print(f"{ip}  ({len(users)} usernames)")
        for user, count in users.most_common():
            print(f"    {user:<15} {count}")


def show_sessions(data):
    print("\nSSH sessions (tool check vs interactive)")
    print("-" * 90)
    if not data["sessions"]:
        print("None found")
    for start, end, user, ip, pid, secs, label in data["sessions"]:
        end_txt = end.strftime("%H:%M:%S") if end else "--:--:--"
        dur_txt = f"{secs:>5.0f}s" if secs is not None else "    - "
        print(f"{start}  -> {end_txt}  {user:<12} {ip:<16} sshd {pid:<6} {dur_txt}  {label}")


def show_new_users(data):
    print("\nNew users created")
    print("-" * 40)
    if not data["new_users"]:
        print("None found")
    for time, user, uid, origin in data["new_users"]:
        print(f"{time}  {user} (UID {uid}) created from {origin}")


def show_group_adds(data):
    print("\nUsers added to groups")
    print("-" * 40)
    if not data["group_adds"]:
        print("None found")
    for time, user, group in data["group_adds"]:
        flag = "  <-- PRIVILEGED" if group in PRIVILEGED else ""
        print(f"{time}  {user} added to '{group}'{flag}")


SUSPICIOUS = ("/etc/shadow", "curl", "wget", "nc ", "base64", "chmod +x")


def show_sudo(data):
    print("\nCommands run with sudo")
    print("-" * 40)
    if not data["sudo"]:
        print("None found")
    for time, user, run_as, command in data["sudo"]:
        flag = "  <-- SUSPICIOUS" if any(s in command for s in SUSPICIOUS) else ""
        print(f"{time}  {user} (as {run_as}): {command}{flag}")


MENU = {
    "1": ("Failed logins per IP", show_failed_per_ip),
    "2": ("Usernames targeted per IP", show_users_per_ip),
    "3": ("Sessions: tool check vs interactive", show_sessions),
    "4": ("New users created", show_new_users),
    "5": ("Users added to groups", show_group_adds),
    "6": ("Commands run with sudo", show_sudo),
}


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 brutus_portal.py <auth.log> [year]")
        sys.exit(1)
    path = sys.argv[1]
    year = sys.argv[2] if len(sys.argv) > 2 else "2024"

    data = parse(path, year)
    print(f"Loaded {path} (year assumed: {year})")

    while True:
        print("\n===== auth.log triage portal =====")
        for key, (name, _) in MENU.items():
            print(f"  {key}. {name}")
        print("  A. Run all")
        print("  Q. Quit")
        choice = input("Choose an option: ").strip().upper()

        if choice == "Q":
            break
        elif choice == "A":
            for _, func in MENU.values():
                func(data)
        elif choice in MENU:
            MENU[choice][1](data)
        else:
            print("Invalid choice, try again.")


if __name__ == "__main__":
    main()