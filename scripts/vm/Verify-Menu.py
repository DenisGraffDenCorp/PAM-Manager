"""Exercise the interactive CLI on the disposable Debian VM using the pinned SSH host key."""

import json
import shlex
import time
import uuid
from pathlib import Path

import paramiko

SETUP = Path.home() / "Documents/PAM-Manager-Test-Setup"
BINARY = "/home/pamtest/pam-manager-build/target/debug/pam-manager"
POLICY = "/etc/pam-manager/test-policy.toml"
SESSION = f"/home/pamtest/pam-menu-{uuid.uuid4().hex}"
connection = paramiko.SSHClient()
connection.load_host_keys(str(Path.home() / ".ssh/pam-manager-test-known-hosts"))
connection.set_missing_host_key_policy(paramiko.RejectPolicy())
connection.connect(
    "127.0.0.1", port=2222, username="pamtest",
    key_filename=str(Path.home() / ".ssh/pam-manager-test"),
    allow_agent=False, look_for_keys=False, timeout=12,
)
password = (SETUP / "user-password.txt").read_text(encoding="utf-8").strip()


def run(command, data="", root=False):
    if root:
        command = "sudo -S -k -p '' " + command
    stdin, stdout, stderr = connection.exec_command(command, timeout=25)
    stdin.write((password + "\n" if root else "") + data)
    stdin.flush()
    stdin.channel.shutdown_write()
    out, err = stdout.read().decode(), stderr.read().decode()
    status = stdout.channel.recv_exit_status()
    assert status == 0, (command, status, out, err)
    return out, err


def menu(sequence, expected, root=False, lang="en"):
    out, err = run(f"{environment} {BINARY} --lang {lang} --no-color", sequence, root=root)
    combined = out + err
    for fragment in expected:
        assert fragment in combined, (fragment, combined)
    assert "\x1b[" not in combined
    return combined


def long_running(choice, marker):
    # The remote wrapper reports its own PID, then execs the CLI in place.
    inner = f'printf "CLI_PID=%s\\n" "$$"; exec {environment}-root {BINARY} --lang en --no-color'
    stdin, stdout, _ = connection.exec_command(
        "sudo -S -k -p '' /bin/sh -c " + shlex.quote(inner), timeout=20
    )
    stdin.write(password + "\n" + choice)
    stdin.flush()
    channel = stdout.channel
    output = b""
    deadline = time.monotonic() + 12
    pid = None
    try:
        while time.monotonic() < deadline:
            if channel.recv_ready():
                output += channel.recv(16384)
            if channel.recv_stderr_ready():
                output += channel.recv_stderr(16384)
            if pid is None:
                for line in output.splitlines():
                    if line.startswith(b"CLI_PID=") and line[8:].isdigit():
                        pid = int(line[8:])
                        break
            if pid and marker.encode() in output:
                break
            assert not channel.exit_status_ready(), output
            time.sleep(0.05)
        assert pid and marker.encode() in output, output
    finally:
        if pid is not None:
            run(f"/usr/bin/kill -INT {pid}", root=True)
        stdin.write("\nb\nq\n")
        stdin.flush()
        stdin.channel.shutdown_write()
    assert channel.recv_exit_status() == 0


try:
    run(f"/usr/bin/install -d -m 0700 {SESSION}")
    rules = SESSION + "/rules.toml"
    sftp = connection.open_sftp()
    with sftp.file(rules, "w") as file:
        file.write(
            '[targets.lab]\nhost="127.0.0.1"\nport=22\nuser="pamadmin"\n'
            'identity_file="/home/pamtest/.ssh/pam_admin_ed25519"\n'
            'known_hosts_file="/home/pamtest/.ssh/pam_admin_known_hosts"\n'
            '[[rules]]\nid="menu-check"\nenabled=false\n[rules.match]\n'
            'service="pam-manager-test"\n[[rules.actions]]\ntype="ssh"\ntarget="lab"\n'
        )
    sftp.chmod(rules, 0o600)
    sftp.close()
    environment = f"/usr/bin/env NO_COLOR=1 COLUMNS=42 XDG_STATE_HOME={SESSION}/state"
    before = run("/usr/bin/sha256sum /etc/pam.d/pam-manager-test /etc/pam.d/sshd", root=True)[0]
    menu("0\n", ["Управление PAM", "USB-аутентификация"], lang="ru")
    menu("", ["Events and journal"])
    menu("5\n1\n0\n2\n0\n0\n0\n", ["Recent events", "Failure events", "Done."], root=True)
    menu(f"5\n4\n{rules}\n0\n5\n{rules}\nno\n0\n0\n", ["menu-che", "SSH →", "Action canceled."])
    menu(f"5\n6\n1\n{rules}\n0\n2\n0\n3\n0\n0\n0\n0\n", ["pamadmin@", "No received notifications.", "pam-manager notify receive"])
    payload = json.dumps({"rule_id": "inbox-verification", "event_type": "authentication_success", "result": "success"})
    assert run(f"{environment} {BINARY} notify receive", payload)[0].strip() == "received"
    menu("5\n6\n2\n0\n0\n0\n0\n", ["inbox-", "Success"])
    menu("4\n2\n1\n0\n0\n0\n0\n", ["This action requires root."])
    menu("4\n2\n1\n0\n3\n/mnt/unused-menu-test\npamtest\nno\n4\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nno\n0\n0\n0\n", ["Action canceled.", "List tokens"], root=True)
    menu("4\n2\n2\n/mnt/unused-menu-test\npamtest\n0\n0\n0\n0\n", ["No token is enrolled at this path."], root=True)
    services = run(f"{environment} {BINARY} --lang en services")[0].splitlines()
    test_service = services.index("pam-manager-test") + 1
    menu(
        f"1\n{test_service}\n1\n1\n2\n2\npamtest\n0\n0\n0\n0\n0\n",
        ["auth requisite pam_exec.so seteuid quiet", "This action requires root."],
    )
    plan_output = menu(f"6\n6\n1\n{POLICY}\n0\n2\n0\n3\n{POLICY}\nno\n4\ninvalid\n0\n5\ninvalid\n0\n0\n0\n0\n", ["pam-manager-test", "Plan SHA256", "Action canceled.", "Transaction not found"], root=True)
    assert "Current SHA256" in plan_output
    menu("8\n0\n0\n", ["Check GitHub releases"])
    long_running("5\n3\n", "Waiting for")
    long_running(f"5\n5\n{rules}\nSTART\n", "monitor ready")
    assert run("/usr/bin/sha256sum /etc/pam.d/pam-manager-test /etc/pam.d/sshd", root=True)[0] == before
    evidence = {"menu_smoke": "passed", "terminal_columns": 42, "pam_sha256": before.splitlines()}
    (SETUP / "menu-smoke-evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(json.dumps(evidence, indent=2))
finally:
    connection.close()
