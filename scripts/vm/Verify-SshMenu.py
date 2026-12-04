"""Real SSH verification on the named Debian VirtualBox lab with an offline snapshot."""
import json
import re
import secrets
import shlex
import socket
import subprocess
import time
from pathlib import Path

import paramiko

HOME = Path.home()
SETUP = HOME / "Documents/PAM-Manager-Test-Setup"
VBOX = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
VM = "PAM-Manager-Test"
SNAPSHOT = "pre-sshd-menu-validation"
KEYS = {
    "pamtest": HOME / ".ssh/pam-manager-test",
    "pamadmin": SETUP / "ssh-admin-recovery",
    "usbssh": SETUP / "usbssh-ed25519",
}
HOSTS = HOME / ".ssh/pam-manager-test-known-hosts"
BINARY = "/usr/local/bin/pam-manager"
HELPER = "/usr/local/libexec/pam-manager-usb"
FILE = "/etc/pam.d/sshd"
MEDIUM = "/mnt/pam-manager-usbssh-test"
IMAGE = "/var/lib/pam-manager-test/usbssh-token.img"
MARKER = "/etc/pam-manager-ssh-lab-vm"
POLICY = "/etc/pam-manager/sshd-usbssh-menu-check.toml"
PROGRAM = f"{BINARY} --lang en --no-color"


def vbox(*args):
    return subprocess.check_output([VBOX, *args], text=True, timeout=15)


info = vbox("showvminfo", VM, "--machinereadable")
assert f'CurrentSnapshotName="{SNAPSHOT}"' in info and 'VMState="running"' in info
assert '"ssh,tcp,127.0.0.1,2222,,22"' in info
password = (SETUP / "user-password.txt").read_text(encoding="utf-8").strip()
host_keys = paramiko.HostKeys(str(HOSTS))
control = paramiko.SSHClient()
control.load_host_keys(str(HOSTS))
control.set_missing_host_key_policy(paramiko.RejectPolicy())
control.connect("127.0.0.1", port=2222, username="pamtest", key_filename=str(KEYS["pamtest"]),
                allow_agent=False, look_for_keys=False, timeout=10)
evidence = {"snapshot": SNAPSHOT, "ssh": []}
before_ids = None


def open_cmd(command, data="", root=True, keep_open=False):
    if root:
        command = "sudo -S -k -p '' /bin/sh -c " + shlex.quote(command)
    stdin, stdout, stderr = control.exec_command(command, timeout=35)
    stdin.write((password + "\n" if root else "") + data)
    stdin.flush()
    if not keep_open:
        stdin.channel.shutdown_write()
    return stdin, stdout, stderr


def result(stdout, stderr):
    out, err = stdout.read().decode(), stderr.read().decode()
    return stdout.channel.recv_exit_status(), out, err


def run(command, data="", root=True, expected=0):
    _, stdout, stderr = open_cmd(command, data, root)
    code, out, err = result(stdout, stderr)
    if code != expected:
        raise RuntimeError(f"{command}: expected exit {expected}, got {code}\n{out}\n{err}")
    return out


def console(tag):
    # Эти команды отправляются на виртуальную клавиатуру VBox, вне SSH.
    nonce = secrets.token_hex(6)
    command = f'(echo {nonce}; id -u; ps -t tty1 -o tty=,comm=) > /run/pam-manager-console-{tag}'
    vbox("controlvm", VM, "keyboardputstring", command)
    vbox("controlvm", VM, "keyboardputscancode", "1c", "9c")
    for _ in range(12):
        response = run(f"cat /run/pam-manager-console-{tag} 2>/dev/null || true")
        if response.startswith(f"{nonce}\n0\n") and re.search(r"^tty1\s+sudo\s*$", response, re.M):
            evidence[f"console_{tag}"] = "root via sudo from VirtualBox tty1"
            return
        time.sleep(0.5)
    raise RuntimeError(f"No root console login evidence: {response!r}")


def key_login(user, allowed, phase):
    args = [
        "ssh", "-v", "-F", "NUL", "-T", "-p", "2222", "-i", str(KEYS[user]),
        "-o", "UserKnownHostsFile=" + str(HOSTS), "-o", "StrictHostKeyChecking=yes",
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no", "-o", "ConnectTimeout=5",
        f"{user}@127.0.0.1", "/usr/bin/id -un",
    ]
    connected = subprocess.run(args, capture_output=True, text=True, timeout=15)
    if allowed:
        assert connected.returncode == 0 and connected.stdout.strip() == user, connected.stderr
        assert ('using "publickey"' in connected.stderr
                or "Authentication succeeded (publickey)" in connected.stderr), connected.stderr
    else:
        assert connected.returncode == 255 and not connected.stdout.strip(), connected.stderr
    evidence["ssh"].append([phase, user, "publickey", allowed])


def password_login(value, allowed, phase):
    try:
        with socket.create_connection(("127.0.0.1", 2222), timeout=8) as connection:
            with paramiko.Transport(connection) as transport:
                transport.start_client(timeout=8)
                key = transport.get_remote_server_key()
                assert host_keys.lookup("[127.0.0.1]:2222")[key.get_name()] == key
                transport.auth_password("usbssh", value, fallback=False)
                with transport.open_session(timeout=8) as channel:
                    channel.settimeout(8)
                    channel.exec_command("/usr/bin/id -un")
                    account = channel.makefile().read().decode().strip()
                    assert channel.recv_exit_status() == 0 and account == "usbssh"
    except paramiko.AuthenticationException:
        assert not allowed, phase
    else:
        assert allowed, phase
    evidence["ssh"].append([phase, "usbssh", "password", allowed])


def mount(present):
    command = (
        f"mountpoint -q {MEDIUM} || mount -o loop,nodev,nosuid,noexec {IMAGE} {MEDIUM}"
        if present else f"if mountpoint -q {MEDIUM}; then umount {MEDIUM}; fi"
    )
    run(command)


def transactions():
    return json.loads(run(f"{PROGRAM} pam transactions"))


def security_files():
    return run("find /etc/pam.d /etc/ssh -type f ! -name '*_key' -exec sha256sum {} + | sort")


def current_file():
    return run(f"cat {FILE}")


def menu(keys, root=True):
    return run(PROGRAM, "".join(f"{key}\n" for key in keys), root=root)


def entered(card, change, confirm=None):
    return [1, card, change, 1, 1] + ([] if confirm is None else [confirm, 0, 0, 0, 0, 0])


def denied_by_gate(check, phase):
    def audits():
        return [
            line for line in run("journalctl -t pam-manager-usb -o cat -n 80 --no-pager").splitlines()
            if '"user":"usbssh"' in line and '"service":"sshd"' in line
            and '"reason":"token_missing"' in line
        ]
    before = len(audits())
    check()
    for _ in range(10):
        if len(audits()) > before:
            evidence[f"pam_denial_{phase}"] = "account gate: token_missing"
            return
        time.sleep(0.3)
    raise AssertionError(f"Missing PAM account denial evidence for {phase}")


try:
    console("before")
    original = current_file()
    snapshot = security_files()
    assert "BEGIN PAM MANAGER SSH USB GATE" not in original
    assert not json.loads(run(f"{PROGRAM} pam recovery"))
    assert not run(f"test ! -e {MARKER}")
    run(f"install -m 755 /home/pamtest/pam-manager-build/target/release/pam-manager {BINARY}"
        f" && install -m 755 {BINARY} {HELPER}")
    run(f"printf 'pam-manager-sshd-vm-v1\\n' > {MARKER}; chmod 644 {MARKER}")
    mount(True)
    settings = run("/usr/sbin/sshd -T -C user=usbssh,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22")
    evidence["sshd_effective"] = [line for line in settings.splitlines() if
                                 line.split()[0] in ("usepam", "pubkeyauthentication", "passwordauthentication",
                                                     "kbdinteractiveauthentication", "authenticationmethods")]
    assert set(evidence["sshd_effective"]) >= {"usepam yes", "pubkeyauthentication yes", "passwordauthentication yes"}
    # Случайный пароль одной учётной записи в VM, только через stdin.
    target_password = secrets.token_urlsafe(27)
    run("/usr/sbin/chpasswd", f"usbssh:{target_password}\n")
    key_login("usbssh", True, "before")
    password_login(target_password, True, "before")
    key_login("pamtest", True, "before")
    key_login("pamadmin", True, "before")

    names = run(f"{PROGRAM} services", root=False).splitlines()
    card = names.index("sshd") + 1
    view = menu([1, card, 2, 0, 0, 0, 0], root=False)
    assert all(f"{num:>4} | {line}" in view for num, line in enumerate(original.splitlines(), 1))
    change = int(re.search(r"^\s*(\d+)\s+Change sign-in rules$", view, re.M)[1])
    before_ids = {t["id"] for t in transactions()}
    preview = menu(entered(card, change) + [0, 0, 0, 0, 0], root=False)
    assert "This action requires root." in preview
    diff = [line.removeprefix("+ ") for line in preview.splitlines() if line.startswith("+ ")]
    assert len(diff) == 5 and not any(line.startswith("- ") for line in preview.splitlines())
    evidence["diff"] = diff
    assert current_file() == original and {t["id"] for t in transactions()} == before_ids

    # Устаревший предпросмотр не должен перезаписать внешнее изменение.
    stdin, stdout, stderr = open_cmd(PROGRAM, "".join(f"{n}\n" for n in entered(card, change)), keep_open=True)
    channel = stdout.channel
    pending = b""
    deadline = time.monotonic() + 10
    while b"To confirm, type APPLY: " not in pending and time.monotonic() < deadline:
        if channel.recv_ready():
            pending += channel.recv(8192)
        else:
            time.sleep(0.03)
    assert b"To confirm, type APPLY: " in pending
    run(f"cp -p {FILE} /run/pam-manager-original-sshd; printf '\\n# external VM edit\\n' >> {FILE}")
    try:
        drift = current_file()
        stdin.write("APPLY\n0\n0\n0\n0\n0\n")
        stdin.flush()
        channel.shutdown_write()
        code, out, err = result(stdout, stderr)
        assert code == 0 and "stale plan" in out + err and current_file() == drift
        assert {t["id"] for t in transactions()} == before_ids
        evidence["stale_preview_refused"] = True
    finally:
        run(f"cp -p /run/pam-manager-original-sshd {FILE}")

    output = menu(entered(card, change, "APPLY"))
    assert "The rule is active." in output, output
    [tx] = [t for t in transactions() if t["id"] not in before_ids]
    assert tx["state"] == "pending_confirmation"
    assert current_file().replace("\n".join(diff) + "\n", "", 1) == original
    assert run(f"systemctl is-active pam-manager-rollback-{tx['id']}.timer").strip() == "active"
    key_login("usbssh", True, "token present")
    password_login(target_password, True, "token present")
    mount(False)
    denied_by_gate(lambda: key_login("usbssh", False, "token absent"), "publickey")
    denied_by_gate(lambda: password_login(target_password, False, "token absent"), "password")
    key_login("pamtest", True, "token absent")
    key_login("pamadmin", True, "token absent")
    run(f"mv {HELPER} {HELPER}.lab-check")
    try:
        key_login("usbssh", False, "helper absent")
        key_login("pamtest", True, "helper absent")
        key_login("pamadmin", True, "helper absent")
    finally:
        run(f"mv {HELPER}.lab-check {HELPER}")
    console("gated")
    mount(True)
    key_login("usbssh", True, "token restored")
    assert "Done." in menu([1, card, change, 2, "CONFIRM", 0, 0, 0, 0, 0])
    assert next(t for t in transactions() if t["id"] == tx["id"])["state"] == "committed"
    assert "Done." in menu([1, card, change, 3, "ROLLBACK", 0, 0, 0, 0, 0])
    assert current_file() == original
    mount(False)
    key_login("usbssh", True, "menu rollback")
    password_login(target_password, True, "menu rollback")

    mount(True)
    run(f"install -m 600 /home/pamtest/pam-manager-build/current/examples/sshd-usbssh-policy.toml {POLICY}")
    plan = json.loads(run(f"{PROGRAM} pam plan --policy {POLICY} --json"))
    known = {t["id"] for t in transactions()}
    run(f"{PROGRAM} pam apply --policy {POLICY} --expect-hash {plan['before']['hash']} "
        f"--expect-plan {plan['plan_hash']} --test-failpoint after-rename", expected=86)
    [crash] = [t for t in transactions() if t["id"] not in known]
    assert crash["state"] == "backed_up" and current_file() != original
    assert run(f"systemctl is-active pam-manager-rollback-{crash['id']}.timer").strip() == "active"
    mount(False)
    key_login("usbssh", False, "after process exit")
    console("crashed")
    for _ in range(145):
        if next(t for t in transactions() if t["id"] == crash["id"])["state"] == "rolled_back":
            break
        time.sleep(1)
    else:
        raise AssertionError("Guest systemd timer did not restore the crashed transaction")
    evidence["automatic_rollback_after_exit_86"] = True
    key_login("usbssh", True, "timer rollback")
    password_login(target_password, True, "timer rollback")
    key_login("pamtest", True, "timer rollback")
    key_login("pamadmin", True, "timer rollback")
    assert security_files() == snapshot and current_file() == original
    evidence["security_checksums_restored"] = True
    evidence["complete"] = True
finally:
    try:
        if not evidence.get("complete") and before_ids is not None:
            for tx in reversed(transactions()):
                if tx["id"] not in before_ids and tx["service"] == "sshd" and tx["state"] != "rolled_back":
                    run(f"{PROGRAM} pam rollback {tx['id']}")
    finally:
        control.close()
        (SETUP / "ssh-menu-e2e-evidence.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
print(json.dumps(evidence, indent=2))
