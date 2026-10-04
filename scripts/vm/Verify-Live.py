import datetime as dt
import json
from pathlib import Path
import shlex
import subprocess
import sys
import time
import uuid
import paramiko

sys.stdout.reconfigure(encoding='utf-8')
home = Path.home()
setup = home / 'Documents/PAM-Manager-Test-Setup'
password = (setup / 'user-password.txt').read_text().strip()
client = paramiko.SSHClient()
client.load_host_keys(str(home / '.ssh/pam-manager-test-known-hosts'))
client.set_missing_host_key_policy(paramiko.RejectPolicy())
client.connect('127.0.0.1', port=2222, username='pamtest', key_filename=str(home / '.ssh/pam-manager-test'), look_for_keys=False, allow_agent=False, timeout=15)
base = '/home/pamtest/pam-manager-live-test'
binary = '/usr/local/bin/pam-manager'
evidence = {}
runid = uuid.uuid4().hex[:8]

def run(command, root=False, data=None, check=True):
    if root:
        command = "sudo -S -k -p '' " + command
    stdin, stdout, stderr = client.exec_command(command, timeout=30)
    if root:
        stdin.write(password + '\n')
    if data is not None:
        stdin.write(data)
    stdin.flush(); stdin.channel.shutdown_write()
    out = stdout.read(); err = stderr.read(); code = stdout.channel.recv_exit_status()
    if check and code:
        raise RuntimeError(f'command failed ({code}): {command}\n{err.decode(errors="replace")}')
    return code, out, err

def write(path, text):
    with client.open_sftp() as sftp:
        with sftp.open(path, 'w') as file: file.write(text)
        sftp.chmod(path, 0o600)

def saved():
    code, out, _ = run('cat /home/pamadmin/.local/state/pam-manager/notifications.jsonl', root=True, check=False)
    return [json.loads(line) for line in out.splitlines()] if code == 0 else []

def config(name, enabled=True, user='pamtest', key='/home/pamtest/.ssh/pam_admin_ed25519', receiver=binary):
    return f'''[targets.admin-test]
host = "127.0.0.1"
port = 22
user = "pamadmin"
identity_file = "{key}"
known_hosts_file = "/home/pamtest/.ssh/pam_admin_known_hosts"
receiver_binary = "{receiver}"
[[rules]]
id = "{name}"
enabled = {str(enabled).lower()}
[rules.match]
user = "{user}"
service = "sshd"
event_type = "authentication_success"
result = "success"
[[rules.actions]]
type = "ssh"
target = "admin-test"
'''

def begin(name, text=None, state=None, events_args=None):
    path = f'{base}/{name}.toml'
    if events_args is None:
        write(path, text or config(name))
        run(f'{binary} --lang en rules validate {path}')
    pidfile = f'{base}/{name}.pid'
    command = f'{binary} --lang en events {events_args}' if events_args else f'env XDG_STATE_HOME={base}/{state or name+"-state"} {binary} --lang en monitor --rules {path}'
    inner = f'echo $$ > {pidfile}; exec {command}'
    stdin, stdout, stderr = client.exec_command("sudo -S -k -p '' sh -c " + shlex.quote(inner), timeout=30)
    stdin.write(password + '\n'); stdin.flush(); stdin.channel.shutdown_write()
    channel = stdout.channel
    diagnostics = bytearray()
    deadline = time.monotonic() + 20
    needle = b'Waiting for new events' if events_args else b'monitor ready'
    while time.monotonic() < deadline:
        if channel.recv_stderr_ready(): diagnostics.extend(channel.recv_stderr(16384))
        if needle in diagnostics:
            return dict(name=name, channel=channel, diagnostics=diagnostics, pidfile=pidfile, stdout=stdout, stderr=stderr)
        if channel.exit_status_ready():
            raise RuntimeError('startup failed: ' + diagnostics.decode(errors='replace'))
        time.sleep(.1)
    raise RuntimeError('monitor readiness timeout')

def end(process, expected=0):
    channel = process['channel']
    if not channel.exit_status_ready():
        pid = run(f"cat {process['pidfile']}", root=True)[1].decode().strip()
        assert pid.isdigit()
        run(f'kill -INT {pid}', root=True)
    deadline = time.monotonic()+20
    while not channel.exit_status_ready() and time.monotonic()<deadline: time.sleep(.1)
    assert channel.exit_status_ready(), 'process did not stop'
    output = process['stdout'].read()
    process['diagnostics'].extend(process['stderr'].read())
    code = channel.recv_exit_status()
    if expected == 0: assert code == 0, process['diagnostics'].decode(errors='replace')
    else: assert code != 0
    evidence.setdefault(process['name']+'_diagnostics', []).append(process['diagnostics'].decode(errors='replace'))
    return output

def login():
    result = subprocess.run(['ssh', '-o', 'BatchMode=yes', 'pam-manager-test', '/usr/bin/true'], capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr

def wait_rows(name, count):
    deadline = time.monotonic()+20
    while time.monotonic()<deadline:
        rows = [r for r in saved() if r['rule_id']==name]
        if len(rows)>=count: return rows
        time.sleep(.3)
    raise AssertionError(f'{name}: notification not saved')

try:
    run(f'mkdir -p {base}; chmod 700 {base}')
    run('install -m 0755 /home/pamtest/pam-manager-build/target/debug/pam-manager /usr/local/bin/pam-manager', root=True)
    if run('id pamadmin', check=False)[0]:
        run('useradd --create-home --shell /bin/bash pamadmin', root=True)
        # A non-password account; SSH key auth remains possible without enabling a password.
        run("usermod -p '*' pamadmin", root=True)
    run('test -f /home/pamtest/.ssh/pam_admin_ed25519 || ssh-keygen -q -t ed25519 -N "" -C pam-manager-test-notifier -f /home/pamtest/.ssh/pam_admin_ed25519')
    run('test -f /home/pamtest/.ssh/pam_admin_wrong_ed25519 || ssh-keygen -q -t ed25519 -N "" -C pam-manager-wrong-test-key -f /home/pamtest/.ssh/pam_admin_wrong_ed25519')
    public = run('cat /home/pamtest/.ssh/pam_admin_ed25519.pub')[1].decode().strip()
    run('install -d -m 0700 -o pamadmin -g pamadmin /home/pamadmin/.ssh', root=True)
    # Preserve existing keys; only add the dedicated test public key.
    current = run('cat /home/pamadmin/.ssh/authorized_keys', root=True, check=False)[1].decode()
    if public not in current:
        run('tee -a /home/pamadmin/.ssh/authorized_keys', root=True, data=('\n' if current and not current.endswith('\n') else '')+'restrict '+public+'\n')
    run('chown pamadmin:pamadmin /home/pamadmin/.ssh/authorized_keys', root=True)
    run('chmod 600 /home/pamadmin/.ssh/authorized_keys', root=True)
    hostkey = run('cat /etc/ssh/ssh_host_ed25519_key.pub')[1].decode().split()
    # Compare the VM's authenticated host public key with the pinned Windows host key.
    pinned = client.get_transport().get_remote_server_key()
    assert pinned.get_name()==hostkey[0] and pinned.get_base64()==hostkey[1]
    write('/home/pamtest/.ssh/pam_admin_known_hosts', '127.0.0.1 '+hostkey[0]+' '+hostkey[1]+'\n')
    ssh = 'ssh -F /dev/null -T -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/home/pamtest/.ssh/pam_admin_known_hosts -i /home/pamtest/.ssh/pam_admin_ed25519 pamadmin@127.0.0.1'
    warmup = json.dumps(dict(rule_id='receiver-warmup', event_type='unknown', result='unknown'))
    assert run(ssh+' '+shlex.quote(binary+' notify receive'), data=warmup)[1]==b'received\n'
    before = len(saved())
    assert run(ssh+' '+shlex.quote(binary+' notify receive'), data='not-json', check=False)[0]!=0
    assert len(saved())==before
    evidence['receiver_invalid_rejected'] = True
    evidence['receiver_identity'] = run('stat -c "%U %a" /home/pamadmin/.local/state/pam-manager/notifications.jsonl', root=True)[1].decode().strip()

    name='real-ssh-login-'+runid
    p=begin(name)
    login()
    rows=wait_rows(name, 1)
    assert len(rows)==1
    n=rows[0]
    assert (n['username'],n['service'],n['event_type'],n['result'],n['remote_host'],n['source_machine'])==('pamtest','sshd','authentication_success','success','10.0.2.2','pam-manager-test')
    raw=run('journalctl --no-pager -o json -n 100 --identifier=sshd --identifier=sshd-session', root=True)[1]
    expected=dt.datetime.fromisoformat(n['event_timestamp'].replace('Z','+00:00'))
    found=[json.loads(l) for l in raw.splitlines() if l]
    record=next(r for r in found if r.get('MESSAGE','').startswith('Accepted publickey for pamtest from') and dt.datetime.fromtimestamp(int(r['__REALTIME_TIMESTAMP'])//1000000, dt.timezone.utc).replace(microsecond=int(r['__REALTIME_TIMESTAMP'])%1000000)==expected)
    evidence['real_payload']=n; evidence['journal_cursor']=record['__CURSOR']; evidence['journal_timestamp']=record['__REALTIME_TIMESTAMP']
    time.sleep(2)
    assert len([r for r in saved() if r['rule_id']==name])==1
    end(p)
    p=begin(name, state=name+'-state')
    time.sleep(2)
    assert len([r for r in saved() if r['rule_id']==name])==1, 'clean restart replayed event'
    run('journalctl --rotate', root=True)
    login(); rows=wait_rows(name,2); assert len(rows)==2
    end(p); evidence['restart_no_replay_then_new_delivery']=True
    evidence['journal_rotation_cursor_continues']=True

    for name, text in [('disabled-rule-'+runid,config('disabled-rule-'+runid,enabled=False)),('nonmatching-rule-'+runid,config('nonmatching-rule-'+runid,user='nobody'))]:
        p=begin(name,text); login(); time.sleep(2); end(p)
        assert not [r for r in saved() if r['rule_id']==name]
    evidence['disabled_and_nonmatching_no_delivery']=True

    for name, text in [('bad-key-'+runid,config('bad-key-'+runid,key='/home/pamtest/.ssh/pam_admin_wrong_ed25519')),('missing-receiver-'+runid,config('missing-receiver-'+runid,receiver='/usr/local/bin/missing-receiver'))]:
        p=begin(name,text); login()
        deadline=time.monotonic()+20
        while not p['channel'].exit_status_ready() and time.monotonic()<deadline: time.sleep(.2)
        assert p['channel'].exit_status_ready(), 'action failure did not stop monitor'
        end(p,expected=1)
        assert 'cursor not acknowledged' in evidence[name+'_diagnostics'][-1]
        assert not [r for r in saved() if r['rule_id']==name]
    evidence['key_and_receiver_fail_without_delivery']=True
    # Repair target and restart same cursor: failed authentication event is retried.
    p=begin('bad-key-'+runid, config('bad-key-'+runid), state='bad-key-'+runid+'-state')
    retried=wait_rows('bad-key-'+runid,1)
    end(p); evidence['failed_action_recovered_on_restart']=retried[0]

    write(base+'/invalid.toml', config('invalid').replace('target = "admin-test"','target = "missing"'))
    assert run(binary+' rules validate '+base+'/invalid.toml', check=False)[0]!=0
    evidence['invalid_target_validation']=True

    name='corrupt-cursor-'+runid
    p=begin(name,config(name,user='nobody')); end(p)
    cursor_path=f'{base}/{name}-state/pam-manager/journal.cursor'
    run('tee '+cursor_path,root=True,data='invalid-cursor\n')
    p=begin(name,config(name,user='nobody'),state=name+'-state')
    time.sleep(2); end(p)
    assert 'invalid cursor state' in evidence[name+'_diagnostics'][-1]
    repaired=run('cat '+cursor_path,root=True)[1].decode().strip()
    assert repaired.startswith('s=') and ';x=' in repaired
    assert not [r for r in saved() if r['rule_id']==name]
    evidence['invalid_cursor_diagnosed_and_recovered']=True

    p=begin('follow-sudo',events_args='--follow --json --service sudo')
    pid=run('cat '+p['pidfile'],root=True)[1].decode().strip()
    cpu1=int(run('cat /proc/'+pid+'/stat',root=True)[1].split()[13])+int(run('cat /proc/'+pid+'/stat',root=True)[1].split()[14])
    time.sleep(3)
    cpu2=int(run('cat /proc/'+pid+'/stat',root=True)[1].split()[13])+int(run('cat /proc/'+pid+'/stat',root=True)[1].split()[14])
    login(); run('/usr/bin/true',root=True); time.sleep(2)
    live=[json.loads(l) for l in end(p).splitlines() if l]
    assert live and all(r['service']=='sudo' for r in live)
    assert any(r['event_type']=='session_opened' for r in live)
    assert cpu2-cpu1<30, 'idle monitor busy loop'
    evidence['follow_sudo_count']=len(live); evidence['idle_cpu_ticks_3sec']=cpu2-cpu1
    p=begin('follow-ssh',events_args='--follow --json --service sshd --user pamtest --success --limit 3')
    login()
    deadline=time.monotonic()+15
    while not p['channel'].exit_status_ready() and time.monotonic()<deadline: time.sleep(.1)
    assert p['channel'].exit_status_ready()
    live=[json.loads(l) for l in end(p).splitlines() if l]
    assert len(live)==3 and all(r['service']=='sshd' and r['username']=='pamtest' and r['result']=='success' for r in live)
    assert any(r['event_type']=='authentication_success' for r in live)
    evidence['follow_ssh_events']=live
    assert run(binary+' events --follow --since now',check=False)[0]!=0
    evidence['since_follow_conflict_rejected']=True
    run('sha256sum /etc/pam.conf /etc/pam.d/* /etc/sudoers /etc/sudoers.d/*', root=True)
    (setup/'live-security-after.sha256').write_bytes(run('sha256sum /etc/pam.conf /etc/pam.d/* /etc/sudoers /etc/sudoers.d/*',root=True)[1])
    assert (setup/'live-security-before.sha256').read_text().splitlines()==(setup/'live-security-after.sha256').read_text().splitlines()
    evidence['pam_sudoers_hashes_unchanged']=True
    evidence['completed']=True
    (setup/'live-e2e-evidence.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps(evidence,ensure_ascii=False,indent=2))
finally:
    (setup/'live-e2e-evidence.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8')
    client.close()
