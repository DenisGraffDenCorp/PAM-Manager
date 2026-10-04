"""Explicit disposable VM PAM integration; never changes existing PAM stacks."""
import datetime as dt
import json
from pathlib import Path
import shlex
import subprocess
import time
import uuid
import paramiko

home = Path.home()
setup = home / 'Documents/PAM-Manager-Test-Setup'
password = (setup / 'user-password.txt').read_text().strip()
client = paramiko.SSHClient()
client.load_host_keys(str(home / '.ssh/pam-manager-test-known-hosts'))
client.set_missing_host_key_policy(paramiko.RejectPolicy())
client.connect('127.0.0.1', port=2222, username='pamtest', key_filename=str(home / '.ssh/pam-manager-test'), allow_agent=False, look_for_keys=False, timeout=15)
runid = uuid.uuid4().hex[:8]
base = '/home/pamtest/pam-manager-usb-test'
mount = '/mnt/pam-manager-usb-test'
binary = '/usr/local/bin/pam-manager'
helper = '/usr/local/libexec/pam-manager-usb'
policy = '/etc/pam-manager/usb.toml'
evidence = {'completed': False}
monitor = None
prepared = False

def run(command, root=False, data=None, check=True):
    if root: command = "sudo -S -k -p '' " + command
    stdin, stdout, stderr = client.exec_command(command, timeout=30)
    if root: stdin.write(password+'\n')
    if data is not None: stdin.write(data)
    stdin.flush(); stdin.channel.shutdown_write()
    out = stdout.read(); err = stderr.read(); code = stdout.channel.recv_exit_status()
    if check and code: raise RuntimeError(f'command failed ({code}): {command}\n{err.decode(errors="replace")}')
    return code,out,err

def authenticate(name, expected, user='pamtest'):
    start = time.monotonic()
    code,out,err = run(f'pamtester pam-manager-test {user} authenticate',root=True,check=False)
    assert (code==0)==expected, (name,code,out,err)
    evidence.setdefault('pam_tests',[]).append({'name':name,'success':code==0,'exit':code,'elapsed_seconds':round(time.monotonic()-start,3),'stdout':out.decode(errors='replace')})

def save(path,text):
    with client.open_sftp() as sftp:
        with sftp.open(path,'w') as f: f.write(text)
        sftp.chmod(path,0o600)

def notifications():
    _,out,_=run('cat /home/pamadmin/.local/state/pam-manager/notifications.jsonl',root=True)
    return [json.loads(line) for line in out.splitlines()]

def stop_monitor():
    global monitor
    if monitor is None: return
    channel,out,err=monitor
    if not channel.exit_status_ready():
        pid=run(f'cat {base}/monitor.pid',root=True)[1].decode().strip()
        assert pid.isdigit(); run('kill -INT '+pid,root=True)
    assert channel.recv_exit_status()==0,err.read().decode(errors='replace')
    monitor=None

try:
    run(f'mkdir -p {base}; chmod 700 {base}')
    # Original bytes are archived separately from source backup before PAM/package writes.
    raw=run('sha256sum /etc/pam.conf /etc/pam.d/* /etc/sudoers /etc/sudoers.d/*',root=True)[1]
    (setup/('usb-security-before-'+runid+'.sha256')).write_bytes(raw)
    hashes={line.split(None,1)[1]:line.split(None,1)[0] for line in raw.decode().splitlines()}
    hashes.pop('/etc/pam.d/pam-manager-test',None)
    run(f'tar -czf {base}/security-before-{runid}.tar.gz /etc/pam.conf /etc/pam.d /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config',root=True)
    run('env DEBIAN_FRONTEND=noninteractive apt-get install -y pamtester',root=True)
    static='/home/pamtest/pam-manager-build/target/x86_64-unknown-linux-gnu/release/pam-manager'
    kind=run('file '+static)[1].decode()
    assert 'static' in kind and 'dynamically linked' not in kind,kind
    evidence['helper_elf']=kind.strip()
    run('install -d -m 0755 /usr/local/libexec',root=True)
    run(f'install -m 0755 {static} {helper}',root=True)
    run(f'install -m 0755 {static} {binary}',root=True)
    # Reuse existing test medium only after verifying it belongs to this test setup.
    run('install -d -m 0700 /var/lib/pam-manager-test',root=True)
    image='/var/lib/pam-manager-test/token-medium.img'
    if run('test -f '+image,root=True,check=False)[0]:
        run('truncate -s 64M '+image,root=True)
        run('chmod 600 '+image,root=True)
        run('mkfs.ext4 -q -F '+image,root=True)
    run('install -d -m 0700 '+mount,root=True)
    if run('mountpoint -q '+mount,root=True,check=False)[0]: run(f'mount -o loop,nodev,nosuid,noexec {image} {mount}',root=True)
    token_dir=mount+'/pam-manager'
    if run('test -d '+token_dir,root=True,check=False)[0]:
        output=run(f'{binary} --lang en usb enroll --path {mount} --user pamtest --test-medium',root=True)[1].decode()
        token_id=output.strip().split()[-1]
    else:
        text=run('cat '+token_dir+'/token.toml',root=True)[1].decode()
        import tomllib
        token_id=tomllib.loads(text)['id']
    evidence['token_id']=token_id
    assert len(token_id)==32
    # Only this integration's token registration is re-enabled for an explicit rerun.
    original_policy=run('cat '+policy,root=True)[1]
    parsed=__import__('tomllib').loads(original_policy.decode())
    registration=next(r for r in parsed['tokens'] if r['id']==token_id)
    assert registration['path']==mount and registration['user']=='pamtest' and registration['test_medium']
    if registration['revoked']:
        code="from pathlib import Path; p=Path("+repr(policy)+"); parts=p.read_text().split('[[tokens]]'); p.write_text(parts[0]+''.join('[[tokens]]'+(b.replace('revoked = true','revoked = false') if "+repr(token_id)+" in b else b) for b in parts[1:]))"
        run('python3 -c '+shlex.quote(code),root=True)
        original_policy=run('cat '+policy,root=True)[1]
        assert not next(r for r in __import__('tomllib').loads(original_policy.decode())['tokens'] if r['id']==token_id)['revoked']
    run(f'{binary} --lang en usb list',root=True)
    run(f'{binary} usb verify --path {mount} --user pamtest',root=True)
    # Preserve originals on the medium; no secret bytes leave VM.
    run(f'cp -p {token_dir}/token.key {token_dir}/token.key.test-backup',root=True)
    run(f'cp -p {token_dir}/token.toml {token_dir}/token.toml.test-backup',root=True)
    prepared = True
    # Static helper ignores loader/path selectors before the monitor starts.
    env=f'env -i PAM_USER=pamtest PAM_SERVICE=pam-manager-test PAM_TYPE=auth HOME=/tmp XDG_CONFIG_HOME=/tmp PATH=/nonexistent LD_PRELOAD=/nonexistent {helper} auth usb'
    assert run(env,root=True,check=False)[0]==0
    evidence['untrusted_loader_path_environment_ignored']=True
    service='auth required pam_exec.so seteuid '+helper+' auth usb\n'
    service_path='/etc/pam.d/pam-manager-test'
    existing=run('cat '+service_path,root=True,check=False)
    if existing[0]==0: assert existing[1].decode()==service,'existing service differs; refusing overwrite'
    else: run('tee '+service_path,root=True,data=service)
    run('chown root:root '+service_path,root=True);run('chmod 644 '+service_path,root=True)
    evidence['pam_service']=service.strip()
    ruleid='usb-success-'+runid
    rules=f'''[targets.admin-test]
host="127.0.0.1"
port=22
user="pamadmin"
identity_file="/home/pamtest/.ssh/pam_admin_ed25519"
known_hosts_file="/home/pamtest/.ssh/pam_admin_known_hosts"
receiver_binary="/usr/local/bin/pam-manager"
[[rules]]
id="{ruleid}"
enabled=true
[rules.match]
user="pamtest"
service="pam-manager-test"
event_type="usb_authentication_success"
result="success"
[[rules.actions]]
type="ssh"
target="admin-test"
'''
    rulespath=base+'/rules-'+runid+'.toml'; save(rulespath,rules)
    inner=f'echo $$ > {base}/monitor.pid; exec env XDG_STATE_HOME={base}/monitor-{runid} {binary} --lang en monitor --rules {rulespath}'
    stdin,out,err=client.exec_command("sudo -S -k -p '' sh -c "+shlex.quote(inner),timeout=30)
    stdin.write(password+'\n');stdin.flush();stdin.channel.shutdown_write();channel=out.channel
    monitor=(channel,out,err);diagnostics=b'';deadline=time.monotonic()+15
    while b'monitor ready' not in diagnostics and time.monotonic()<deadline:
        if channel.recv_stderr_ready(): diagnostics+=channel.recv_stderr(4096)
        if channel.exit_status_ready(): raise RuntimeError(diagnostics.decode())
        time.sleep(.1)
    assert b'monitor ready' in diagnostics
    authenticate('valid',True)
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        received=[r for r in notifications() if r['rule_id']==ruleid]
        if received: break
        time.sleep(.2)
    assert len(received)==1, 'USB notification was not saved'
    n=received[0]
    assert (n['username'],n['service'],n['event_type'],n['result'],n['token_id'],n['reason'])==('pamtest','pam-manager-test','usb_authentication_success','success',token_id,'valid')
    evidence['notification']=n
    records=[json.loads(l) for l in run('journalctl --no-pager -o json -n 100 --identifier=pam-manager-usb',root=True)[1].splitlines()]
    epoch=dt.datetime(1970,1,1,tzinfo=dt.timezone.utc)
    entry=next(r for r in records if epoch+dt.timedelta(microseconds=int(r['__REALTIME_TIMESTAMP']))==dt.datetime.fromisoformat(n['event_timestamp'].replace('Z','+00:00')))
    evidence['journal_uid_exe']={k:entry.get(k) for k in ['_UID','_EXE','__REALTIME_TIMESTAMP']}
    # Each failure must leave the success-only notification count unchanged.
    run(f'umount {mount}',root=True);authenticate('unmounted_absent',False)
    run(f'mount -o loop,nodev,nosuid,noexec {image} {mount}',root=True);authenticate('reinserted',True)
    run(f'mv {token_dir}/token.key {token_dir}/token.key.hidden',root=True);authenticate('missing_secret',False);run(f'mv {token_dir}/token.key.hidden {token_dir}/token.key',root=True)
    run(f'dd if=/dev/zero of={token_dir}/token.key bs=32 count=1 status=none',root=True);authenticate('wrong_secret',False);run(f'cp -p {token_dir}/token.key.test-backup {token_dir}/token.key',root=True)
    run(f'tee {token_dir}/token.toml',root=True,data='broken toml');authenticate('corrupt_metadata',False);run(f'cp -p {token_dir}/token.toml.test-backup {token_dir}/token.toml',root=True)
    authenticate('wrong_user',False,'pamadmin')
    run(f'tee {token_dir}/token.toml',root=True,data='version=1\nid="'+'f'*32+'"\n');authenticate('unknown_token',False);run(f'cp -p {token_dir}/token.toml.test-backup {token_dir}/token.toml',root=True)
    run('mv '+policy+' '+policy+'.test-backup',root=True);authenticate('missing_policy',False);run('mv '+policy+'.test-backup '+policy,root=True)
    run('chmod 666 '+policy,root=True);authenticate('unsafe_policy_permissions',False);run('chmod 600 '+policy,root=True)
    run(f'mv {token_dir}/token.key {token_dir}/token.key.hidden',root=True)
    run(f'ln -s token.key.hidden {token_dir}/token.key',root=True);authenticate('secret_symlink',False)
    run(f'rm {token_dir}/token.key',root=True);run(f'mv {token_dir}/token.key.hidden {token_dir}/token.key',root=True)
    run(f'mv {token_dir} {token_dir}.hidden',root=True)
    run(f'ln -s pam-manager.hidden {token_dir}',root=True);authenticate('token_directory_symlink',False)
    run(f'rm {token_dir}',root=True);run(f'mv {token_dir}.hidden {token_dir}',root=True)
    run(f'truncate -s 1048576 {token_dir}/token.key',root=True);authenticate('oversized_secret',False);run(f'cp -p {token_dir}/token.key.test-backup {token_dir}/token.key',root=True)
    run(f'python3 -c '+shlex.quote('from pathlib import Path; Path("'+token_dir+'/token.toml").write_bytes(bytes([255]))'),root=True);authenticate('malformed_utf8',False);run(f'cp -p {token_dir}/token.toml.test-backup {token_dir}/token.toml',root=True)
    run('tee '+policy,root=True,data='malformed [toml');authenticate('corrupt_policy_toml',False)
    run('tee '+policy,root=True,data=original_policy.decode())
    run(f'{binary} usb revoke {token_id}',root=True);authenticate('revoked',False)
    assert run(f'{binary} usb verify --path {mount} --user pamtest',root=True,check=False)[0]!=0
    time.sleep(2)
    received=[r for r in notifications() if r['rule_id']==ruleid]
    assert len(received)==2,'failure produced success notification or event duplicated'
    stop_monitor()
    # Fixed binary ignores untrusted path selectors; wrong service/type fails closed.
    for env in ['PAM_USER=pamtest PAM_SERVICE=sshd PAM_TYPE=auth','PAM_USER=pamtest PAM_SERVICE=pam-manager-test PAM_TYPE=account','PAM_USER=../root PAM_SERVICE=pam-manager-test PAM_TYPE=auth']:
        assert run('env '+env+' '+helper+' auth usb',root=True,check=False)[0]!=0
    evidence['environment_injection_rejected']=True
    final=run('sha256sum /etc/pam.conf /etc/pam.d/* /etc/sudoers /etc/sudoers.d/*',root=True)[1]
    (setup/('usb-security-after-'+runid+'.sha256')).write_bytes(final)
    after={line.split(None,1)[1]:line.split(None,1)[0] for line in final.decode().splitlines()}
    assert all(after.get(path)==digest for path,digest in hashes.items()),'existing security configuration changed'
    assert set(after)-set(hashes)=={service_path},'unexpected security file added'
    evidence['existing_security_hashes_unchanged']=len(hashes)
    evidence['only_added_security_file']=service_path
    # Scan retained journal plus saved notifications for the actual secret's hex/raw text.
    scan='from pathlib import Path; import subprocess; secret=Path("'+token_dir+'/token.key.test-backup").read_bytes(); out=subprocess.check_output(["journalctl","--no-pager","-o","json"]).decode()+Path("/home/pamadmin/.local/state/pam-manager/notifications.jsonl").read_text(); assert secret.hex() not in out; print("secret scan clean")'
    evidence['secret_scan']=run('python3 -c '+shlex.quote(scan),root=True)[1].decode().strip()
    assert subprocess.run(['ssh','-o','BatchMode=yes','pam-manager-test','/usr/bin/true'],capture_output=True,timeout=15).returncode==0
    run('/usr/bin/true',root=True)
    evidence['ssh_sudo_still_work']=True
    evidence['completed']=True
    print(json.dumps(evidence,ensure_ascii=False,indent=2))
finally:
    try:
        stop_monitor()
        if prepared and not evidence['completed']:
            run(f'rm -f {token_dir}/token.key',root=True,check=False)
            run(f'cp -p {token_dir}/token.key.test-backup {token_dir}/token.key',root=True,check=False)
            run(f'cp -p {token_dir}/token.toml.test-backup {token_dir}/token.toml',root=True,check=False)
            run('tee '+policy,root=True,data=original_policy.decode(),check=False)
            run('chmod 600 '+policy,root=True,check=False)
    finally:
        (setup/'usb-e2e-evidence.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8')
        client.close()
