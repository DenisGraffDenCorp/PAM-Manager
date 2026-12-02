"""Disposable VM only: actual key login account gate, confirmation and exact rollback."""
import json,shlex,subprocess,time,uuid
from pathlib import Path
import paramiko
setup=Path.home()/'Documents/PAM-Manager-Test-Setup';password=(setup/'user-password.txt').read_text().strip()
client=paramiko.SSHClient();client.load_host_keys(str(Path.home()/'.ssh/pam-manager-test-known-hosts'));client.set_missing_host_key_policy(paramiko.RejectPolicy());client.connect('127.0.0.1',port=2222,username='pamtest',key_filename=str(Path.home()/'.ssh/pam-manager-test'),allow_agent=False,look_for_keys=False,timeout=15)
binary='/usr/local/bin/pam-manager';helper='/usr/local/libexec/pam-manager-usb';config='/etc/pam-manager/sshd-usbssh.toml';mount='/mnt/pam-manager-usbssh-test';image='/var/lib/pam-manager-test/usbssh-token.img';base='/home/pamtest/pam-manager-ssh-gate-test';runid=uuid.uuid4().hex[:8];evidence={'completed':False};active=None;monitor=None

def run(command,root=True,check=True):
 i,o,e=client.exec_command(("sudo -S -k -p '' "if root else '')+command,timeout=35)
 if root:i.write(password+'\n')
 i.flush();i.channel.shutdown_write();out=o.read();err=e.read();code=o.channel.recv_exit_status()
 if check and code:raise RuntimeError(f'{command}: {code}: {err.decode(errors="replace")}')
 return code,out,err

def py(code):return run('/usr/bin/python3 -c '+shlex.quote(code))
def cli(args,check=True):return run(binary+' --lang en pam '+args,check=check)
def plans():return json.loads(cli('plan --policy '+config+' --json')[1])
def txs():return json.loads(cli('transactions')[1])
def sha():return run('/usr/bin/sha256sum /etc/pam.d/sshd')[1].decode().split()[0]
def apply(p,extra=''):return json.loads(cli('apply --policy '+config+' --expect-hash '+p['before']['hash']+' --expect-plan '+p['plan_hash']+' '+extra)[1])
def mounted(present):
 is_mounted=run('/usr/bin/mountpoint -q '+mount,check=False)[0]==0
 if present and not is_mounted:run('/usr/bin/mount -o loop,nodev,nosuid,noexec '+image+' '+mount)
 if not present and is_mounted:run('/usr/bin/umount '+mount)

def ssh(user,expected=True):
 key={'pamtest':Path.home()/'.ssh/pam-manager-test','pamadmin':setup/'ssh-admin-recovery','usbssh':setup/'usbssh-ed25519'}[user]
 args=['ssh','-F','NUL','-p','2222','-i',str(key),'-o','UserKnownHostsFile='+str(Path.home()/'.ssh/pam-manager-test-known-hosts'),'-o','StrictHostKeyChecking=yes','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','PreferredAuthentications=publickey','-o','PasswordAuthentication=no','-o','KbdInteractiveAuthentication=no','-o','ConnectTimeout=5',user+'@127.0.0.1','/usr/bin/id -un']
 r=subprocess.run(args,capture_output=True,timeout=15);assert (r.returncode==0)==expected,(user,r.returncode,r.stdout,r.stderr)
 if expected:assert r.stdout.decode().strip()==user
 result={'user':user,'exit':r.returncode,'stdout':r.stdout.decode().strip(),'stderr':r.stderr.decode().strip()};evidence.setdefault('ssh_connections',[]).append(result);return result

def records():return [json.loads(l) for l in run('/usr/bin/journalctl --no-pager -o json -n 150 -t pam-manager-usb')[1].splitlines()]
def audit(expected,reason=None):
 found=[r for r in records() if (a:=json.loads(r.get('MESSAGE','{}'))).get('user')=='usbssh' and a.get('service')=='sshd' and a.get('success')==expected and (reason is None or a.get('reason')==reason)]
 assert found,'matching real SSH USB audit missing';r=found[-1];assert r['_UID']=='0'and r['_EXE']==helper;evidence.setdefault('audit',[]).append(r);return r

def received():return [json.loads(l) for l in run('/usr/bin/cat /home/pamadmin/.local/state/pam-manager/notifications.jsonl')[1].splitlines() if json.loads(l)['rule_id']==ruleid]
def stop():
 global monitor
 if monitor is not None:
  channel,out,err=monitor
  if not channel.exit_status_ready():pid=run('/usr/bin/cat '+base+'/monitor.pid')[1].decode().strip();assert pid.isdigit();run('/usr/bin/kill -INT '+pid)
  assert channel.recv_exit_status()==0,err.read();monitor=None
try:
 static='/home/pamtest/pam-manager-build/target/x86_64-unknown-linux-gnu/release/pam-manager'
 for target in [binary,helper]:run('/usr/bin/install -m 0755 '+static+' '+target)
 run('/usr/bin/install -m 0600 /home/pamtest/pam-manager-build/current/examples/sshd-usbssh-policy.toml '+config)
 mounted(True);ssh('pamtest');ssh('pamadmin');ssh('usbssh');run('/usr/sbin/sshd -t')
 expected=json.loads((setup/'ssh-security-before.json').read_text());assert sha()==expected['/etc/pam.d/sshd']
 p=plans();assert p['service']=='sshd'and p['managed_user']=='usbssh'and p['pam_type']=='account';assert p['removed']==[]
 original=run('/usr/bin/cat /etc/pam.d/sshd')[1].decode();block='# BEGIN PAM MANAGER SSH USB GATE\n# Managed user: usbssh; PAM phase: account\naccount [success=1 default=ignore] pam_succeed_if.so quiet user != usbssh\naccount required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb account ssh-usb\n# END PAM MANAGER SSH USB GATE\n';assert p['desired'].replace(block,'',1)==original;evidence['plan']=p
 # Before any change, helper owner/existence prerequisites must reject with zero transactions.
 ids={t['id']for t in txs()}
 run('/usr/bin/chown pamtest:pamtest '+helper)
 try:assert cli('apply --policy '+config+' --expect-hash '+p['before']['hash']+' --expect-plan '+p['plan_hash'],False)[0]!=0
 finally:run('/usr/bin/chown root:root '+helper)
 assert {t['id']for t in txs()}==ids
 run('/usr/bin/mv '+helper+' '+helper+'.guard-test')
 try:assert cli('apply --policy '+config+' --expect-hash '+p['before']['hash']+' --expect-plan '+p['plan_hash'],False)[0]!=0
 finally:run('/usr/bin/mv '+helper+'.guard-test '+helper)
 assert {t['id']for t in txs()}==ids;evidence['helper_preconditions_no_changes']=True
 # Root monitor uses only this scoped success rule; control connection remains open.
 ruleid='ssh-usb-'+runid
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
user="usbssh"
service="sshd"
event_type="usb_authentication_success"
result="success"
[[rules.actions]]
type="ssh"
target="admin-test"
'''
 run('/usr/bin/mkdir -p '+base,root=False);run('/usr/bin/chmod 0700 '+base,root=False)
 rulespath=base+'/rules-'+runid+'.toml'
 with client.open_sftp()as sf:
  with sf.open(rulespath,'w')as f:f.write(rules)
  sf.chmod(rulespath,0o600)
 inner=f'echo $$ > {base}/monitor.pid; exec env XDG_STATE_HOME={base}/monitor-{runid} {binary} --lang en monitor --rules {rulespath}'
 i,o,e=client.exec_command("sudo -S -k -p '' sh -c "+shlex.quote(inner),timeout=30);i.write(password+'\n');i.flush();i.channel.shutdown_write();monitor=(o.channel,o,e);diag=b'';deadline=time.monotonic()+12
 while b'monitor ready'not in diag and time.monotonic()<deadline:
  if o.channel.recv_stderr_ready():diag+=o.channel.recv_stderr(4096)
  if o.channel.exit_status_ready():raise RuntimeError(diag.decode())
  time.sleep(.1)
 assert b'monitor ready'in diag
 t=apply(p);active=t['id'];assert t['state']=='pending_confirmation';assert t['confirmation_deadline'];assert sha()==p['after_hash'];evidence['transaction']=t
 assert run('/usr/bin/systemctl is-active pam-manager-rollback-'+active+'.timer')[1].strip()==b'active'
 # New connections only: key authenticates, USB gates PAM account.
 ssh('usbssh');audit(True,'valid');deadline=time.monotonic()+12
 while not received()and time.monotonic()<deadline:time.sleep(.2)
 assert received();evidence['notification']=received()[0];assert evidence['notification']['username']=='usbssh'and evidence['notification']['service']=='sshd'and evidence['notification']['event_type']=='usb_authentication_success'
 mounted(False);before=len(received());ssh('usbssh',False);audit(False,'token_missing');ssh('pamtest');ssh('pamadmin');time.sleep(.4);assert len(received())==before;evidence['failure_no_success_notification']=True
 mounted(True);run('/usr/bin/cp -p '+mount+'/pam-manager/token.key '+mount+'/pam-manager/token.key.ssh-backup')
 py("from pathlib import Path;p=Path('/mnt/pam-manager-usbssh-test/pam-manager/token.key');p.write_bytes(bytes([0])*32)")
 try:ssh('usbssh',False);audit(False,'token_invalid');ssh('pamtest')
 finally:run('/usr/bin/cp -p '+mount+'/pam-manager/token.key.ssh-backup '+mount+'/pam-manager/token.key')
 ssh('usbssh');audit(True,'valid');run('/usr/sbin/sshd -t');ssh('pamtest')
 confirmed=json.loads(cli('confirm '+active)[1]);assert confirmed['state']=='committed';evidence['confirmed']=confirmed
 assert run('/usr/bin/systemctl is-active pam-manager-rollback-'+active+'.timer',check=False)[0]!=0
 rollback=json.loads(cli('rollback '+active)[1]);active=None;assert rollback['state']=='rolled_back';assert sha()==expected['/etc/pam.d/sshd'];run('/usr/sbin/sshd -t');evidence['manual_rollback']=rollback
 mounted(False);ssh('usbssh');ssh('pamtest');ssh('pamadmin');mounted(True);stop()
 # Non-confirmed real apply expires independently of the initiating SSH process.
 p=plans();t=apply(p,'--test-failpoint short-confirmation');active=t['id'];assert t['state']=='pending_confirmation'and sha()==p['after_hash'];evidence['timed_transaction']=t
 client.close();time.sleep(2);client=paramiko.SSHClient();client.load_host_keys(str(Path.home()/'.ssh/pam-manager-test-known-hosts'));client.set_missing_host_key_policy(paramiko.RejectPolicy());client.connect('127.0.0.1',port=2222,username='pamtest',key_filename=str(Path.home()/'.ssh/pam-manager-test'),allow_agent=False,look_for_keys=False,timeout=15)
 deadline=time.monotonic()+25
 while time.monotonic()<deadline:
  state=next(x for x in txs()if x['id']==active)
  if state['state']=='rolled_back':break
  time.sleep(1)
 assert state['state']=='rolled_back',state;active=None;assert sha()==expected['/etc/pam.d/sshd'];evidence['timed_result']=state;run('/usr/sbin/sshd -t');mounted(False);ssh('usbssh');ssh('pamtest');mounted(True)
 # Final comparison includes SSH config; no configuration tweak needed.
 raw=py("from pathlib import Path;import hashlib,json;m=json.loads(Path('/var/lib/pam-manager-test/ssh-baseline/security.json').read_text());after={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in m};assert after==m;print(json.dumps(after,indent=2))")[1];(setup/'ssh-security-after.json').write_bytes(raw);evidence['security_files_unchanged']=len(json.loads(raw));evidence['final_sshd_hash']=sha();evidence['recovery_empty']=json.loads(cli('recovery')[1])==[];evidence['completed']=True
finally:
 stop()
 if active:cli('rollback '+active,check=False)
 mounted(True)
 (setup/'ssh-gate-e2e-evidence.json').write_text(json.dumps(evidence,indent=2),encoding='utf8');client.close()
print(json.dumps(evidence,indent=2))
