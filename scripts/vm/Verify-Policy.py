"""Explicit isolated disposable VM transaction integration; no production PAM service edits."""
import json, shlex, time, uuid
from pathlib import Path
import paramiko
setup=Path.home()/'Documents/PAM-Manager-Test-Setup'
pw=(setup/'user-password.txt').read_text().strip()
c=paramiko.SSHClient();c.load_host_keys(str(Path.home()/'.ssh/pam-manager-test-known-hosts'));c.set_missing_host_key_policy(paramiko.RejectPolicy());c.connect('127.0.0.1',port=2222,username='pamtest',key_filename=str(Path.home()/'.ssh/pam-manager-test'),allow_agent=False,look_for_keys=False)
binary='/usr/local/bin/pam-manager'; config='/etc/pam-manager/test-policy.toml'; pam='/etc/pam.d/pam-manager-test'; medium='/mnt/pam-manager-usb-test'; evidence={'completed':False}; active=None
policy_backup='/var/lib/pam-manager-test/policy-baseline/usb-before-'+uuid.uuid4().hex+'.toml'
saved_policy=False

def run(cmd,root=True,check=True):
 i,o,e=c.exec_command(("sudo -S -k -p '' " if root else '')+cmd,timeout=40)
 if root:i.write(pw+'\n')
 i.flush();i.channel.shutdown_write();out=o.read();err=e.read();code=o.channel.recv_exit_status()
 if check and code:raise RuntimeError(f'{cmd}: exit {code}: {err.decode(errors="replace")}')
 return code,out,err

def py(code):return run('/usr/bin/python3 -c '+shlex.quote(code))
def cli(args,check=True,root=True):return run(binary+' --lang en pam '+args,root,check)
def sha():return run('/usr/bin/sha256sum '+pam)[1].decode().split()[0]
def txs():return json.loads(cli('transactions')[1])
def plan():return json.loads(cli('plan --policy '+config+' --json')[1])
def apply(p,extra='',check=True):return cli('apply --policy '+config+' --expect-hash '+(p['before']['hash'] if p['before'] else 'absent')+' --expect-plan '+p['plan_hash']+' '+extra,check)
def auth(expected):
 code,out,err=run('/usr/bin/pamtester pam-manager-test pamtest authenticate',check=False);assert (code==0)==expected,(code,out,err);return code

def pair():
 assert auth(True)==0
 run('/usr/bin/mv '+medium+'/pam-manager/token.key '+medium+'/pam-manager/token.key.policy-hidden')
 try:assert auth(False)!=0
 finally:run('/usr/bin/mv '+medium+'/pam-manager/token.key.policy-hidden '+medium+'/pam-manager/token.key')
 return {'valid':0,'missing_secret':1}

def rollback(id):return json.loads(cli('rollback '+id)[1])
try:
 run('/usr/bin/install -m 0755 /home/pamtest/pam-manager-build/target/x86_64-unknown-linux-gnu/release/pam-manager '+binary)
 run('/usr/bin/install -m 0600 /home/pamtest/pam-manager-build/current/examples/pam-manager-test-policy.toml '+config)
 if run('/usr/bin/mountpoint -q '+medium,check=False)[0]:run('/usr/bin/mount -o loop,nodev,nosuid,noexec /var/lib/pam-manager-test/token-medium.img '+medium)
 # Save and restore own protected test registration; no token secrets leave VM.
 run('/usr/bin/cp -p /etc/pam-manager/usb.toml '+policy_backup)
 saved_policy=True
 py("""from pathlib import Path
import tomllib

policy = Path('/etc/pam-manager/usb.toml')
prefix, *blocks = policy.read_text().split('[[tokens]]')
matches = 0
for index, block in enumerate(blocks):
    record = tomllib.loads('[[tokens]]' + block)['tokens'][0]
    if record['user'] == 'pamtest' and record['path'] == '/mnt/pam-manager-usb-test' and record['test_medium']:
        matches += 1
        blocks[index] = block.replace('revoked = true', 'revoked = false')
assert matches == 1
policy.write_text(prefix + ''.join('[[tokens]]' + block for block in blocks))
""")
 before=sha();evidence['before_hash']=before
 old=txs();p=plan();assert p['added']==['# PAM Manager: TEST SERVICE ONLY; managed USB authentication'];assert p['removed']==[];assert sha()==before and txs()==old
 dry=json.loads(cli('apply --policy '+config+' --dry-run --json')[1]);assert dry==p;assert txs()==old
 evidence['plan']=p
 # No root escalation, no stale hash or fingerprint acceptance.
 assert cli('apply --policy '+config+' --expect-hash '+before+' --expect-plan '+p['plan_hash'],root=False,check=False)[0]!=0
 assert cli('apply --policy '+config+' --expect-hash '+'0'*64+' --expect-plan '+p['plan_hash'],check=False)[0]!=0
 assert cli('apply --policy '+config+' --expect-hash '+before+' --expect-plan '+'0'*64,check=False)[0]!=0
 args='apply --policy '+config+' --expect-hash '+p['before']['hash']+' --expect-plan '+p['plan_hash']
 t=json.loads(run('/usr/bin/env -i HOME=/nonexistent PATH=/nonexistent LD_PRELOAD=/nonexistent '+binary+' --lang en pam '+args)[1]);evidence['controlled_subprocess_environment']=True;active=t['id'];assert t['state']=='committed';assert sha()==p['after_hash'];evidence['success_transaction']=t;evidence['after_hash']=sha();evidence['after_apply_pam']=pair()
 assert plan()['changes']==False
 assert rollback(active)['state']=='rolled_back';active=None;assert sha()==before;evidence['manual_rollback_pam']=pair();evidence['manual_restored_hash']=sha()
 # Controlled failure happens after atomic apply, not at pre-validation.
 ids={x['id'] for x in txs()};code,out,err=apply(plan(),'--test-failpoint post-check',False);assert code!=0 and b'rolled_back' in err
 t=next(x for x in txs() if x['id'] not in ids);assert t['state']=='rolled_back';assert sha()==before;evidence['automatic_rollback']={'transaction':t,'error':err.decode(),'restored_hash':sha(),'pam':pair()}
 # Abrupt process exit after backup and after rename, before any applied/commit state.
 evidence['crashes']=[]
 for point,wanted in [('after-backup','before'),('after-rename','after')]:
  ids={x['id'] for x in txs()};code,out,err=apply(plan(),'--test-failpoint '+point,False);assert code==86,(code,err)
  t=next(x for x in txs() if x['id'] not in ids);active=t['id'];assert t['state']=='backed_up'
  status=json.loads(cli('recovery')[1]);entry=next(x for x in status if x[0]['id']==active);assert entry[1].startswith(wanted)
  if point=='after-rename':
   py("from pathlib import Path;p=Path('/etc/pam.d/pam-manager-test');p.write_bytes(b'# third party\\n'+p.read_bytes())")
   assert 'unexpected' in cli('recovery')[1].decode();assert cli('rollback '+active,check=False)[0]!=0
   # Explicit test fixture repair reinstates the exact applied candidate; engine then performs recovery.
   py("from pathlib import Path;p=Path('/etc/pam.d/pam-manager-test');b=p.read_bytes();assert b.startswith(b'# third party\\n');p.write_bytes(b[len(b'# third party\\n'):])")
  restored=rollback(active);active=None;assert sha()==before
  evidence['crashes'].append({'failpoint':point,'interrupted':t,'status':entry[1],'recovered':restored['state'],'restored_hash':sha(),'pam':pair()})
 # Preview file security guards in the actual isolated namespace.
 evidence['filesystem_guards']=[]
 for name,attack,repair in [
  ('unsafe_mode','/usr/bin/chmod 0666 '+pam,'/usr/bin/chmod 0644 '+pam),
  ('wrong_owner','/usr/bin/chown pamtest:pamtest '+pam,'/usr/bin/chown root:root '+pam),
  ('hardlink','/usr/bin/ln '+pam+' /var/lib/pam-manager-test/policy-baseline/pam-hardlink','/usr/bin/rm /var/lib/pam-manager-test/policy-baseline/pam-hardlink')]:
  run(attack)
  try:assert cli('plan --policy '+config,check=False)[0]!=0;evidence['filesystem_guards'].append(name)
  finally:run(repair)
 # Stale preview with identical bytes but a new inode.
 p=plan();run('/usr/bin/cp -p '+pam+' /var/lib/pam-manager-test/policy-baseline/inode-copy');run('/usr/bin/mv /var/lib/pam-manager-test/policy-baseline/inode-copy '+pam);assert apply(p,check=False)[0]!=0;evidence['stale_inode_rejected']=True
 # Cross-process lock collision holds the real root-owned engine lock.
 i,o,e=c.exec_command("sudo -S -k -p '' /usr/bin/python3 -c "+shlex.quote("import fcntl,time;f=open('/var/lib/pam-manager/backups/apply.lock','r+');fcntl.flock(f,fcntl.LOCK_EX);print('locked',flush=True);time.sleep(5)"));i.write(pw+'\n');i.flush();i.channel.shutdown_write();assert o.readline().strip()=='locked'
 ids={t['id'] for t in txs()};code,out,err=apply(plan(),check=False);assert code!=0 and b'busy' in err;assert {t['id'] for t in txs()}==ids;assert sha()==before;assert o.channel.recv_exit_status()==0;evidence['concurrent_apply_busy_no_changes']=True
 evidence['audit_records']=[json.loads(line) for line in run('/usr/bin/journalctl --no-pager -o json -t pam-manager-policy --output-fields=MESSAGE,_UID,_EXE')[1].splitlines()]
 assert all(x['_UID']=='0' and x['_EXE']==binary for x in evidence['audit_records'])
 assert {'policy_plan_created','policy_applied','policy_apply_failed','policy_rolled_back'}<= {json.loads(x['MESSAGE'])['event_type'] for x in evidence['audit_records']}
 raw=run('/usr/bin/sha256sum /etc/pam.conf /etc/pam.d/* /etc/sudoers /etc/sudoers.d/*')[1];assert sorted(raw.splitlines())==sorted((setup/'policy-security-before.sha256').read_bytes().splitlines());(setup/'policy-security-after.sha256').write_bytes(raw);evidence['security_files_unchanged']=len(raw.splitlines());evidence['final_hash']=sha();evidence['recovery_empty']=json.loads(cli('recovery')[1])==[]
 run('/usr/bin/true');run('/usr/bin/true',root=False);evidence['completed']=True
finally:
 try:
  if active:rollback(active)
 finally:
  try:
   if saved_policy:
    run('/usr/bin/cp -p '+policy_backup+' /etc/pam-manager/usb.toml')
    run('/usr/bin/rm '+policy_backup)
  finally:
   (setup/'policy-e2e-evidence.json').write_text(json.dumps(evidence,indent=2),encoding='utf8')
   c.close()
print(json.dumps(evidence,indent=2))
