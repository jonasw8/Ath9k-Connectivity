#!/usr/bin/env python3
"""Installer integration in a disposable mock root. No privileged calls."""
from pathlib import Path
import plistlib, subprocess, tempfile, os
source=Path(__file__).resolve().parents[1]
label='br.com.jonasw8.ath9k.prelogin'
template=source/'Prelogin'/(label+'.plist')
job=plistlib.loads(template.read_bytes())
assert job['ProgramArguments']==['/Library/PrivilegedHelperTools/'+label+'/prelogin','--run']
assert job['UserName']=='root' and job['Umask']==63 and job['KeepAlive']
with tempfile.TemporaryDirectory() as base:
    root=Path(base)
    for folder in ('bin','Library/LaunchDaemons','private/var/run','scripts','Prelogin','build/Release/Ath9k Connectivity.app/Contents/MacOS'):
        (root/folder).mkdir(parents=True)
    (root/'Prelogin'/template.name).write_bytes(template.read_bytes())
    def command(name,body):
        path=root/name
        path.write_text('#!/bin/sh\nset -eu\n'+body+'\n')
        path.chmod(0o700)
    command('build/Release/prelogin','echo "$1" >> "$ROOT/calls"')
    command('build/Release/Ath9k Connectivity.app/Contents/MacOS/ath9k-supplicant','exit 1')
    for program,response in [('id','0'),('uname','Darwin'),('stat','0:700'),('plutil','ok'),('codesign','ok')]:
        command('bin/'+program,'echo '+response)
    command('bin/install','if [ "$1" = -d ]; then mkdir -p "$8";else cp "$7" "$8";chmod "$2" "$8";fi')
    command('bin/launchctl','case "$1" in print) test -e "$ROOT/running";; bootout) rm "$ROOT/running";; bootstrap) test -z "$FAIL" && touch "$ROOT/running";; enable) true;; *) exit 1;; esac')
    text=(source/'scripts/prelogin.sh').read_text()
    text=text.replace('PATH=/usr/bin:', 'PATH="$ROOT/bin":/usr/bin:').replace('/Library/', '"$ROOT"/Library/').replace('/private/var/', '$ROOT/private/var/')
    script=root/'scripts/prelogin.sh'
    script.write_text(text)
    def run(mode,success=True,fail=''):
        result=subprocess.run(['/bin/sh',str(script),mode],env={'ROOT':base,'FAIL':fail},capture_output=True)
        assert (result.returncode==0)==success,(mode,result.stderr)
    dest=root/'Library/PrivilegedHelperTools'/label
    run('install',False,'fail')
    assert not dest.exists() and not (root/'running').exists()
    run('install')
    assert (dest/'prelogin').is_file() and (root/'running').exists()
    run('install',False)
    command('bin/sysctl','echo "{ sec = 12345, usec = 0 } Thu"')
    command('bin/sudo','exec "$@"')
    proof=root/'private/var/run'/(label+'.status')
    for fixture,valid in [('boot=12345 time=12456 state=linked-ipv4',True),
                          ('boot=12340 time=12456 state=linked-ipv4',False),
                          ('boot=12345 time=12456 state=authenticating',False)]:
        proof.write_text(fixture)
        run('verify',valid)
    previous=(dest/'prelogin').read_bytes()
    calls=(root/'calls').read_text()
    command('build/Release/prelogin','exit 1')
    run('upgrade',False)
    assert (dest/'prelogin').read_bytes()==previous and (root/'running').exists()
    assert not list(dest.glob('.upgrade.*')) and (root/'calls').read_text()==calls
    command('build/Release/prelogin','echo "v2 $1" >> "$ROOT/calls"')
    run('upgrade')
    assert (dest/'prelogin').read_bytes()!=previous and (root/'running').exists()
    assert not list(dest.glob('.upgrade.*')) and (root/'calls').read_text()==calls+'v2 --check\n'
    run('configure')
    assert (root/'running').exists()
    run('remove')
    assert not (root/'running').exists() and not dest.exists() and '--forget' in (root/'calls').read_text()
print('Prelogin: mocked install, in-place upgrade, rollback, reconfigure and removal passed')
