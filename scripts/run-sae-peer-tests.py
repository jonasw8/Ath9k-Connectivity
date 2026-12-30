#!/usr/bin/env python3
"""Linux host regression: complete upstream SME/backend and a software SAE peer.

Requires a host build made by Supplicant/prepare.py --host and make. Links the
real compiled objects, replacing only the IOKit transport with the test peer.
The production app never includes this transport or any of these entry points.
"""
import argparse,json,os,pathlib,shlex,subprocess
p=argparse.ArgumentParser();p.add_argument('--build',required=True);p.add_argument('--output',required=True);a=p.parse_args()
root=pathlib.Path(__file__).resolve().parent.parent
source=pathlib.Path(a.build).resolve();out=pathlib.Path(a.output).resolve();out.mkdir(parents=True,exist_ok=True)
build=source/'build/wpa_supplicant'
flags=[x for x in shlex.split((build/'main.o.cmd').read_text()) if x.startswith('-D') and not x.startswith('-DTLS_DEFAULT_CIPHERS')]
cc=shlex.split(os.environ.get('CC','cc'))
includes=[]
for d in ('src','src/utils','src/drivers','src/l2_packet','wpa_supplicant'):includes+=['-isystem',str(source/d)]
objects=[f for f in build.rglob('*.o') if f.name not in {'main.o','wpa_cli.o','wpa_passphrase.o','Ath9kAdvancedClient.o'} and not f.name.startswith('l2_packet_')]
custom=build/'src/l2_packet/l2_packet_ath9kmac.o';assert custom.is_file(),'Build the new L2 backend first'
def compile_exe(name,main,objs,extra=()):
    with (out/(name+'-build.txt')).open('w') as log:
        cmd=cc+['-O1','-g','-Wall','-Wextra','-Werror']+includes+flags+list(extra)+[str(main)]+[str(x) for x in objs]+['-lssl','-lcrypto','-o',str(out/name)]
        r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT)
        if r.returncode:raise SystemExit('Build failed; see '+str(out/(name+'-build.txt')))
compile_exe('profiles',root/'tests/test_app_profiles.c',objects+[custom,build/'src/drivers/Ath9kAdvancedClient.o'])
with (out/'app-profiles.txt').open('w') as log:
    subprocess.run([str(out/'profiles'),str(out/'test-profile.conf')],stdout=log,stderr=subprocess.STDOUT,check=True)
compile_exe('peer',root/'tests/test_sae_peer.c',objects+[custom])
baseline=out/'l2-none.o'
with (out/'l2-baseline-build.txt').open('w') as log:
    subprocess.run(cc+['-O1']+includes+flags+['-c',str(root/'Vendor/wpa_supplicant/src/l2_packet/l2_packet_none.c'),'-o',str(baseline)],stdout=log,stderr=subprocess.STDOUT,check=True)
compile_exe('peer-baseline',root/'tests/test_sae_peer.c',objects+[baseline],['-DATH9K_BASELINE_IDENTITY'])
results=[]
for group in (19,20,21):
    for mode in (0,1,2):
        config=out/'peer.conf';config.write_text('country=BR\nsae_groups='+str(group)+'\nnetwork={\nssid="TESTSAE"\nkey_mgmt=SAE\nsae_password="Test-Only-Password"\nsae_pwe='+str(mode)+'\nieee80211w=2\npairwise=CCMP\ngroup=CCMP\ngroup_mgmt=AES-128-CMAC\n}\n')
        for kind in ('positive','wrong-password','baseline'):
            if kind!='positive' and (group!=19 or mode==2):continue
            cmd=[str(out/('peer-baseline' if kind=='baseline' else 'peer')),str(config),str(int(mode!=0))]
            if kind=='wrong-password':cmd.append('wrong-password')
            with (out/(f'{kind}-group{group}-pwe{mode}.txt')).open('w') as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=12)
            expected=1 if kind=='baseline' else 0
            if r.returncode!=expected:raise SystemExit(f'Failed: {kind}, group {group}, PWE {mode}, exit {r.returncode}')
            results.append({'case':kind,'group':group,'sae_pwe':mode,'result':'reproduced Confirm failure' if kind=='baseline' else 'passed'})
for mode in (0,1):
    config=out/'peer.conf'
    profile='country=BR\nsae_groups=19\nnetwork={\nssid="TESTSAE"\nkey_mgmt=SAE\nsae_password="Test-Only-Password"\nsae_pwe='+str(mode)+'\nieee80211w=2\npairwise=CCMP\ngroup=CCMP\ngroup_mgmt=AES-128-CMAC\n'
    config.write_text(profile+'}\n')
    for fault in ('drop-commit','drop-confirm','no-ack-confirm','no-response','no-ready','stale-generation','drop-assoc','pmksa-cache','cache-reject','four-way','initial-channel-hit','initial-channel-miss','bgscan-pacing'):
        if fault=='bgscan-pacing':
            config.write_text(profile+'bgscan="simple:1:-67:5"\n}\n')
        with (out/f'{fault}-pwe{mode}.txt').open('w') as log:
            r=subprocess.run([str(out/'peer'),str(config),str(mode),fault],stdout=log,stderr=subprocess.STDOUT,timeout=12)
        if r.returncode:raise SystemExit(f'Failed: {fault}, PWE {mode}, exit {r.returncode}')
        results.append({'case':fault,'group':19,'sae_pwe':mode,'result':'passed'})
compile_exe('modules',root/'tests/test_upstream_modules.c',objects+[custom,build/'src/drivers/Ath9kAdvancedClient.o'])
with (out/'modules.txt').open('w') as log:subprocess.run([str(out/'modules')],stdout=log,stderr=subprocess.STDOUT,check=True,timeout=60)
results.append({'case':'complete upstream modules','result':'passed'})
config.unlink(missing_ok=True)
(out/'results.json').write_text(json.dumps(results,indent=2)+'\n');print(json.dumps(results))
