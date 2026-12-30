#!/usr/bin/env python3
"""Create an isolated build tree; vendored upstream sources remain pristine."""
import argparse, pathlib, shutil
from registration import register_driver_table
from auth_preparation import patch_sme

def adapt_background_scan(source):
    # Keep upstream RSSI hysteresis and network selection. Two short scans
    # on the same connection are enough before returning to the long period.
    short_budget = "\tdata->max_short_scans = data->long_interval / data->short_interval + 1;\n"
    all_directed = "\tparams.num_ssids = 1;\n"
    for anchor in (short_budget, all_directed):
        if source.count(anchor) != 1:
            raise ValueError("Cannot uniquely locate upstream bgscan simple policy")
    source = source.replace(short_budget, short_budget +
                            "\tif (data->max_short_scans > 2)\n\t\tdata->max_short_scans = 2;\n")
    return source.replace(all_directed,
                          "\tparams.only_new_results = 1;\n"
                          "\tparams.num_ssids = data->ssid->scan_ssid ? 1 : 0;\n")

p=argparse.ArgumentParser();p.add_argument('--output',required=True);p.add_argument('--openssl',required=True);p.add_argument('--host',action='store_true');a=p.parse_args()
root=pathlib.Path(__file__).resolve().parent.parent;out=pathlib.Path(a.output).resolve();ssl=pathlib.Path(a.openssl).resolve()
if out==root or root in out.parents and out.name not in ('supplicant-source','supplicant-host'): raise SystemExit('Use an isolated supplicant-source directory')
if not (out/'wpa_supplicant/Makefile').exists(): shutil.copytree(root/'Vendor/wpa_supplicant',out,dirs_exist_ok=True)
for f in ('driver_ath9kmac.c','Ath9kAdvancedClient.c','Ath9kAdvancedClient.h'):shutil.copy2(root/'Supplicant'/f,out/'src/drivers'/f)
shutil.copy2(root/'Supplicant/l2_packet_ath9kmac.c',out/'src/l2_packet/l2_packet_ath9kmac.c')
shutil.copy2(root/'Supplicant/ath9kmac_sme.inc',out/'wpa_supplicant/ath9kmac_sme.inc')
p=out/'wpa_supplicant/sme.c';p.write_text(patch_sme(p.read_text()))
shutil.copy2(root/'Supplicant/ath9k_ft.inc',out/'wpa_supplicant/ath9k_ft.inc')
p=out/'wpa_supplicant/events.c'
events=(root/'Vendor/wpa_supplicant/wpa_supplicant/events.c').read_text()
anchor="static int wpas_select_network_from_last_scan("
hook="\t\tif (wpa_supplicant_connect(wpa_s, selected, ssid) < 0) {"
if events.count(anchor)!=2 or events.count(hook)!=1:
    raise ValueError("Missing scan-selection anchor for Ath9k FT")
at=events.rindex(anchor)
events=events[:at]+'#include "ath9k_ft.inc"\n'+events[at:]
p.write_text(events.replace(hook, """#if defined(CONFIG_IEEE80211R) && defined(CONFIG_DRIVER_ATH9KMAC)
        if (ath9k_auto_ds(wpa_s, selected, ssid)) return 0;
#endif
""" + hook))
p=out/'wpa_supplicant/bgscan_simple.c'
p.write_text(adapt_background_scan((root/'Vendor/wpa_supplicant/wpa_supplicant/bgscan_simple.c').read_text()))
(out/'src/Shared').mkdir(exist_ok=True)
for f in ('Ath9kAdvancedABI.h','Ath9kControlABI.h','Ath9kChannels.h','Ath9kHTCapabilities.h'):
    shutil.copy2(root/'Shared'/f,out/'src/Shared'/f)
p=out/'src/drivers/drivers.c';p.write_text(register_driver_table(p.read_text()))
p=out/'src/drivers/drivers.mak';extra='\nifdef CONFIG_DRIVER_ATH9KMAC\nDRV_CFLAGS += -DCONFIG_DRIVER_ATH9KMAC\nDRV_OBJS += ../src/drivers/driver_ath9kmac.o ../src/drivers/Ath9kAdvancedClient.o\nNEED_SME=y\nendif\n';p.write_text((root/'Vendor/wpa_supplicant/src/drivers/drivers.mak').read_text()+extra)
config='''CONFIG_DRIVER_ATH9KMAC=y
CONFIG_IPV6=y
CONFIG_L2_PACKET=ath9kmac
CONFIG_CTRL_IFACE=y
CONFIG_BACKEND=file
CONFIG_TLS=openssl
CONFIG_TLSV12=y
CONFIG_IEEE80211W=y
CONFIG_SAE=y
CONFIG_IEEE80211R=y
CONFIG_WNM=y
NEED_SHA384=y
NEED_SHA512=y
CONFIG_EAP_TLS=y
CONFIG_EAP_PEAP=y
CONFIG_EAP_TTLS=y
CONFIG_EAP_MSCHAPV2=y
CONFIG_EAP_GTC=y
CONFIG_EAP_MD5=y
CONFIG_EAPOL_TEST=y
CONFIG_BGSCAN_SIMPLE=y
NEED_GAS=y
NEED_FIPS186_2_PRF=y
CONFIG_NO_CONFIG_WRITE=y
CONFIG_NO_GITVER=y
CONFIG_MODULE_TESTS=y
CONFIG_DEBUG_FILE=y
CFLAGS += -O2 -Werror=implicit-function-declaration -I../src/Shared
'''
# Deliberately no WEP/TKIP/GCMP/Suite-B-192 claims: AR9287 path implements
# CCMP-128 and BIP-CMAC-128. WPA3-Personal and supported Enterprise use these.
if any(c.isspace() for c in str(out)+str(ssl)):raise SystemExit('Upstream make requires a build path without whitespace')
config+=f'CFLAGS += -I{ssl}/include\nLDFLAGS += -L{ssl}\n'
if a.host and not all((ssl/name).is_file() for name in ('libssl.a','libcrypto.a')):
    config+='LIBS += -lssl -lcrypto\n'
else:
    config+=f'LIBS += {ssl}/libssl.a {ssl}/libcrypto.a\n'
if a.host:config+='CONFIG_DRIVER_NONE=y\nCONFIG_EXT_PASSWORD_TEST=y\nCONFIG_TESTING_OPTIONS=y\n'
if not a.host:config+='CONFIG_OSX=y\nLIBS += -framework IOKit -framework CoreFoundation\nCFLAGS += -mmacosx-version-min=11.0\nLDFLAGS += -mmacosx-version-min=11.0\n'
(out/'wpa_supplicant/.config').write_text(config)
