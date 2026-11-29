#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°39  (malware capability)

+ Anti-analysis capability (emulator / root / instrumentation detection)
? Flags PRESENCE of the characteristic string/constant signatures used to detect emulators, root, and
  Frida/Xposed/debuggers. These strings are SPECK's sweet spot (static constant patterns).
! Indicator, not a verdict.
'''

class Rule39(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(39, "Anti-analysis capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": ["ro.kernel.qemu", "goldfish", "ranchu", "/dev/socket/qemud", "generic_x86", "vbox86"],
			 "strings": True, "sev": R.WARNING, "msg": "Emulator-detection signature present (QEMU/goldfish props)"},
			{"kw": ["/system/xbin/su", "/system/app/Superuser", "test-keys", "/sbin/su", "Superuser.apk"],
			 "strings": True, "sev": R.WARNING, "msg": "Root-detection signature present (su paths / test-keys)"},
			{"kw": ["de.robv.android.xposed", "XposedBridge", "frida-server", "/proc/self/maps", "27042", "LIBFRIDA"],
			 "strings": True, "sev": R.WARNING, "msg": "Instrumentation/debugger-detection signature present (Frida/Xposed)"},
		])
