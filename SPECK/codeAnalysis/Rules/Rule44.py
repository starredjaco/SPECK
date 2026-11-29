#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°44  (malware capability -- MANIFEST COMBINATIONS)

+ Dangerous manifest combinations
? Flags combinations in AndroidManifest.xml that are rarely benign together:
  - SMS + INTERNET + BOOT_COMPLETED permissions (SMS-trojan persistence shape)
  - Accessibility + overlay permissions
  - BOOT_COMPLETED receiver + a declared service (persistence shape)
  - exported service/receiver/provider with no android:permission guard
  - no launcher activity (hidden app)
! Indicators, not verdicts.
'''


def _tok(instr, sev, msg):
	return {R.INSTR: instr, R.ERRORTYPE: sev, R.ERRORMSG: msg, R.NBOBRACES: 0, R.NBCBRACES: 0}


class Rule44(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(44, "Dangerous manifest combinations")

	def run(self):
		if self.manifest is None:
			self.store(44)
			return
		xr = XmlReader(self.manifest)

		def tags(name):
			return Common.get_xml_tag_args(xr, name)

		def args_str(tag):
			return " ".join(tag.get("args", []))

		perms = " ".join(args_str(t) for t in tags("uses-permission"))
		has = lambda *names: any(n in perms for n in names)

		services = tags("service")
		receivers = tags("receiver")

		# a) SMS + INTERNET + BOOT_COMPLETED
		if has("SEND_SMS", "RECEIVE_SMS", "READ_SMS") and has("INTERNET") and has("RECEIVE_BOOT_COMPLETED"):
			self.just_update(self.manifest, [_tok("<uses-permission SMS + INTERNET + BOOT_COMPLETED>", R.WARNING,
				"Permission combo SMS + INTERNET + BOOT_COMPLETED present (SMS-trojan persistence shape)")])

		# b) accessibility + overlay
		if has("BIND_ACCESSIBILITY_SERVICE") and has("SYSTEM_ALERT_WINDOW"):
			self.just_update(self.manifest, [_tok("<uses-permission accessibility + SYSTEM_ALERT_WINDOW>", R.WARNING,
				"Permission combo accessibility + overlay present")])

		# c) BOOT_COMPLETED + a service (persistence)
		if has("RECEIVE_BOOT_COMPLETED") and len(services) > 0:
			self.just_update(self.manifest, [_tok(services[0]["instr"], R.WARNING,
				"BOOT_COMPLETED permission + declared service present (persistence shape)")])

		# d) exported service/receiver/provider with no permission guard
		for kind, lst in (("service", services), ("receiver", receivers), ("provider", tags("provider"))):
			for t in lst:
				a = args_str(t)
				if 'android:exported="true"' in a and "android:permission" not in a:
					self.just_update(self.manifest, [_tok(t["instr"], R.WARNING,
						f"Exported {kind} with no permission guard present")])

		# e) no launcher activity (hidden app)
		with open(self.manifest, "r") as fh:
			mtext = fh.read()
		if ("android.intent.action.MAIN" not in mtext) or ("android.intent.category.LAUNCHER" not in mtext):
			self.just_update(self.manifest, [_tok("<no MAIN/LAUNCHER activity>", R.INFO,
				"No launcher activity declared (hidden app indicator)")])

		xr.close()
		self.store(44)
		self.display(XmlReader)
