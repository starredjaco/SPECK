#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°35  (malware capability)

+ Device-admin control capability
? Flags PRESENCE of DevicePolicyManager control actions: lock, reset password, factory wipe.
! Indicator, not a verdict (MDM/enterprise apps use these legitimately; the agent judges context).
'''

class Rule35(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(35, "Device-admin control capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": [".lockNow("], "sev": R.WARNING,
			 "msg": "Device-admin lock capability present (lockNow)"},
			{"kw": [".resetPassword(", ".resetPasswordWithToken("], "sev": R.CRITICAL,
			 "msg": "Device-admin password-reset capability present (resetPassword) -- lockout indicator"},
			{"kw": [".wipeData(", ".wipeDevice("], "sev": R.CRITICAL,
			 "msg": "Device-admin factory-wipe capability present (wipeData)"},
		])
