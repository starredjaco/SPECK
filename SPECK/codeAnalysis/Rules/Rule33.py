#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°33  (malware capability)

+ Overlay-window capability (draw over other apps)
? Flags PRESENCE of an overlay window type being used -- the building block of overlay phishing / tap-jacking.
! Indicator, not a verdict (legit apps use overlays too; the agent confirms intent).
'''

class Rule33(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(33, "Overlay-window capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": ["TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "TYPE_SYSTEM_OVERLAY", "TYPE_PHONE"], "sev": R.WARNING,
			 "msg": "Overlay-window capability present (overlay window type added over other apps)"},
		])
