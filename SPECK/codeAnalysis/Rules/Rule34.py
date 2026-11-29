#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°34  (malware capability)

+ Accessibility-automation capability
? Flags PRESENCE of AccessibilityService automation: global actions, synthetic gestures, reading the
  active window tree -- used for auto-click, auto-grant, and reading other apps' content.
! Indicator, not a verdict.
'''

class Rule34(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(34, "Accessibility-automation capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": [".performGlobalAction(", "GLOBAL_ACTION_", ".dispatchGesture("], "sev": R.WARNING,
			 "msg": "Accessibility automation present (performGlobalAction / dispatchGesture)"},
			{"kw": [".getRootInActiveWindow(", "ACCESSIBILITY_EVENT"], "sev": R.WARNING,
			 "msg": "Reading other apps' window content present (getRootInActiveWindow)"},
		])
