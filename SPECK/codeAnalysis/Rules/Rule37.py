#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°37  (malware capability)

+ Native command execution capability
? Flags PRESENCE of Runtime.exec / ProcessBuilder. A command line that spawns 'su' on the same line is a
  root-shell indicator -> CRITICAL.
! Indicator, not a verdict.
'''

class Rule37(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(37, "Native command execution capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": ["Runtime.getRuntime().exec(", "new ProcessBuilder("], "sev": R.WARNING,
			 "msg": "Native command execution present (Runtime.exec / ProcessBuilder)"},
			{"kw": ["exec(", "su"], "together": True, "strings": True, "sev": R.CRITICAL,
			 "msg": "Shell exec spawning 'su' present -- root-shell indicator"},
		])
