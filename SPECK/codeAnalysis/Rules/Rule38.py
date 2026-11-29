#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°38  (malware capability)

+ Reflection capability
? Flags PRESENCE of reflection: Method.invoke (WARNING) and Class.forName (INFO). Reflection is used to
  reach hidden/sensitive APIs without a static reference.
! Indicator, not a verdict -- SPECK does NOT claim the target name is attacker-built/decrypted; the agent
  inspects how the class/method name is constructed.
'''

class Rule38(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(38, "Reflection capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": [".invoke(", ".getDeclaredMethod(", ".getMethod("], "sev": R.WARNING,
			 "msg": "Reflection invoke present (Method.invoke / getDeclaredMethod)"},
			{"kw": ["Class.forName("], "sev": R.INFO,
			 "msg": "Dynamic class lookup present (Class.forName)"},
		])
