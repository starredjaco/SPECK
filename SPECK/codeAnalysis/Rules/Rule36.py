#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°36  (malware capability)

+ Dynamic code-loading capability (dropper / packer)
? Flags PRESENCE of a runtime class loader. DexClassLoader / InMemoryDexClassLoader load code not in the
  original APK -> CRITICAL (strong dropper/packer signal). PathClassLoader/BaseDexClassLoader -> WARNING.
! Indicator, not a verdict. The agent confirms the source of the loaded code (assets/cache/download).
'''

class Rule36(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(36, "Dynamic code-loading capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": ["DexClassLoader", "InMemoryDexClassLoader", "DexFile"], "sev": R.CRITICAL,
			 "msg": "Dynamic DEX loading present (loads code not in the original APK) -- dropper/packer indicator"},
			{"kw": ["PathClassLoader", "BaseDexClassLoader"], "sev": R.WARNING,
			 "msg": "Runtime class loader present (PathClassLoader/BaseDexClassLoader)"},
		])
