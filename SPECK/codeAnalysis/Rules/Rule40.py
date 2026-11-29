#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°40  (malware capability)

+ Silent install / package-abuse capability
? Flags PRESENCE of the PackageInstaller session API and the package-install intent/mime -- used to push
  additional APKs (second-stage payloads).
! Indicator, not a verdict.
'''

class Rule40(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(40, "Silent install / package-abuse capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": ["PackageInstaller", "ACTION_INSTALL_PACKAGE", "application/vnd.android.package-archive", "REQUEST_INSTALL_PACKAGES"],
			 "strings": True, "sev": R.WARNING,
			 "msg": "Package-install capability present (PackageInstaller / install intent) -- second-stage payload indicator"},
		])
