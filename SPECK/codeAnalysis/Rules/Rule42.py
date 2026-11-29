#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°42  (malware capability -- COLLECTION INGREDIENT)

+ Sensitive-data collection capability
? Flags PRESENCE of collection of: device identifiers, contacts, call log, location, installed-app list.
! INGREDIENT, not a verdict. Each is emitted on its own as a "collection present" lead. SPECK does NOT
  connect it to a network sink (Rule 43) -- that join (exfiltration) needs data flow SPECK doesn't have;
  the agent / GAPS connects the ingredients. Single-signal severity = INFO.
'''

class Rule42(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(42, "Sensitive-data collection ingredients")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": [".getDeviceId(", ".getImei(", ".getSubscriberId(", ".getSimSerialNumber(", "Secure.ANDROID_ID", ".getSerial("],
			 "sev": R.INFO, "msg": "Device-identifier collection present (IMEI / Android ID / serial)"},
			{"kw": ["ContactsContract", "content://contacts", "content://com.android.contacts"],
			 "strings": True, "sev": R.INFO, "msg": "Contacts collection present"},
			{"kw": ["CallLog", "content://call_log"],
			 "strings": True, "sev": R.INFO, "msg": "Call-log collection present"},
			{"kw": [".getLastKnownLocation(", ".requestLocationUpdates(", "FusedLocationProviderClient"],
			 "sev": R.INFO, "msg": "Location collection present"},
			{"kw": [".getInstalledPackages(", ".getInstalledApplications("],
			 "sev": R.INFO, "msg": "Installed-app enumeration present"},
		])
