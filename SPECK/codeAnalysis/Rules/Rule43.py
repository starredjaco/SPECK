#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°43  (malware capability -- NETWORK-SINK INGREDIENT)

+ Network-sink capability
? Flags PRESENCE of an outbound network client (HTTP / socket). This is the SINK half of a potential
  collection->sink (exfiltration) pair -- flagged SEPARATELY from collection (Rule 42) on purpose.
! INGREDIENT, not a verdict. SPECK does NOT claim anything flows to the sink. Single-signal severity = INFO.
'''

class Rule43(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(43, "Network-sink ingredient")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": ["OkHttpClient", "HttpURLConnection", "HttpsURLConnection", "new Socket(", "new DatagramSocket(", "Retrofit.Builder", ".openConnection("],
			 "sev": R.INFO, "msg": "Network sink present (HTTP / socket) -- ingredient, not a flow claim"},
		])
