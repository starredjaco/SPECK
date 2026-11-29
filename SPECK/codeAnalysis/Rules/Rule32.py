#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°32  (malware capability)

+ SMS abuse capability (send / read inbox / suppress incoming)
? Flags PRESENCE of SMS-send, SMS-inbox read, and broadcast-abort (the distinctive SMS-trojan bit).
! Indicator, not a verdict: a benign app using SmsManager correctly also matches -> the agent judges context.
'''

class Rule32(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(32, "SMS send / read / abort capability")

	def run(self):
		Mal.run_keyword_rule(self, [
			{"kw": [".sendTextMessage(", ".sendMultipartTextMessage("], "sev": R.WARNING,
			 "msg": "SMS-send capability present (SmsManager.sendTextMessage/sendMultipartTextMessage)"},
			{"kw": ["content://sms"], "strings": True, "sev": R.WARNING,
			 "msg": "SMS-inbox read capability present (content://sms)"},
			{"kw": ["abortBroadcast("], "sev": R.CRITICAL,
			 "msg": "Incoming-SMS suppression present (abortBroadcast) -- hides SMS from the user"},
		])
