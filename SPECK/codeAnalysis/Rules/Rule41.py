#!/usr/bin/python3

from Rules import *
from MalwareCommon import *

'''
RULE N°41  (malware capability)

+ Clipboard-access capability
? Flags PRESENCE of clipboard read/write. INFO on its own. If the SAME file also contains a
  crypto-address-shaped regex literal (base58 / 0x-hex char classes), that is a clipboard-hijack
  ("clipper") indicator -> WARNING.
! Indicator, not a verdict.
'''

CLIP = [".getPrimaryClip(", ".getPrimaryClipDescription(", ".setPrimaryClip("]
# These char-class fragments only ever appear in a crypto-address matching regex.
CRYPTO_REGEX = ["a-km-zA-HJ-NP-Z1-9", "[a-fA-F0-9]{40}", "[a-fA-F0-9]{64}", "bc1", "T[A-Za-z1-9]{33}"]


class Rule41(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(41, "Clipboard-access capability")

	def run(self):
		self.filter(None, notFilt=True)
		for f in self.javaFiles:
			fr = FileReader(f)
			clip = Common.search_keywords(fr, CLIP)
			if clip:
				crypto = Common.search_keywords(fr, CRYPTO_REGEX, withStrings=True)
				if crypto:
					clip = Parser.setMsg(clip, R.WARNING, "Clipboard access with a crypto-address regex in the same file -- clipper/hijack indicator")
					self.updateWN(f, clip)
				else:
					clip = Parser.setMsg(clip, R.INFO, "Clipboard access present (getPrimaryClip / setPrimaryClip)")
					self.just_update(f, clip)
			fr.close()
		self.store(41)
		self.display(FileReader)
