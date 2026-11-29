#!/usr/bin/python3

import os
from Rules import *
from MalwareCommon import *

'''
RULE N°45  (malware capability -- OBFUSCATION / CRYPTO SHAPE)

+ Obfuscation / hardcoded-crypto shape
? Two static shape signals:
  - hardcoded crypto key/IV material: new SecretKeySpec( / new IvParameterSpec(  -> WARNING
  - high single-character class-name ratio across the decompiled tree (ProGuard/obfuscator output) -> INFO
! Indicators, not verdicts.
ponytail: the "string-decryptor shape" (a byte[]->String method called pervasively) is NOT implemented --
  it needs call-graph counting SPECK doesn't cheaply have, and a naive version false-positives. Documented
  in MALWARE_RULES.md as a known gap; the two signals above are the high-precision half.
'''

CRYPTO = ["new SecretKeySpec(", "new IvParameterSpec("]

# Obfuscation metric thresholds.
MIN_CLASSES = 20
RATIO = 0.3


class Rule45(Rules):
	def __init__(self, directory, database, verbose=True, verboseDeveloper=False, storeManager=None, flowdroid=False, platform="", validation=False, quiet=True):
		Rules.__init__(self, directory, database, verbose, verboseDeveloper, storeManager, flowdroid, platform, validation, quiet)
		self.category = R.CAT_MALWARE
		self.show(45, "Obfuscation / hardcoded-crypto shape")

	def run(self):
		self.filter(None, notFilt=True)

		# 1. hardcoded crypto material (per file)
		for f in self.javaFiles:
			fr = FileReader(f)
			found = Common.search_keywords(fr, CRYPTO)
			if found:
				found = Parser.setMsg(found, R.WARNING, "Hardcoded crypto key/IV material present (SecretKeySpec / IvParameterSpec)")
				self.updateWN(f, found)
			fr.close()

		# 2. single-char class-name ratio over the whole tree (one metric finding)
		names = [os.path.basename(p)[:-5] for p in self.javaFiles]	# strip '.java'
		if len(names) >= MIN_CLASSES:
			single = sum(1 for n in names if len(n) == 1)
			ratio = single / len(names)
			if ratio >= RATIO:
				pct = round(ratio * 100)
				tok = {R.INSTR: "", R.ERRORTYPE: R.INFO, R.NBOBRACES: 0, R.NBCBRACES: 0,
					R.ERRORMSG: f"High single-character class-name ratio ({pct}% of {len(names)} classes) -- obfuscation indicator"}
				self.just_update(self.manifest if self.manifest else self.directory, [tok])

		self.store(45)
		self.display(FileReader)
