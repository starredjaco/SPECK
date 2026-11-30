#!/usr/bin/python3

from FileReader import *
from Parser import *
from R import *
import os
import json

class StoreJson():
	collections = {"outputcol": [], "rulestats": []}

	# 'output' is the path of the JSON file (None = no output wanted); records are kept in memory until dump()
	@staticmethod
	def resetRecords():
		StoreJson.collections = {"outputcol": [], "rulestats": []}

	@staticmethod
	def store(collection, rec, output):
		if not rec or output == None:
			return
		StoreJson.collections[collection].append(rec)

	@staticmethod
	def dump(output):
		if output == None:
			return
		data = {"rawoutput": StoreJson.collections["outputcol"], "rulestats": StoreJson.collections["rulestats"]}
		with open(output, "w", encoding="utf-8") as f:
			json.dump(data, f, indent=2)

	@staticmethod
	def showResults(results, nb, Reader, packageDir, validation, nr, apk, output=None, errorMsg=""):
		for file in results:
			kind = "[EXTERNAL]"
			if ((packageDir != None) and (packageDir in file[0])) or ("AndroidManifest.xml" in file[0]):
				kind = "[INTERNAL]"

			for X in [R.INFO, R.WARNING, R.CRITICAL, R.OK]:
				if X in file[1] and len(file[1][X]) > 0:
					fileReader = None
					for i in file[1][X]:
						# Fast keyword scans record the line directly; only fall
						# back to the (expensive) re-read for other rules.
						lineNumber = i.get(R.LINENUMBER)
						if lineNumber is None:
							if fileReader is None:
								fileReader = Reader(file[0], False)
							lineNumber = -1
							if i[R.INSTR] != '':
								lineNumber = fileReader.getLine(i[R.INSTR], i)
								if lineNumber == -1:
									lineNumber = fileReader.getLine(i[R.INSTR][:30], i)
						
						myRecord = {}
						myRecord['severity'] = X
						myRecord['apk'] = apk
						myRecord['kind'] = kind
						myRecord['file'] = file[0]
						myRecord['lineNumber'] = lineNumber
						myRecord['rule'] = nr
						myRecord['errorMsg'] = errorMsg

						eMsg = ""
						for e in file[1][X]:
							if "eMsg" in e:
								eMsg = e["eMsg"]

						myRecord['eMsg'] = eMsg

						StoreJson.store("outputcol", myRecord, output)


