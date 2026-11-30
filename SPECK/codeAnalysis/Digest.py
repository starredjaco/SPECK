#!/usr/bin/python3

# Digest.py -- a terse VIEW over the full findings records. Invents nothing.
# Keeps [INTERNAL] + CRITICAL/WARNING only (drops [EXTERNAL] and INFO), aggregates by rule into one
# entry with the locator list, orders CRITICAL first then by rule number.

import os

# Short human names for the rule numbers (used in the digest header per rule group).
RULE_NAMES = {
	6: "WebView JS bridge", 7: "WebView whitelist",
	32: "SMS send/read/abort", 33: "Overlay window", 34: "Accessibility automation",
	35: "Device-admin control", 36: "Dynamic code loading", 37: "Native command exec",
	38: "Reflection", 39: "Anti-analysis", 40: "Silent install", 41: "Clipboard access",
	42: "Collection ingredients", 43: "Network sink", 44: "Manifest combinations",
	45: "Obfuscation/crypto shape",
}

_SEV_ORDER = {"critical": 0, "warning": 1}


def _rule_num(rec):
	try:
		return int(rec.get("rule"))
	except (TypeError, ValueError):
		return rec.get("rule")


def build_digest(records):
	# Filter: keep both app code and SDK/library code, only the severities the
	# agent must act on.
	kept = [r for r in records if r.get("severity") in _SEV_ORDER]

	# Group by (severity, rule, eMsg, kind): same-rule hits that share a message
	# aggregate into one entry with the locator list; internal and external hits
	# stay separate; distinct messages under one rule stay as separate entries.
	groups = {}
	order = []
	for r in kept:
		key = (r["severity"], _rule_num(r), r.get("eMsg", ""), r.get("kind", ""))
		if key not in groups:
			groups[key] = []
			order.append(key)
		line = r.get("lineNumber", -1)
		loc = os.path.basename(str(r.get("file", "?")))
		if line and line != -1:
			loc = f"{loc}:{line}"
		if loc not in groups[key]:		# de-dup identical locators
			groups[key].append(loc)

	# Order: CRITICAL before WARNING, then by rule number.
	def sort_key(key):
		sev, rule, _msg, _kind = key
		return (_SEV_ORDER.get(sev, 9), rule if isinstance(rule, int) else 999)

	lines = ["# SPECK digest (INTERNAL+EXTERNAL, CRITICAL+WARNING, grouped by rule)"]
	if not groups:
		lines.append("")
		lines.append("_No CRITICAL/WARNING findings._")
		return "\n".join(lines) + "\n"

	cur_sev = None
	for key in sorted(order, key=sort_key):
		sev, rule, msg, kind = key
		if sev != cur_sev:
			lines.append("")
			lines.append(f"## {sev.upper()}")
			cur_sev = sev
		name = RULE_NAMES.get(rule, "")
		head = f"- Rule {rule}" + (f" ({name})" if name else "")
		if kind:
			head += f" {kind}"
		locs = ", ".join(groups[key])
		lines.append(f"{head}: {msg}")
		lines.append(f"    {locs}")
	return "\n".join(lines) + "\n"


def _selfcheck():
	recs = [
		{"severity": "critical", "kind": "[INTERNAL]", "rule": 36, "file": "/a/com/x/A.java", "lineNumber": 10, "eMsg": "dex"},
		{"severity": "warning", "kind": "[INTERNAL]", "rule": 32, "file": "/a/com/x/B.java", "lineNumber": 5, "eMsg": "sms"},
		{"severity": "warning", "kind": "[INTERNAL]", "rule": 32, "file": "/a/com/x/C.java", "lineNumber": 7, "eMsg": "sms"},
		{"severity": "info", "kind": "[INTERNAL]", "rule": 43, "file": "/a/com/x/D.java", "lineNumber": 1, "eMsg": "net"},   # dropped (INFO)
		{"severity": "critical", "kind": "[EXTERNAL]", "rule": 36, "file": "/sdk/z/E.java", "lineNumber": 2, "eMsg": "dex"}, # kept (EXTERNAL)
	]
	out = build_digest(recs)
	assert "Rule 36" in out and "Rule 32" in out, out
	assert "Rule 43" not in out, "INFO must be dropped"
	assert "E.java:2" in out, "EXTERNAL must be kept"
	# CRITICAL section must come before WARNING section.
	assert out.index("CRITICAL") < out.index("WARNING"), out
	# Rule 32's two locators aggregate into one entry.
	assert out.count("Rule 32") == 1 and "B.java:5" in out and "C.java:7" in out, out
	print("Digest self-check OK")


if __name__ == "__main__":
	_selfcheck()
