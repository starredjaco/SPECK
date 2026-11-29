# SPECK extension plan — malware-capability rules, prune pass, terse output

## Context / why

SPECK is a rule-based static analyzer (decompile with jadx → match ~31 rules against the
decompiled Java + manifest → emit `severity/apk/kind/file/lineNumber/rule/eMsg` records). It is the
**first pass** of a malware-analysis pipeline: its job is to produce *leads with locations* that focus
a downstream agent's deeper analysis.

Three gaps this change closes:
1. SPECK only detects Google best-practice (guideline) violations — it has **no malware-capability
   indicators**. We add a distinct category of presence/indicator rules.
2. Some guideline rules are keyed on outdated premises / APIs and misfire on modern Android.
3. The pipeline currently has **no terse output** — and in fact no file/stdout findings output at all
   (see "Output reality" below). The agent would get the whole dump. We add a full JSON file **plus** a
   terse `[INTERNAL]` CRITICAL+WARNING digest.

## Pinned versions

- Python **3.14.10** (rules are stdlib + `bs4` 4.15.0; `pymongo` 4.20.2 optional, see prune §C)
- SPECK **2.0.2** (`SPECK/VERSION`)
- jadx (decompiler, `/opt/jadx/bin/jadx`) — unchanged, not invoked by rules

## Phase 0 — rule interface (verified by reading + running)

**Template copied:** `SPECK/codeAnalysis/Rules/Rule6.py` (keyword rule) and `Rule8.py` (manifest rule).

A rule is a subclass of `Rules` (`codeAnalysis/Rules/Rules.py:33`). Mechanics:
- `__init__`: `self.filter('<imported.package>')` (keeps only `.java` files importing that package;
  `self.filter(None, notFilt=True)` = all `.java`), then `self.show(<n>, "<title>")` which sets
  `self.nb=<n>` (the rule number emitted in records).
- A rule receives the **decompiled app directory**; it reads `.java` via `FileReader` and the manifest
  via `XmlReader`. It does **not** see smali or an AST — line-oriented decompiled Java + manifest XML.
- `run()`: per file, `Common.search_keywords(fileReader, keywords, withStrings=?, arrayOfArrays=?)`
  (`Common.py:211`) returns tokens; `Parser.setMsg(found, R.CRITICAL|R.WARNING|R.INFO, msg)`
  (`Parser.py:11`) stamps `eType`/`eMsg`; then `self.updateCN/updateWN/just_update(file, found)` appends
  to `self.results`. Finish with `self.store(<n>, ...)` + `self.display(FileReader)`.
- **Reporting fields**: `StoreJson.showResults` (`StoreJson.py:74`) turns each hit into
  `{severity, apk, kind, file, lineNumber, rule, eMsg}`. `lineNumber` via `FileReader.getLine`.
  `kind = [INTERNAL]` iff `packageDir in file` or it's the manifest, else `[EXTERNAL]` (bundled SDK).
- **Registration is positional**: `Scan.py` imports `Rule1..Rule31` and lists the classes twice
  (`Scan.py:17` and `:170`); `-r N` selects `func[N-1]`. New rules extend both lists; `main.py` mirrors.

**Engine constraint found by reading `Parser.finder`/`FileReader.getNextInstruction`:** `finder` skips
lines containing `{`, interface bodies, and non-instruction lines. So capability rules key on **call
sites and string constants**, never on `class X extends Foo` clauses — those are detected via the
manifest instead.

## Phase 2 — new malware-capability rules (category: rule numbers **32–45**)

Separable from guideline rules by number range (≥32) and by `self.category = R.CAT_MALWARE`
("Malware capability"). Selectable with `-r 32 33 …`. Named as **capabilities/indicators, not verdicts**.
Shared thin helper `codeAnalysis/MalwareCommon.py` (`Mal.scan(...)`) wraps the filter→search→setMsg→emit
loop so each rule file stays small and mirrors `Rule6`.

| # | Capability (indicator) | Match | Severity |
|---|---|---|---|
|32| SMS-send / SMS-read / SMS-abort | `sendTextMessage(`/`sendMultipartTextMessage(` (WARN), `content://sms` (WARN), `abortBroadcast(` (CRIT — the distinctive bit) | WARN/CRIT |
|33| Overlay-window | `TYPE_APPLICATION_OVERLAY`, `SYSTEM_ALERT_WINDOW`, `addView(` w/ overlay type | WARN |
|34| Accessibility automation | `performGlobalAction(`, `GLOBAL_ACTION_`, `dispatchGesture(`, `getRootInActiveWindow(` | WARN |
|35| Device-admin control | `lockNow(`, `resetPassword(` (CRIT), `wipeData(` (CRIT) | WARN/CRIT |
|36| Dynamic code loading | `DexClassLoader`/`InMemoryDexClassLoader`/`PathClassLoader` (CRIT) | CRIT |
|37| Runtime exec | `Runtime.getRuntime().exec(`, `ProcessBuilder(`; `"su"` nearby → CRIT | WARN/CRIT |
|38| Reflection present | `.invoke(` (WARN), `Class.forName(` (INFO) — *presence*, not "hidden" claim | WARN/INFO |
|39| Anti-analysis | emulator (`ro.kernel.qemu`, `goldfish`, `generic` fingerprint), root (`/system/xbin/su`, `test-keys`), Frida/Xposed (`de.robv.android.xposed`, `27042`, `frida`) | WARN |
|40| Silent install / package abuse | `PackageInstaller`, `REQUEST_INSTALL_PACKAGES`, `addFlags...INSTALL` | WARN |
|41| Clipboard access | `getPrimaryClip(` (INFO); crypto-address regex literal nearby → WARN | INFO/WARN |
|42| Collection ingredients | device-id (`getDeviceId`/`getImei`/`getSubscriberId`/`ANDROID_ID`), contacts, call-log, location, installed-apps — each INFO | INFO |
|43| Network sink | `OkHttpClient`, `HttpURLConnection`, `new Socket(`, `Retrofit` — INFO (sink half of a potential exfil pair) | INFO |
|44| Manifest combinations | SMS+INTERNET+BOOT combo; accessibility+overlay; `BOOT_COMPLETED` receiver + service (persistence); exported service/receiver/provider w/o `android:permission`; absent launcher | WARN |
|45| Obfuscation / crypto shape | hardcoded `SecretKeySpec(`/`IvParameterSpec(` (WARN); single-char class-name ratio metric (INFO) | WARN/INFO |

**Framing kept honest:** collection (42) and network sink (43) are emitted as **separate ingredients**,
never joined into an exfiltration/C2 verdict (SPECK has no data flow). Severity = how rarely-benign the
pattern is (dynamic DEX load = CRIT; `SmsManager.send` = WARN; clipboard read = INFO).

Each rule ships a **positive** fixture (must match) and a **negative** benign fixture (must not), under
`SPECK/tests/fixtures/`, asserted by `SPECK/tests/test_malware_rules.py` (stdlib `assert`, no framework).

## Phase 3 — prune / fix (conservative; guideline behavior preserved)

| Rule | Finding | Action |
|---|---|---|
| Rule6 | Flags `evaluateJavascript()` as "deprecated" — it is the **recommended** API, not deprecated; CRIT here false-positives on modern WebView code | **Fix**: drop `.evaluateJavascript` from keyword list; keep `addJavascriptInterface` + `setJavaScriptEnabled(true)` (the real risks). Documented, reversible. |
| Rule8 | Self-disables when `minSdkVersion > 18`; modern minSdk is always >18, so it never fires | **Keep** (behavior is arguably correct). Noted as effectively-dead candidate. |
| pymongo import (`StoreJson.py:8`) | Hard top-level `import pymongo` crashes SPECK when no DB is used (it is optional) | **Fix**: guard with try/except so SPECK runs DB-less; Mongo path unchanged when installed. |

All other guideline rules left untouched (per "when unsure, keep"). No guideline rule is removed.

## Phase 4 — output (full JSON + terse digest)

**Output reality:** today, quiet mode's `StoreJson.showResults` builds the exact record dicts but only
`insert_one`s them into MongoDB; non-quiet prints colored human text. There is **no `-o`, no JSON file,
no stdout JSON**. So we add the sink the task assumes.

- New `StoreJson.records` list: `showResults` appends every record to it (deduped), in addition to the
  (no-op without DB) Mongo store. `R.INFO` added to the `showResults` severity loop so INFO reaches the
  full file.
- `Scan.py` gains **`-o OUTFILE`**: resets `StoreJson.records` before `analyse()`, then writes:
  1. `OUTFILE` — the **full** structured findings JSON (all kinds, all severities), unchanged schema.
  2. `OUTFILE` + `.digest.md` — the **terse digest** (also printed to stdout): keep only `[INTERNAL]` +
     CRITICAL/WARNING, drop `[EXTERNAL]` and INFO; **aggregate by rule** into one entry per rule with the
     locator list (`file:line, file:line`); **order** CRITICAL first then rule number; fields kept:
     `severity, rule(+name), kind, file:lineNumber, short eMsg`. Pure view over the full file
     (`codeAnalysis/Digest.py`, unit-tested), invents nothing.

## Files

- New: `codeAnalysis/MalwareCommon.py`, `codeAnalysis/Digest.py`,
  `codeAnalysis/Rules/Rule32.py … Rule45.py`, `tests/fixtures/**`, `tests/test_malware_rules.py`,
  `MALWARE_RULES.md`.
- Edited: `R.py` (+`INFO`, +`CAT_MALWARE`), `Rules/Rules.py` (`new_data`), `Parser.py` (`initStatFiles`),
  `StoreJson.py` (records sink, INFO, pymongo guard), `Display.py` (INFO block), `Scan.py` (`-o`,
  register 32–45), `Rules/Rule6.py` (prune fix).
- **Not touched:** `codeAnalysis/main.py` — a legacy dev harness, already broken independently of this
  change (it passes `True` as the rules' `database` arg, wrong constructor signature for *every* rule).
  `Scan.py` is the real entry point; new rules are registered there.

## Verification

- `python3 tests/test_malware_rules.py` → each rule fires on its positive fixture, stays silent on its
  negative one (asserts), guideline rules 6/7/8 still fire as before.
- Before/after: run full rule set on a combined fixture with `-o out.json`; compare bytes of `out.json`
  (full) vs `out.json.digest.md` (digest) for the reduction figure.
