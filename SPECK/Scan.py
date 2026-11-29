#!/usr/bin/env python3

import sys, os, subprocess
import argparse, time
import json, shutil

if os.name == "nt":
    os.system("")  # enable ANSI colours in the Windows console
for _s in (sys.stdout, sys.stderr):
    _s.reconfigure(encoding="utf-8", errors="replace")

current_path = os.path.dirname(
    os.path.realpath(__file__)
)  # this is the SPECK path
apk2src_path = current_path + "/apk2src"
codeAnalysis_path = current_path + "/codeAnalysis"
rules_path = current_path + "/codeAnalysis/Rules"

sys.path.insert(0, codeAnalysis_path)
sys.path.insert(0, rules_path)

from Rule1 import *
from Rule2 import *
from Rule3 import *
from Rule4 import *
from Rule5 import *
from Rule6 import *
from Rule7 import *
from Rule8 import *
from Rule9 import *
from Rule10 import *
from Rule11 import *
from Rule12 import *
from Rule13 import *
from Rule14 import *
from Rule15 import *
from Rule16 import *
from Rule17 import *
from Rule18 import *
from Rule19 import *
from Rule20 import *
from Rule21 import *
from Rule22 import *
from Rule23 import *
from Rule24 import *
from Rule25 import *
from Rule26 import *
from Rule27 import *
from Rule28 import *
from Rule29 import *
from Rule30 import *
from Rule31 import *
from Rule32 import *
from Rule33 import *
from Rule34 import *
from Rule35 import *
from Rule36 import *
from Rule37 import *
from Rule38 import *
from Rule39 import *
from Rule40 import *
from Rule41 import *
from Rule42 import *
from Rule43 import *
from Rule44 import *
from Rule45 import *
from Storage import *
from Digest import build_digest


class Scan:
    def __init__(
        self,
        directory,
        rules,
        timeout,
        good,
        flowdroid,
        platform,
        quiet,
        output=None,
    ):
        self.output = output  # path of the JSON results file, None = don't write one
        self.quiet = quiet
        self.good = good
        self.flowdroid = flowdroid
        self.platform = platform

        if rules == None:
            self.rules = [
                "1",
                "2",
                "3",
                "4",
                "5",
                "6",
                "7",
                "8",
                "9",
                "10",
                "11",
                "12",
                "13",
                "14",
                "15",
                "16",
                "17",
                "18",
                "19",
                "20",
                "21",
                "22",
                "23",
                "24",
                "25",
                "26",
                "27",
                "28",
                "29",
                "30",
                "31",
                # malware-capability rules (distinct category, numbers >= 32)
                "32",
                "33",
                "34",
                "35",
                "36",
                "37",
                "38",
                "39",
                "40",
                "41",
                "42",
                "43",
                "44",
                "45",
            ]
        else:
            self.rules = rules

        if timeout == None:
            self.timeout = 180
        else:
            self.timeout = timeout

        if os.path.isdir(directory):
            self.directory = directory
            self.compileProject()
        elif directory.endswith(".apk"):
            self.extract(directory)
        else:
            self.directory = None

    def compileProject(self):
        gradlew = "gradlew.bat" if os.name == "nt" else "gradlew"
        if os.path.isfile(os.path.join(self.directory, gradlew)):
            print(f"\033[44m[+] Compiling app\033[0m")
            subprocess.run(
                [os.path.join(os.path.abspath(self.directory), gradlew), "clean", "assembleDebug"],
                cwd=self.directory,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )

    ###############
    ## extract() ##
    ###############
    def extract(self, file):
        print(f"\033[44m[+] Extracting {os.path.basename(file)}\033[0m")
        try:
            subprocess.run([sys.executable, f"{apk2src_path}/decompiler.py", file])
        except KeyboardInterrupt:
            sys.exit(0)

        self.directory = file.replace(".apk", "")
        if not (
            os.path.isfile(self.directory + "/resources/AndroidManifest.xml")
        ):
            print(
                f"\033[31m[-] {os.path.basename(file)} extraction failed\033[0m"
            )
            with open("errors.txt", "a+") as x:
                x.write(f"extraction failed: {os.path.basename(file)}\n")
            self.directory = None
        else:
            print(f"\033[32m[+] {os.path.basename(file)} extracted\033[0m\n")

    ###############
    ## analyse() ##
    ###############
    def analyse(self):
        print(f"\033[44m[!] Analysing {os.path.basename(os.path.normpath(self.directory))}\033[0m")

        func = [
            Rule1,
            Rule2,
            Rule3,
            Rule4,
            Rule5,
            Rule6,
            Rule7,
            Rule8,
            Rule9,
            Rule10,
            Rule11,
            Rule12,
            Rule13,
            Rule14,
            Rule15,
            Rule16,
            Rule17,
            Rule18,
            Rule19,
            Rule20,
            Rule21,
            Rule22,
            Rule23,
            Rule24,
            Rule25,
            Rule26,
            Rule27,
            Rule28,
            Rule29,
            Rule30,
            Rule31,
            Rule32,
            Rule33,
            Rule34,
            Rule35,
            Rule36,
            Rule37,
            Rule38,
            Rule39,
            Rule40,
            Rule41,
            Rule42,
            Rule43,
            Rule44,
            Rule45,
        ]

        for rule in self.rules:
            ruleStart = time.time()
            rulefct = func[int(rule) - 1](
                self.directory,
                self.output,
                True,
                not self.good,
                StoreJson(),
                self.flowdroid,
                self.platform,
                quiet=self.quiet,
            )
            rulefct.run()
            ruleEnd = time.time()
            apk = rulefct.directory
            if rulefct.directory.endswith("/"):
                apk = rulefct.directory[:-1]
            StoreJson.store(
                "rulestats",
                {"apk": apk, "rule": rule, "start": ruleStart, "end": ruleEnd},
                self.output,
            )
        StoreJson.dump(self.output)
        if self.output != None:
            # terse digest (view over the full file): [INTERNAL] + CRITICAL/WARNING, grouped by rule
            digest = build_digest(StoreJson.collections["outputcol"])
            with open(self.output + ".digest.md", "w", encoding="utf-8") as f:
                f.write(digest)
            print(f"\033[42m[+] Digest: {self.output}.digest.md\033[0m")
            print(digest)

    ###########
    ## run() ##
    ###########
    def run(self):
        if self.directory != None:
            StoreJson.resetRecords()
            self.analyse()


##########
## MAIN ##
##########
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyse an application")
    parser.add_argument(
        "-s", "--source", help="App directory / Apk file", required=True
    )
    parser.add_argument("-r", "--rules", nargs="+", help="rules numbers")
    parser.add_argument(
        "-t", "--timeout", help="Time before killing bash process", type=int
    )
    parser.add_argument(
        "-g", "--good", help="Display good practices", action="store_true"
    )
    parser.add_argument(
        "-f",
        "--flowdroid",
        help="Use FlowDroid to detect false positive / negative",
        action="store_true",
    )
    parser.add_argument("-p", "--platform", help="Android SDK platform folder")
    parser.add_argument(
        "-q", "--quiet", help="Output to parse", action="store_true"
    )
    parser.add_argument(
        "-o", "--output", help="JSON file where to save all violations and rule timings"
    )
    args = parser.parse_args()

    if args.flowdroid and args.platform is None:
        parser.error("--flowdroid requires --platform")

    scan = Scan(
        args.source,
        args.rules,
        args.timeout,
        args.good,
        args.flowdroid,
        args.platform,
        args.quiet,
        args.output,
    )
    scan.run()
