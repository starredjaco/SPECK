#!/usr/bin/python3

import sys, os, subprocess, shutil

apk2src_path = os.path.dirname(os.path.realpath(__file__))      # this is the current running path

jadx_path = apk2src_path + '/jadx'
bin_path = jadx_path + '/build/jadx/bin'

sys.path.insert(0, jadx_path)
sys.path.insert(0, bin_path)


apk_path = sys.argv[1]					# get the aph's absolute path from args
dir_name = apk_path[:-4]				# get the dir name when we put the decompiled app

jadx = "jadx.bat" if os.name == "nt" else "jadx"
local_jadx = os.path.join(bin_path, jadx)
# prefer the bundled build, otherwise use the one in PATH
subprocess.run([local_jadx if os.path.isfile(local_jadx) else shutil.which("jadx") or jadx, apk_path, "-d", dir_name])