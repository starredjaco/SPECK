
#!/usr/bin/env python3

import sys
import os
import shutil
import subprocess

if len(sys.argv) < 2:
    sys.exit("Usage: python decompile.py <apk_path>")

apk_path = os.path.abspath(sys.argv[1])

if not os.path.isfile(apk_path):
    sys.exit(f"Error: APK file not found: {apk_path}")

dir_name = os.path.splitext(apk_path)[0]

# Resolve JADX from PATH
if os.name == "nt":
    jadx = shutil.which("jadx.bat")
else:
    jadx = shutil.which("jadx")

if not jadx:
    sys.exit("Error: JADX not found in PATH. Please add JADX's bin directory to PATH.")

# Build command
if os.name == "nt":
    command = ["cmd", "/c", jadx, apk_path, "-d", dir_name]
else:
    command = [jadx, apk_path, "-d", dir_name]

print(f"Running JADX: {jadx}")
print(f"Output directory: {dir_name}")

result = subprocess.run(command)
# jadx returns 3 when it finishes with per-file errors but still writes a usable
# tree. Only fail if no manifest was produced.
manifest = os.path.join(dir_name, "resources", "AndroidManifest.xml")
if result.returncode != 0 and not os.path.isfile(manifest):
    sys.exit(f"Error: JADX failed with exit code {result.returncode}")
