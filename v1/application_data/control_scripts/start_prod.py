import os
import subprocess
import time
import sys
import platform

APP_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../app.py"))
APP_DIR = os.path.dirname(APP_PATH)  # v1/: app.py imports paccrypt_algos and reads application_data/ from here

def start_prod():
    env = os.environ.copy()
    env["PRODUCTION"] = "true"
    
    if platform.system() == "Windows":
        return subprocess.Popen(
            ["python", APP_PATH],
            env=env,
            cwd=APP_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )
    else:
        return subprocess.Popen(
            ["python3", APP_PATH],
            env=env,
            cwd=APP_DIR,
            preexec_fn=os.setsid,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

def main():
    print("[*] Starting PacCrypt in PRODUCTION mode with Waitress...")
    start_prod()

if __name__ == "__main__":
    main()
