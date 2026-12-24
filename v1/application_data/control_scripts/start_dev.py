import os
import subprocess
import time
import sys
import platform

APP_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../app.py"))
APP_DIR = os.path.dirname(APP_PATH)  # v1/: app.py imports paccrypt_algos and reads application_data/ from here

DEBUG = True

def log(msg):
    if DEBUG:
        print(msg)

def start_dev():
    env = os.environ.copy()
    env["PRODUCTION"] = "false"
    
    if platform.system() == "Windows":
        return subprocess.Popen(
            ["python", APP_PATH],
            env=env,
            cwd=APP_DIR,
            stdout=sys.stdout,
            stderr=sys.stderr
        )
    else:
        return subprocess.Popen(
            ["python3", APP_PATH],
            env=env,
            cwd=APP_DIR,
            preexec_fn=os.setsid,
            stdout=sys.stdout,
            stderr=sys.stderr
        )

def main():
    log("[*] Starting PacCrypt in DEVELOPMENT mode...")
    start_dev()

if __name__ == "__main__":
    main()
