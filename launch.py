"""Start the local dashboard and check the schedule while it runs."""
import os,subprocess,sys
from datetime import datetime,timezone
import manager as m

def tick():
    if not m.busy() and m.due(m.config(),datetime.now(timezone.utc)):
        m.launch('automatic')

if __name__=='__main__':
    cmd=[sys.executable,'-m','streamlit','run','dashboard_full.py','--server.address','127.0.0.1','--server.port','8529','--server.fileWatcherType','none','--browser.gatherUsageStats','false','--server.headless',os.getenv('VULNWATCH_HEADLESS','false')]
    server=subprocess.Popen(cmd)
    try:
        while server.poll() is None:
            try: server.wait(timeout=60)
            except subprocess.TimeoutExpired:
                try: tick()
                except Exception as e: print('Schedule check failed',e,flush=True)
    except KeyboardInterrupt:
        server.terminate()
    finally: server.wait()
    sys.exit(server.returncode)
