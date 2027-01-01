"""Run the local dashboard and check the saved schedule once a minute."""
import os,subprocess,sys,socket
from datetime import datetime,timezone
from pathlib import Path
import manager as m

def tick():
    if not m.busy() and m.due(m.config(),datetime.now(timezone.utc)):
        m.launch('automatic')

def listening(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(('127.0.0.1',port))==0

def main():
    os.chdir(Path(__file__).resolve().parent)
    os.environ['VULNWATCH_MANAGED']='1'
    if '--background' in sys.argv:
        os.environ['VULNWATCH_HEADLESS']='true'
        if os.name=='nt':
            m.STATE.mkdir(exist_ok=True,parents=True)
            sys.stdout=sys.stderr=(m.STATE/'startup.log').open('a',encoding='utf8',buffering=1)
    if listening(8537):
        print('Port 8537 is already in use. Check http://127.0.0.1:8537/')
        return 1
    if not os.getenv('VULNWATCH_LIBRARY') and any(listening(port) for port in (8535,8536)):
        print('An earlier dashboard may be using this library. Stop it or choose an isolated VULNWATCH_LIBRARY.')
        return 1
    from lifecycle import STOP
    if os.name=='nt':STOP.unlink(missing_ok=True)
    cmd=[sys.executable,'-B','-m','streamlit','run','dashboard_full.py','--server.address','127.0.0.1',
         '--global.developmentMode','false','--server.showEmailPrompt','false','--server.port','8537','--server.fileWatcherType','none','--browser.gatherUsageStats','false',
         '--client.disableDataExport','true','--server.headless',os.getenv('VULNWATCH_HEADLESS','false')]
    server=subprocess.Popen(cmd,stdout=sys.stdout,stderr=sys.stderr)
    try:
        while server.poll() is None:
            try:tick()
            except Exception as e:print('Schedule check failed',e,flush=True)
            for _ in range(30):
                if os.name=='nt' and STOP.exists() and not m.busy():
                    STOP.unlink(missing_ok=True)
                    server.terminate()
                    server.wait()
                    return 0
                try:
                    server.wait(timeout=2)
                    break
                except subprocess.TimeoutExpired:pass
    except KeyboardInterrupt:server.terminate()
    finally:server.wait()
    return server.returncode

if __name__=='__main__':sys.exit(main())
