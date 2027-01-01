"""Standard-library-only bootstrap for a per-user Windows installation."""
from pathlib import Path
import os,sys,subprocess,sysconfig,hashlib,socket,shutil,tempfile

HERE=Path(__file__).resolve().parents[1] / 'app'

def run():
    if sys.platform!='win32' or sys.version_info[:2]!=(3,14) or sysconfig.get_platform()!='win-amd64' or sys.implementation.name!='cpython' or sysconfig.get_config_var('Py_GIL_DISABLED'):
        print('Install the standard 64-bit Windows x64 edition of CPython 3.14.')
        return 1
    base=Path(os.environ['LOCALAPPDATA'])/'VulnWatchTrends'/'RC6'
    base.mkdir(parents=True,exist_ok=True)
    lock=HERE/'requirements.lock'
    env=base/'venv'
    py=env/'Scripts'/'python.exe'
    stamp=env/'installed.sha256'
    for required in ('requirements.lock','launch.py','dashboard_full.py','manager.py','sort_status.html','operations.py','health_view.py','startup.py'):
        if not (HERE/required).is_file():
            raise FileNotFoundError('Extract all release files. Missing '+required)
    digest=hashlib.sha256(lock.read_bytes()).hexdigest()
    os.chdir(HERE)
    os.environ.update(PYTHONUTF8='1',PYTHONNOUSERSITE='1',VULNWATCH_MANAGED='1',
                      STREAMLIT_BROWSER_GATHER_USAGE_STATS='false')
    with tempfile.TemporaryFile(dir=base):pass
    free=shutil.disk_usage(base).free
    print(f'Windows x64 Python 3.14 verified. Runtime drive has {free/2**30:.1f} GiB free.')
    print('Runtime folder:',base)
    if os.getenv('VULNWATCH_CHECK')=='1':
        print('Release files and user folder verified. No downloads or data changes.')
        return 0
    if not py.exists() and free<1024**3:
        raise OSError('Allow at least 1 GiB for runtime installation, plus space for your data.')
    with socket.socket() as sock:
        if sock.connect_ex(('127.0.0.1',8537))==0:
            print('Port 8537 is occupied. If VulnWatch is running, open http://127.0.0.1:8537/')
            return 1
    if not py.exists():
        print('Preparing your private Python environment...',flush=True)
        subprocess.run([sys.executable,'-I','-m','venv',str(env)],check=True)
    check=[str(py),'-I','-X','utf8','-c','import streamlit, pandas, numpy, plotly, sqlite3']
    if (not stamp.exists() or stamp.read_text()!=digest or
        subprocess.run(check,stderr=subprocess.DEVNULL).returncode):
        print('Installing dashboard libraries. Leave this window open for a few minutes.',flush=True)
        pip=[str(py),'-I','-m','pip','--disable-pip-version-check']
        if subprocess.run(pip+['--version'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode:
            subprocess.run([str(py),'-I','-m','ensurepip','--upgrade'],check=True)
        subprocess.run(pip+['install','--only-binary=:all:','--no-input','-r',str(lock)],check=True)
        subprocess.run(pip+['check'],check=True)
        subprocess.run(check,check=True)
        stamp.write_text(digest)
    if os.getenv('VULNWATCH_INSTALL_ONLY')=='1':
        print('Installation verified. Double-click Start VulnWatch.cmd to launch.')
        return 0
    print('Open http://127.0.0.1:8537/ if the browser does not open. Keep this window open.',flush=True)
    print('Press Ctrl+C to stop. Python environment folder:',base,flush=True)
    return subprocess.call([str(py),'-X','utf8',str(HERE/'launch.py')])

if __name__=='__main__':
    try: sys.exit(run())
    except KeyboardInterrupt: pass
    except (OSError,KeyError,subprocess.CalledProcessError) as exc:
        print('Setup paused. Check your internet connection, disk space and Python installation.')
        print(exc)
        sys.exit(1)
