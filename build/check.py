"""Exercise the packaged uninstaller only in a new disposable Wine prefix."""
from pathlib import Path
import os,subprocess,tempfile,time
import sys,shutil
exe,old=map(lambda p:Path(p).resolve(),sys.argv[1:])
with tempfile.TemporaryDirectory(prefix='vw-v1.0-uninstall-') as t:
    home=Path(t)
    prefix=home/'prefix'
    env=dict(os.environ,HOME=t,WINEPREFIX=str(prefix),WINEARCH='win64',WINEDEBUG='-all',DISPLAY='',WINEDLLOVERRIDES='winemenubuilder.exe,mscoree,mshtml=',XDG_CONFIG_HOME=t+'/config',XDG_DATA_HOME=t+'/data',XDG_CACHE_HOME=t+'/cache')
    def run(*args,ok=True):
        r=subprocess.run(['wine64',*args],cwd=t,env=env,timeout=100,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        if ok and r.returncode:raise RuntimeError((args,r.returncode,r.stdout[-3500:]))
        return r
    run('cmd','/c','echo','ready')
    user=next((prefix/'drive_c/users').glob('*/AppData/Local')).parents[1]
    for sub in ['Desktop','AppData/Local','AppData/Roaming']:
        assert (user/sub).resolve().is_relative_to(home)
    parent=user/'AppData/Local/VulnWatchTrends'
    app=parent/'v1.0'
    key=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
    name='VulnWatchTrendsv1.0'
    reg=r'HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VulnWatchTrendsv1.0'
    links=[user/d/'VulnWatch Trends v1.0.lnk' for d in ['Desktop','AppData/Roaming/Microsoft/Windows/Start Menu/Programs']]
    def install():
        run(exe,'/S')
        assert all(x.is_file() for x in links)
        run('reg','query',reg)
        assert (app/'app/lifecycle.py').exists()
        assert (app/'LICENSE').is_file()
        # Wine 10 lacks ucrtbase.crealf for NumPy. Check the real CLI with a
        # mocked server here and require a separate native Windows UI test.
        for package in ('pandas','numpy','plotly','streamlit'):
            assert (app/'runtime/lib'/package/'__init__.py').is_file()
    def launch_checks():
        shutil.copyfile(Path(__file__).with_name('check_launch.py'),home/'check_launch.py')
        for args in [(),('--background',)]:
            run(app/'runtime/python.exe','-B','-X','utf8','check_launch.py',*args)
        print('foreground and background CLI configuration OK',flush=True)
    def remove():
        run(app/'Uninstall.exe','/S')
        for _ in range(100):
            if not (app/'Uninstall.exe').exists():break
            time.sleep(.2)
        print('residue',list(app.rglob('*'))[:4],flush=True)
        assert not app.exists() and not any(x.exists() for x in links)
        assert run('reg','query',reg,ok=False).returncode!=0
        assert run('reg','query',key,'/v',name,ok=False).returncode!=0
    install()
    launch_checks()
    remove()
    print('fresh install and removal OK',flush=True)
    run(old,'/S')
    legacy=parent/'RC8/runtime/python.exe'
    run('reg','add',key,'/v','VulnWatchTrendsRC8','/d','legacy','/f')
    assert run(exe,'/S',ok=False).returncode==12
    run('reg','delete',key,'/v','VulnWatchTrendsRC8','/f')
    proc=subprocess.Popen(['wine64',legacy,'-B','-c',"import time;open('ready','w').close();time.sleep(9)"],env=env,cwd=t)
    for _ in range(100):
        if (home/'ready').exists():break
        time.sleep(.1)
    assert (home/'ready').exists()
    assert run(exe,'/S',ok=False).returncode==10
    assert proc.wait(timeout=20)==0
    print('startup and running upgrade guards OK',flush=True)
    markers=['Library/data/snapshot','Library/local/watchlist','Library/backups/test','Library/state/settings.json','RC8/keep']
    for f in markers:
        p=parent/f;p.parent.mkdir(exist_ok=True,parents=True);p.write_bytes(b'{}')
    install()
    (app/'app/start.py').write_bytes(b'damaged')
    install()
    assert b'v1.0' in (app/'app/start.py').read_bytes()
    run(app/'runtime/python.exe','-c',"import compileall,sys,pathlib,winreg,subprocess; p=pathlib.Path(sys.executable).parent.parent; assert compileall.compile_dir(str(p/'app'),quiet=2); k=winreg.CreateKey(winreg.HKEY_CURRENT_USER,r'Software\\Microsoft\\Windows\\CurrentVersion\\Run'); winreg.SetValueEx(k,'VulnWatchTrendsv1.0',0,winreg.REG_SZ,subprocess.list2cmdline([str(p/'runtime'/'pythonw.exe'),'-X','utf8',str(p/'app'/'launch.py'),'--background']))")
    run('reg','query',key,'/v',name)
    remove()
    assert legacy.is_file() and all((parent/f).read_bytes()==b'{}' for f in markers)
    print('upgrade, repair, cache, startup, removal and preserved library OK')
    server=shutil.which('wineserver') or '/usr/lib/x86_64-linux-gnu/wine/wineserver'
    subprocess.run([server,'-w'],env=env,check=True,timeout=60)
