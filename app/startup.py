"""Optional per-account startup. No administrator access or system-wide changes."""
import os,sys,subprocess
from pathlib import Path

HERE=Path(__file__).resolve().parent
UNIT='vulnwatch-v1.0.service'
REG=r'Software\Microsoft\Windows\CurrentVersion\Run'
NAME='VulnWatchTrendsv1.0'

def unit_file():
    return Path(os.environ.get('XDG_CONFIG_HOME',Path.home()/'.config'))/'systemd/user'/UNIT

def quote(path):
    s=str(path)
    if any(ord(c)<32 for c in s):raise ValueError('Use a folder without control characters.')
    return '"'+s.replace('\\','\\\\').replace('"','\\"').replace('%','%%')+'"'

def unit_body():
    return f'''[Unit]
Description=VulnWatch Trends v1.0
[Service]
ExecStart={quote(HERE/'.venv/bin/python')} {quote(HERE/'launch.py')} --background
Environment=PYTHONDONTWRITEBYTECODE=1
UMask=0077
Restart=always
RestartSec=60
[Install]
WantedBy=default.target
'''

def windows_command():
    python=Path(sys.executable).with_name('pythonw.exe')
    if not python.is_file():raise ValueError('Missing pythonw.exe. Repair the Python installation.')
    cmd=subprocess.list2cmdline([str(python),'-X','utf8',str(HERE/'launch.py'),'--background'])
    if len(cmd)>259:raise ValueError('Move the extracted folder to a shorter path before enabling startup.')
    return cmd

def systemctl(*args):
    return subprocess.run(['systemctl','--user',*args],timeout=12,capture_output=True,text=True)

def configured():
    if os.name=='nt':
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,REG) as key:
                cmd=winreg.QueryValueEx(key,NAME)[0]
        except FileNotFoundError:return False
        if cmd!=windows_command():raise ValueError('Another v1.0 folder owns startup. Disable it there first.')
        return True
    p=unit_file()
    if p.is_symlink() or (p.exists() and p.read_text()!=unit_body()):
        raise ValueError('An existing service controls v1.0. Manage it outside this dashboard.')
    return p.exists() and systemctl('is-enabled',UNIT).returncode==0

def change(enable):
    if os.getenv('VULNWATCH_LIBRARY'):raise ValueError('Custom libraries require a separate launcher.')
    if configured()==enable:return
    if os.name=='nt':
        import winreg
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER,REG,0,winreg.KEY_SET_VALUE) as key:
            if enable:winreg.SetValueEx(key,NAME,0,winreg.REG_SZ,windows_command())
            else:winreg.DeleteValue(key,NAME)
    else:
        p=unit_file()
        if enable:
            if not (HERE/'.venv/bin/python').exists():raise ValueError('Run the Ubuntu installer first.')
            p.parent.mkdir(parents=True,exist_ok=True)
            if not p.exists():
                with p.open('x') as out:out.write(unit_body())
        for cmd in [('daemon-reload',),('enable' if enable else 'disable',UNIT)]:
            result=systemctl(*cmd)
            if result.returncode:raise OSError(result.stderr.strip() or 'User service update failed.')
    if configured()!=enable:raise OSError('Could not confirm the startup setting.')

def panel():
    import streamlit as st
    with st.container(border=True):
        st.markdown('**Automatic Startup**')
        if os.getenv('VULNWATCH_LIBRARY'):
            st.caption('This isolated library uses a separate launcher. System startup settings are unchanged.')
            return
        if os.name!='nt' and not sys.platform.startswith('linux'):
            st.caption('Automatic startup is available on Windows and Ubuntu.')
            return
        try:
            enabled=configured()
            st.write('Start at sign-in · **'+('Enabled' if enabled else 'Off')+'**')
            st.caption('Starts the local dashboard in the background. Your saved refresh schedule still applies.')
            if os.name!='nt':st.caption('Ubuntu accounts with lingering enabled can also start before sign-in.')
            if st.button('Disable Startup' if enabled else 'Enable Startup'):
                change(not enabled)
                st.rerun()
            st.caption('This setting affects your next sign-in. Turn it off before switching to another installed version.')
        except (OSError,ValueError,subprocess.SubprocessError) as exc:st.warning(str(exc))
