"""Windows lifecycle helpers. No application data is removed."""
from pathlib import Path
import os,sys,json,platform
HERE=Path(__file__).resolve().parent
STOP=HERE/'.stop-v1.0'

def diagnostic(state):
    message=str(state.get('message','')).lower()
    category='certificate' if any(s in message for s in ('certificate','cert_verify','certifi_error')) else 'unspecified'
    if 'charmap' in message or 'codec can' in message: category='text encoding'
    return dict(release='1.0.0',system=platform.system(),python=platform.python_version(),
                problem=category)

def panel():
    if os.name!='nt' or not os.environ.get('VULNWATCH_MANAGED')=='1':return
    import streamlit as st
    import manager, csv_export
    with st.container(border=True):
        st.markdown('**Stop VulnWatch or Get Help**')
        st.caption('Close the browser to keep refreshes running. Stop the app before upgrading or uninstalling.')
        if st.button('Stop VulnWatch',disabled=manager.busy()):
            STOP.touch()
            st.success('Stopping when idle. You can close this tab.')
        st.download_button('Download Basic Diagnostics',json.dumps(diagnostic(manager.read(manager.STATUS,{})),indent=2),
                           csv_export.download_name('Diagnostics.json',view='Configuration',raw=False),'application/json')
        st.caption('Includes release, operating system, Python version and error category only.')

def running(root):
    import ctypes as c
    from ctypes import wintypes as w
    api=c.WinDLL('kernel32',use_last_error=True)
    api.OpenProcess.restype=w.HANDLE
    api.QueryFullProcessImageNameW.argtypes=[w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD)]
    api.CloseHandle.argtypes=[w.HANDLE]
    pids=(w.DWORD*32768)()
    size=w.DWORD()
    if not api.K32EnumProcesses(pids,c.sizeof(pids),c.byref(size)) or size.value>=c.sizeof(pids):
        raise OSError('Cannot check open applications')
    for pid in pids[:size.value//c.sizeof(w.DWORD)]:
        if not pid or pid==os.getpid():continue
        handle=api.OpenProcess(0x1000,False,pid)
        if not handle:continue
        try:
            buf=c.create_unicode_buffer(32768)
            length=w.DWORD(len(buf))
            if api.QueryFullProcessImageNameW(handle,0,buf,c.byref(length)):
                path=Path(buf.value)
                if path.name.lower() in ('python.exe','pythonw.exe') and path.is_relative_to(root):
                    return True
        finally:api.CloseHandle(handle)
    return False

if __name__=='__main__':
    sys.exit(int(running(Path(os.environ['LOCALAPPDATA'])/'VulnWatchTrends')))
