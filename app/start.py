import sys,traceback,webbrowser

def start():
    print('VulnWatch Trends v1.0 | Starting My Briefing...',flush=True)
    import launch
    if launch.listening(8537):
        if sys.platform=='win32':
            from lifecycle import running,HERE
            if not running(HERE.parent):
                raise RuntimeError('Close the older dashboard using port 8537 before starting v1.0.')
        from urllib.request import urlopen
        with urlopen('http://127.0.0.1:8537/_stcore/health',timeout=4) as response:
            if response.read(16)!=b'ok':
                raise RuntimeError('Port 8537 is busy. Close the other dashboard and try again.')
        webbrowser.open('http://127.0.0.1:8537/')
        return 0
    print('Keep this window open. Press Ctrl+C here to stop when idle.')
    print('If the browser does not open, go to http://127.0.0.1:8537/',flush=True)
    return launch.main()

if __name__=='__main__':
    try:
        result=start()
    except KeyboardInterrupt:
        result=0
    except Exception:
        traceback.print_exc()
        result=1
    if result:
        input('VulnWatch could not start. Save the message above and press Enter to close.')
    sys.exit(result)
