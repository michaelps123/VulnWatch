import sys,os,runpy
from unittest.mock import patch
from pathlib import Path
from streamlit import config
from streamlit.web import bootstrap
os.chdir(Path(sys.executable).parent.parent/'app')
def verify(*args,**kwargs):
    assert config.get_option('global.developmentMode') is False
    assert config.get_option('server.port')==8537
    assert config.get_option('client.disableDataExport') is True
    assert config.get_option('server.showEmailPrompt') is False
    assert config.get_option('server.address')=='127.0.0.1'
    print('PASS: production mode, loopback, port 8537')
with patch.dict(sys.modules,manager=__import__('types').ModuleType('manager')):
    import launch
with patch.object(launch,'listening',return_value=False),patch.object(launch.subprocess,'Popen') as proc:
    proc.return_value.poll.return_value=0
    proc.return_value.returncode=0
    launch.m.STATE=Path(__file__).parent
    out,err=sys.stdout,sys.stderr
    assert launch.main()==0
    sys.stdout,sys.stderr=out,err
    args=proc.call_args.args[0][3:]
sys.argv=args
print(sys.argv,flush=True)
with patch.object(bootstrap,'run',side_effect=verify) as check:
    try:runpy.run_module('streamlit',run_name='__main__')
    except SystemExit as err:assert err.code==0
    assert check.called
