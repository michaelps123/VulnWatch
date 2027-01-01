import os,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch,MagicMock
import manager as m,operations,health_view,startup,windows_start

class Receipts(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base=Path(t.name)
        state=self.base/'state'
        for k,v in dict(STATE=state,CONFIG=state/'settings.json',STATUS=state/'status.json',BASE=self.base).items():
            patcher=patch.object(m,k,v);patcher.start();self.addCleanup(patcher.stop)
        c=m.defaults()
        self.active=self.base/'data/imported'
        (self.active/'runs').mkdir(parents=True)
        (self.active/m.CURRENT).touch()
        Path(c['backups']).mkdir()
        with m.lock():m.atomic(m.CONFIG,dict(c,active=str(self.active)))

    def test_schedule_unchanged(self):
        with patch.object(m,'refresh',return_value='Already up to date'),patch.object(m,'headlines'):
            m.execute('automatic');m.execute('automatic')
        self.assertEqual(len(operations.history()),1)
        row=operations.history()[0]
        self.assertIsNone(row['due'])
        self.assertEqual(row['trigger'],'Scheduled')
        self.assertEqual(health_view.describe(row,False)['Backup'],'No change')
        self.assertEqual(health_view.local('0001-01-01T00:00:00+00:00'),'Due now')

    def test_failed_protection(self):
        with patch.object(m,'refresh',side_effect=lambda c:m.backup(c)),patch.object(m.m,'snapshot',side_effect=OSError('disk full')):
            with self.assertRaises(OSError):m.execute('refresh')
        row=operations.history()[0]
        self.assertEqual((row['result'],row['backup_result'],row['trigger']),('Failed','Failed','Manual'))
        self.assertEqual(m.config()['active'],str(self.active))
        self.assertFalse(m.config()['last'])

    def test_verify_and_warning(self):
        with patch.object(m,'refresh',return_value='Already up to date'),patch.object(m,'headlines',side_effect=OSError('network')):
            m.execute('refresh')
        self.assertEqual(operations.history()[0]['result'],'Warning')
        self.assertTrue(m.config()['last'])
        issues,_=health_view.checks(m.config(),operations.history(),False)
        self.assertTrue(any('latest refresh' in x for x in issues))

    def test_interrupt_and_limit(self):
        with patch.object(operations,'LIMIT',2):
            with operations.record('refresh','',m.config()):pass
            rows=operations.history()
            rows[0].update(result='Running',backup_result='Running')
            m.atomic(m.STATE/'activity.json',rows)
            with operations.record('backup','',m.config()):pass
            prev=operations.history()[1]
            self.assertEqual(health_view.describe(prev,False)['Backup'],'Interrupted')
            with operations.record('backup','',m.config()):pass
            self.assertEqual(len(operations.history()),2)

    def test_invalid_history_preserved(self):
        m.atomic(m.STATE/'activity.json',{'damaged':1})
        with self.assertRaises(ValueError):m.execute('refresh')
        self.assertEqual(m.read(m.STATE/'activity.json'),{'damaged':1})

    def test_unavailable_backup(self):
        issues,_=health_view.checks(dict(m.config(),backups=str(self.base/'absent')),[],False)
        self.assertTrue(any('unavailable' in i for i in issues))

class Startup(unittest.TestCase):
    def test_custom_library_guard(self):
        with patch.dict(os.environ,VULNWATCH_LIBRARY='/isolated'):
            with self.assertRaises(ValueError):startup.change(True)

    def test_systemd(self):
        with tempfile.TemporaryDirectory(prefix='Test 100% ') as d,patch.dict(os.environ,XDG_CONFIG_HOME=d,VULNWATCH_LIBRARY=''),patch.object(startup,'HERE',Path(d)),patch.object(startup,'systemctl') as ctl:
            if sys.platform=='win32':self.skipTest('systemd')
            exe=Path(d)/'.venv/bin/python'
            exe.parent.mkdir(parents=True);exe.touch()
            enabled=False
            def run(*args):
                nonlocal enabled
                if args[0] in ('enable','disable'):enabled=args[0]=='enable'
                return MagicMock(returncode=int(args[0]=='is-enabled' and not enabled))
            ctl.side_effect=run
            startup.change(True)
            self.assertIn('100%%',startup.unit_file().read_text())
            startup.change(False)
            self.assertFalse(startup.configured())
            startup.unit_file().write_text('someone else')
            with self.assertRaises(ValueError):startup.change(True)

    def test_windows_command(self):
        with tempfile.TemporaryDirectory(prefix='RC 6 ') as d,patch.object(sys,'executable',str(Path(d)/'python.exe')):
            (Path(d)/'pythonw.exe').touch()
            self.assertIn('pythonw.exe"',startup.windows_command())

    def test_windows_bootstrap(self):
        with tempfile.TemporaryDirectory() as d,patch.dict(os.environ,LOCALAPPDATA=d,VULNWATCH_CHECK='1'),patch.object(sys,'platform','win32'),patch.object(windows_start.sysconfig,'get_platform',return_value='win-amd64'),patch.object(windows_start.sysconfig,'get_config_var',return_value=0),patch.object(windows_start.subprocess,'run') as proc:
            cwd=Path.cwd()
            try:
                self.assertEqual(windows_start.run(),0)
                proc.assert_not_called()
            finally:os.chdir(cwd)

    def test_arch_guard(self):
        with patch.object(sys,'platform','win32'),patch.object(windows_start.sysconfig,'get_platform',return_value='win32'):
            self.assertEqual(windows_start.run(),1)

    def test_windows_install_only(self):
        with tempfile.TemporaryDirectory(prefix='New user ') as d,patch.dict(os.environ,LOCALAPPDATA=d,VULNWATCH_CHECK='0',VULNWATCH_INSTALL_ONLY='1'),patch.object(sys,'platform','win32'),patch.object(windows_start.sysconfig,'get_platform',return_value='win-amd64'),patch.object(windows_start.sysconfig,'get_config_var',return_value=0),patch.object(windows_start.subprocess,'run') as proc,patch.object(windows_start.socket,'socket') as sock:
            cwd=Path.cwd()
            try:
                proc.return_value.returncode=0
                sock.return_value.__enter__.return_value.connect_ex.return_value=1
                def build(args,**kw):
                    if 'venv' in args:Path(args[-1]).mkdir()
                    return type('Result',(),dict(returncode=0))()
                proc.side_effect=build
                self.assertEqual(windows_start.run(),0)
                commands=[c.args[0] for c in proc.call_args_list]
                self.assertTrue(any('--only-binary=:all:' in cmd for cmd in commands))
                self.assertTrue(any('check' in cmd for cmd in commands))
                self.assertTrue((Path(d)/'VulnWatchTrends/RC6/venv/installed.sha256').is_file())
            finally:os.chdir(cwd)

    def test_windows_registry_scope(self):
        registry=MagicMock()
        registry.HKEY_CURRENT_USER=123
        with patch.dict(sys.modules,winreg=registry),patch.dict(os.environ,VULNWATCH_LIBRARY=''),patch.object(startup,'windows_command',return_value='command'),patch.object(startup,'configured',side_effect=[False,True,True,False]),patch.object(startup.os,'name','nt'):
            startup.change(True)
            startup.change(False)
            registry.CreateKeyEx.assert_called_with(123,startup.REG,0,registry.KEY_SET_VALUE)
            registry.SetValueEx.assert_called_once()
            registry.DeleteValue.assert_called_once()
