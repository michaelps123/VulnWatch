from pathlib import Path
import re
def edit(file,old,new):
 p=Path(file+'.py');s=p.read_text()
 assert old in s,old
 p.write_text(s.replace(old,new))

for n in ['maintain','manager','refresh']:
 p=Path(n+'.py');s=p.read_text()
 s=s.replace(', fcntl','').replace(',fcntl','').replace(',resource,time',',time')
 s=re.sub(r"with open\((.*?),'a'\) as (?:lock|f):\n        fcntl.flock\(.*",r'with exclusive(\1):',s)
 p.write_text(s.replace('import argparse,','from platform_io import exclusive\nimport argparse,',1) if n!='manager' else s.replace('import manager','import manager').replace('import maintain as m','from platform_io import exclusive,share_settings,settings_dir\nimport maintain as m'))
for n in ['acquire','refresh','recover_descriptions','incremental','vulnerability_data','digest']:
 p=Path(n+'.py');s=p.read_text()
 s=s.replace('os.link(','publish_new(').replace('publish_new(tmp,dbpath); tmp.unlink()','publish_new(tmp,dbpath)').replace('\n        stage.unlink()','').replace('\n    tmp.unlink()','')
 s=s.replace("'seconds, peak KiB',resource.getrusage(resource.RUSAGE_SELF).ru_maxrss","'seconds'+peak()")
 s=s.replace('from pathlib import Path','from pathlib import Path\nfrom platform_io import publish_new,peak',1)
 p.write_text(s)
edit('maintain','from platform_io import exclusive','from platform_io import exclusive,settings_dir,redirected')
edit('maintain','str(p.relative_to(root))','p.relative_to(root).as_posix()')
edit('maintain','if path.is_symlink() or','if redirected(path) or')
edit('maintain',"        for p in (source/'local/summaries').glob('*.zip'): paths[str(p.relative_to(source))]=p","""        local=source/'local' if restore else settings_dir(source)
        paths[PREF]=local/'preferences.sqlite'
        for p in (local/'summaries').glob('*.zip'): paths['local/summaries/'+p.name]=p""")
edit('maintain','Local Ubuntu backup','Local desktop backup')
edit('manager',"STATE=Path(os.getenv('VULNWATCH_STATE',HERE/'state')).resolve()","""BASE=Path(os.environ['LOCALAPPDATA'])/'VulnWatchTrends'/'Beta2' if os.name=='nt' else HERE
STATE=Path(os.getenv('VULNWATCH_STATE',BASE/'state')).resolve()""")
edit('manager',"data=str(HERE/'data'),backups=str(HERE/'backups')","data=str(BASE/'data'),backups=str(BASE/'backups')")
edit('manager',"if p==Path('/') or p==HERE","if p.parent==p or p==HERE")
edit('manager',"if old and (old/'local').resolve().is_relative_to(data):\n            (stage/'local').symlink_to((old/'local').resolve(),target_is_directory=True)","if old and settings_dir(old).resolve().parent.parent==data:\n            share_settings(stage,old)")
edit('manager',"m.db(old/m.PREF)","m.db(settings_dir(old)/'preferences.sqlite')")
edit('manager',"(old/'local/summaries')","(settings_dir(old)/'summaries')")
edit('manager',"shutil.copytree(old/'local/summaries',","shutil.copytree(settings_dir(old)/'summaries',")
edit('manager','start_new_session=True','**(dict(creationflags=subprocess.CREATE_NO_WINDOW) if os.name=="nt" else dict(start_new_session=True))')
edit('manage_view',"VULNWATCH_HOME=str(root/'local')","VULNWATCH_HOME=str(m.settings_dir(root))")
edit('storage_view','from workspace import root','from workspace import root\nfrom platform_io import disk_bytes')
edit('storage_view','p.stat().st_blocks*512','disk_bytes(p.stat())')
edit('storage_view','p.lstat().st_blocks*512','disk_bytes(p.lstat())')
edit('storage_view','shows allocated disk space','estimates disk space using file sizes on Windows and allocated blocks on Linux')
edit('retention','import maintain','import maintain\nfrom platform_io import disk_bytes,settings_dir,redirected')
edit('retention','s.st_blocks*512','disk_bytes(s)')
edit('retention',"        stamp=identity(p)","        if p.is_junction(): raise ValueError('Unexpected directory junction')\n        stamp=identity(p)")
edit('retention','path.is_symlink()','redirected(path)')
edit('retention','p.is_symlink()','redirected(p)')
edit('retention',"(active/'local').resolve()","settings_dir(active).resolve()")
edit('retention',"if kind=='snapshot' and not (p/'local').is_symlink(): continue","""if kind=='snapshot' and not (p/'local').is_symlink():
                if not (p/'settings-owner.txt').is_file() or (p/'local').exists(): continue""")
edit('event_index','def build(database,root,output):\n    db=connect(database,True)',"""def build(database,root,output):
    from contextlib import closing
    with closing(connect(database,True)) as db:
        return build_index(db,root,output)

def build_index(db,root,output):""")
for p in Path('.').glob('*.py'):
 s=p.read_text().replace('0.26-beta.1','0.27-beta.2').replace('0.26 Beta 1','0.27 Beta 2').replace('PUBLIC BETA  0.26','PUBLIC BETA  0.27').replace('8528','8529')
 p.write_text(s)
