"""Save validated raw inputs separately so offline replay survives moving a backup."""
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse,os,json,shutil
from refresh import freeze,verify
from vulnerability_data import sha
from acquire import publish

def save(database,destination):
    if destination.exists(): raise FileExistsError(destination)
    rows=freeze(database)
    verify(rows)
    events=database.with_name('events.json')
    extra=[]
    if events.exists():
        index=json.loads(events.read_text())
        if index['snapshot']!=[[r['kind'],r['snapshot_date'],r['sha256']] for r in rows]:
            raise ValueError('Mismatched event index')
        extra=[item['source'] for item in index['feeds'].values()]+index['nvd']
    destination.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=destination.parent) as tmp:
        stage=Path(tmp)/'inputs'
        for r in rows+extra:
            src=Path(r['path'])
            out=stage/r['sha256']/src.name
            out.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(src,out)
            if sha(out)!=r['sha256']: raise ValueError('Changed input '+src.name)
        publish(stage/'original.json',dict(plan=rows,extra=extra))
        stage.rename(destination)
    print('Saved',len(rows),'inputs and',len(extra),'supplemental feeds')

def rebase(directory,output,cache=None):
    data=json.loads((directory/'original.json').read_text())
    for row in data['plan']+data['extra']:
        path=(directory/row['sha256']/Path(row['path']).name).resolve()
        if not path.is_relative_to(directory.resolve()) or sha(path)!=row['sha256']:
            raise ValueError('Missing or damaged archive')
        row['path']=str(path)
    verify(data['plan'])
    if cache:
        if cache.exists(): raise FileExistsError(cache)
        cache.parent.mkdir(parents=True,exist_ok=True)
        with TemporaryDirectory(dir=cache.parent) as tmp:
            stage=Path(tmp)/'cache'
            stage.mkdir()
            for row in data['extra']:
                src=Path(row['path'])
                out=stage/('daily' if row['kind']=='EPSS' else 'nvd')/src.name
                out.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(src,out)
                if sha(out)!=row['sha256']: raise ValueError('Cache copy failed')
                row['path']=str(cache.resolve()/out.relative_to(stage))
                publish(out.with_name(out.name+'.receipt.json'),row)
            stage.rename(cache)
    publish(output,data['plan'])
    print('Verified inputs and wrote',output)

if __name__=='__main__':
    os.umask(0o077)
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['save','rebase'])
    p.add_argument('source',type=Path)
    p.add_argument('target',type=Path)
    p.add_argument('--cache',type=Path)
    a=p.parse_args()
    if a.action=='save': save(a.source,a.target)
    else: rebase(a.source,a.target,a.cache)
