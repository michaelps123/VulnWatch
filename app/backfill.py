"""Pin a date range of additional FIRST observations without modifying the input database."""
import argparse
from datetime import date,timedelta
from pathlib import Path
from acquire import capture,publish
from refresh import freeze,verify

def extend(database,start,end,directory,output):
    if end<start: raise ValueError('End precedes start')
    if output.exists(): raise FileExistsError(output)
    rows=freeze(database)
    seen={r['snapshot_date'] for r in rows if r['kind']=='EPSS'}
    for i in range((end-start).days+1):
        day=(end-timedelta(days=i)).isoformat()
        if day in seen: continue
        name=f'epss_scores-{day}.csv.gz'
        rows.append(capture(directory,'EPSS','https://epss.empiricalsecurity.com/'+name,name,day))
    verify(rows)
    output.parent.mkdir(parents=True,exist_ok=True)
    publish(output,rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('database',type=Path)
    p.add_argument('start',type=date.fromisoformat)
    p.add_argument('end',type=date.fromisoformat)
    p.add_argument('directory',type=Path)
    p.add_argument('output',type=Path)
    extend(**vars(p.parse_args()))
