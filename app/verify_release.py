"""Compare a restored dashboard with its source without exposing Watchlist details."""
import argparse,json
from pathlib import Path
from maintain import db,closing,CURRENT,PREF,HISTORY,EVENT
from event_index import fingerprint

def compare(left,right):
    for name in [CURRENT,*HISTORY]:
        with closing(db(left/name)) as a,closing(db(right/name)) as b:
            if fingerprint(a)!=fingerprint(b): raise ValueError('Different source manifests '+name)
            for table in ['cves','kev','scores','epss','products']:
                query='select count(*) from '+table
                count=a.execute(query).fetchone()[0]
                if count!=b.execute(query).fetchone()[0]: raise ValueError('Different counts '+table)
                print(name,table,count)
    with closing(db(left/PREF)) as a,closing(db(right/PREF)) as b:
        query='select kind,name,body,updated from settings order by kind,name'
        if a.execute(query).fetchall()!=b.execute(query).fetchall(): raise ValueError('Settings differ')
    if (left/EVENT).is_file() or (right/EVENT).is_file():
        if json.loads((left/EVENT).read_text())!=json.loads((right/EVENT).read_text()):
            raise ValueError('Event history differs')
    print('Source manifests, row counts, settings and event history agree.')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('left',type=Path)
    parser.add_argument('right',type=Path)
    compare(**vars(parser.parse_args()))
