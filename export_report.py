"""Export the full publication cohort for a date window without overwriting files."""
import argparse
from datetime import date
from contextlib import closing
from vulnerability_data import connect
from trends_analytics import select_cohort
from reports import report

def main():
    p=argparse.ArgumentParser()
    for arg in ('database','start','end','output'): p.add_argument(arg)
    a=p.parse_args()
    with closing(connect(a.database,True)) as db:
        db.execute('BEGIN')
        cutoff=db.execute("SELECT snapshot_date FROM sources WHERE kind='CVE'").fetchone()[0]
        if not date.fromisoformat(a.start)<=date.fromisoformat(a.end)<date.fromisoformat(cutoff):
            p.error('Require start <= end before snapshot')
        select_cohort(db,a.start,a.end)
        data=report(db,dict(start=a.start,end=a.end,filters='All'))
        with open(a.output,'xb') as out: out.write(data)

if __name__=='__main__': main()
