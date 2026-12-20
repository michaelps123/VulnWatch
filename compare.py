"""Compare with a same-input v0.5 reference in original import order."""
from itertools import zip_longest
from time import perf_counter
from pathlib import Path
import importlib.util,sys
import pandas as pd
import trends_analytics as new
from vulnerability_data import connect

def compare(reference,candidate,old_module):
    spec=importlib.util.spec_from_file_location('previous',old_module)
    old=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    a,b=connect(reference,True),connect(candidate,True)
    for db in (a,b): new.select_cohort(db,'2025-01-01','2026-12-12')
    for scope in ('all','cohort'):
        frames=[]
        for module,db in ((old,a),(new,b)):
            start=perf_counter()
            frames.append(module.epss_summary(db,.1,scope))
            print(scope,module.__name__,perf_counter()-start,flush=True)
        pd.testing.assert_frame_equal(*frames,rtol=1e-12,atol=1e-12)
    for t in ('kev','scores','cves','products','epss'):
        sql=f'SELECT * FROM {t} ORDER BY rowid'
        count=0
        for count,(left,right) in enumerate(zip_longest(a.execute(sql),b.execute(sql)),1):
            if left!=right: raise ValueError(f'{t} mismatch at {count}')
        print(t,count,flush=True)
if __name__=='__main__': compare(*sys.argv[1:])
