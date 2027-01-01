"""Local operation receipts, written only while manager holds the library lock."""
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from uuid import uuid4
from vulnerability_data import utcnow

LIMIT=500
_current=ContextVar('operation',default=None)

def history():
    import manager as m
    rows=m.read(m.STATE/'activity.json',[])
    if not isinstance(rows,list) or not all(isinstance(r,dict) and {'id','action','started','result'}<=r.keys() for r in rows):
        raise ValueError('Activity history is unreadable. Preserve activity.json before repairing it.')
    return rows

def checkpoint(**fields):
    state=_current.get()
    if state is None:return
    row,save=state
    row.update(fields)
    save()

@contextmanager
def record(action,name,c):
    import manager as m
    rows=history()
    for r in rows:
        if r['result']=='Running':
            r['result']='Interrupted'
            if r.get('backup_result')=='Running':r['backup_result']='Interrupted'
    row=dict(id=uuid4().hex,action=action,started=utcnow(),result='Running',
             trigger='Scheduled' if action=='automatic' else 'Manual',
             profile=c['profile'],previous=Path(c['active']).name)
    if action in ('verify','restore'):row['backup']=Path(name).name
    if action in ('automatic','refresh'):
        due=m.next_check(c)
        row.update(due=due.isoformat() if due and due.year>1 else None,protection=c['auto_backup'])
    rows.insert(0,row)
    def save():m.atomic(m.STATE/'activity.json',rows[:LIMIT])
    save()
    token=_current.set((row,save))
    try:
        yield row
    except Exception as exc:
        row.update(result='Failed',detail=str(exc))
        raise
    else:
        if row['result']=='Running':row['result']='Success'
    finally:
        _current.reset(token)
        row['finished']=utcnow()
        save()

@contextmanager
def backup_receipt(dest,kind):
    checkpoint(backup=dest.name,kind=kind,backup_started=utcnow(),backup_result='Running')
    try:yield
    except Exception:
        checkpoint(backup_result='Failed',backup_finished=utcnow())
        raise
    else:
        checkpoint(backup_result='Verified',backup_finished=utcnow(),
                   size=sum(p.stat().st_size for p in dest.rglob('*') if p.is_file()))
