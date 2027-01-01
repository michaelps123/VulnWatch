"""User-owned settings. Never write to a source database."""
import json,os,sqlite3
from contextlib import closing
from pathlib import Path
from vulnerability_data import CVE,utcnow

def root():
    return Path(os.getenv('VULNWATCH_HOME',str(Path(__file__).resolve().parent/'local')))

def settings():
    root().mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(root()/'preferences.sqlite')
    db.execute('CREATE TABLE IF NOT EXISTS settings(kind TEXT,name TEXT COLLATE NOCASE,body TEXT,updated TEXT,PRIMARY KEY(kind,name))')
    return db

def load(kind):
    with closing(settings()) as db:
        return {name:json.loads(body) for name,body in db.execute(
            'SELECT name,body FROM settings WHERE kind=? ORDER BY name',(kind,))}

def save(kind,name,body,replace=False):
    name=name.strip()
    if not name or len(name)>100: raise ValueError('Use a name of 1–100 characters.')
    if kind=='watch': validate(body)
    if kind not in ('view','watch'): raise ValueError('Unknown setting')
    with closing(settings()) as db,db:
        try:
            db.execute(('INSERT OR REPLACE' if replace else 'INSERT')+' INTO settings VALUES (?,?,?,?)',
                       (kind,name,json.dumps(body,allow_nan=False),utcnow()))
        except sqlite3.IntegrityError as e: raise ValueError('Name already exists. Choose another or enable replacement.') from e

def remove(kind,name):
    with closing(settings()) as db,db:
        db.execute('DELETE FROM settings WHERE kind=? AND name=?',(kind,name))

def validate(rule):
    fields={'targets','ids','vendor','product','cna','severity','min_score','min_epss','kev'}
    if 'targets' in rule:
        if rule.get('vendor') or rule.get('product'): raise ValueError('Use one matching format.')
        from watch_match import compact
        if not isinstance(rule['targets'],list) or not 1<=len(rule['targets'])<=50: raise ValueError('Use 1–50 vendor and product rows.')
        for row in rule['targets']:
            if not isinstance(row,dict) or row.get('mode') not in ('Auto','Exact','Contains','Whole Word'):
                raise ValueError('Choose a product match mode.')
            if row.get('vendor_mode','Exact') not in ('Exact','Company'): raise ValueError('Invalid vendor match mode')
            aliases=row.get('aliases',[])
            if not isinstance(aliases,list) or len(aliases)>10 or any(not isinstance(x,str) or not compact(x) or len(x)>200 for x in aliases):
                raise ValueError('Use up to 10 other product names, each up to 200 characters.')
            if aliases and not compact(row.get('product','')):
                raise ValueError('Enter a primary product name for the alternatives.')
            filters=row.get('filters',{})
            if set(filters)-{'severity','kev','min_score','min_epss','cna'}: raise ValueError('Unknown entry filter')
            if filters: validate(filters)
            if not any(compact(row.get(k,'')) for k in ['vendor','product']):
                raise ValueError('Enter a vendor or product.')
    if type(rule.get('alert_kev',True)) is not bool: raise ValueError('Invalid KEV alert setting')
    if not 0<=rule.get('alert_threshold',.1)<=1: raise ValueError('Invalid alert threshold')
    if type(rule.get('rise_days',3)) is not int or not 2<=rule.get('rise_days',3)<=14: raise ValueError('Choose 2–14 daily increases.')
    if set(rule)-fields-{'alert_threshold','rise_days','alert_kev'}: raise ValueError('Unsupported watchlist rule')
    if not any(v is not None and v!='' and v!=[] for k,v in rule.items() if k in fields):
        raise ValueError('Choose at least one rule.')
    if any(not CVE.fullmatch(x) for x in rule.get('ids',[])): raise ValueError('Use complete CVE identifiers.')
    for key,maximum in [('min_score',10),('min_epss',1)]:
        if rule.get(key) is not None and not 0<=rule[key]<=maximum: raise ValueError('Threshold outside range')
    if rule.get('kev') not in (True,False,None): raise ValueError('Invalid KEV membership')

BRIEF_DAYS=(7,14,30)

def briefing_days():
    value=load('briefing').get('days')
    return value if type(value) is int and value in BRIEF_DAYS else 7

def set_briefing_days(value):
    if type(value) is not int or value not in BRIEF_DAYS:
        raise ValueError('Choose 7, 14 or 30 days.')
    with closing(settings()) as db,db:
        db.execute('INSERT OR REPLACE INTO settings(kind,name,body,updated) VALUES (?,?,?,?)',
                   ('briefing','days',json.dumps(value),utcnow()))
