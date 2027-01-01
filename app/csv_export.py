"""Application downloads default to protected CSV. Raw mode is per script run."""
from contextvars import ContextVar
import csv
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
import unicodedata
import pandas as pd

raw_mode=ContextVar('raw_csv',default=False)

page=ContextVar('download_page',default='Dashboard')
_SHORT={'Known Exploited Vulnerabilities':'KEV','Exploitation Probability (EPSS)':'EPSS',
        'Data Sources & Methodology':'Data-Sources','Vendors & Products':'Vendors-Products'}
_LABELS={'complete_windows':'EPSS-Complete-Windows','kev_pairs':'EPSS-Paired-Changes',
         'kev_epss':'EPSS-Observations','explorer':'Search-Preview','matches':'All-Matches'}

def download_name(name, *, view=None, raw=None):
    # Name the download only. Keep internal ZIP entries and stored report IDs stable.
    view=view or page.get()
    def slug(text):
        return re.sub(r'[^A-Za-z0-9.]+','-',text).strip('.-')
    source=slug(_SHORT.get(view,view))[:36]
    path=Path(name)
    report=slug(_LABELS.get(path.stem,path.stem))[:80]
    stamp=datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%SZ')
    if raw is None: raw=raw_mode.get()
    prefix='RAW-' if raw else ''
    return f'{prefix}VWT-{source}-{report}-{stamp}-{uuid4().hex[:8]}{path.suffix}'

def protect(value):
    if isinstance(value,str) and value:
        for ch in value:
            if ch in '\r\n\t' or ch in '=+-@＝＋－＠':
                return "'"+value
            if not ch.isspace() and unicodedata.category(ch) not in ('Cc','Cf'):
                break
    return value

def filename(name):
    return 'RAW-'+name if raw_mode.get() else name

def export(frame, *, index=False, raw=None):
    if raw is None: raw=raw_mode.get()
    if raw:
        return frame.to_csv(index=index)
    if index:
        frame=frame.reset_index()
    out=frame.copy(deep=False)
    for i,dtype in enumerate(out.dtypes):
        if not pd.api.types.is_numeric_dtype(dtype) and not pd.api.types.is_datetime64_any_dtype(dtype):
            out.isetitem(i,out.iloc[:,i].map(protect))
    out.columns=out.columns.map(protect)
    return out.to_csv(index=False,quoting=csv.QUOTE_ALL,lineterminator='\r\n')

def mark(archive):
    archive.writestr('CSV-MODE.txt',
        'RAW research data. Do not open directly in a spreadsheet.' if raw_mode.get()
        else 'Spreadsheet protection enabled. Import text columns as text.')
