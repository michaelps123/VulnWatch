import csv_export
"""Portable, self-contained change report and source-linked evidence tables."""
import argparse,json
from pathlib import Path
from io import BytesIO
from zipfile import ZipFile,ZIP_DEFLATED
from html import escape
from history import consolidate

def html_report(meta,data):
    periods=data['intervals']
    scores=data['scores']
    k=data['kev']
    n=meta['minimum']
    daily=data['daily']
    parts=['''<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>VulnWatch Trends • Change report</title><style>
body{background:#f3f6fa;color:#153047;font:16px/1.55 system-ui;margin:0}main{max-width:1140px;margin:auto;padding:4%}
header{background:#102d41;color:white;padding:30px;border-left:7px solid #19b69b}
small{letter-spacing:1px}h1{font-size:clamp(24px,4vw,42px);margin:.3em 0}h2{margin:1.6em 0 .4em}
section{overflow:auto;background:white;border-radius:6px}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{padding:10px;text-align:left;border-bottom:1px solid #dae3eb}th{background:#dbece9}tr:nth-child(even){background:#f8fafb}
@media print{body{background:white}main{padding:0}table{font-size:10px}th,td{padding:4px}tr,h2{break-inside:avoid}section{overflow:visible}h2{break-after:avoid}}</style><main>''']
    def table(frame,order=None):
        status='<small>'+('Sorted by '+escape(order) if order else 'Original report order')+'</small>'
        if frame.empty: parts.append('<p>No observations to show.</p>');return
        f=frame.copy()
        f.columns=[c.replace('_',' ').capitalize().replace('Cve id','CVE ID').replace('Severity','CVSS Severity') for c in f.columns]
        parts.append('<section>'+status+f.to_html(index=False,border=0,na_rep='—',float_format=lambda x:f'{x:,.3f}')+'</section>')
    start,end=periods.iloc[0].start,periods.iloc[-1].end
    count=int(data['window'].iloc[0].published_in_window)
    parts.append(f'<header><small>VULNWATCH TRENDS / 1.0.0</small><h1>{start} → {end}</h1>{count:,} newly present CVEs published during the window · {periods.numeric_changes.sum():,} numeric score changes · {periods.band_changes.sum():,} CVSS severity band changes</header>')
    parts.append('<h2>Publication history</h2><p>Each row compares adjacent snapshots. The first date is inclusive and the second is exclusive. Records already visible on or beyond the second date appear under outside cutoff. The headline compares the first and last snapshots directly.</p>')
    table(periods[['start','end','new_publications','outside_cutoff','backfills','absent','rejected']],order='Start ↑')
    parts.append('<h2>Preferred CVSS revisions</h2><p>Each interval counts changes among CVEs present at both ends. First scores can include CVEs published after the initial snapshot. Numeric revisions include changes of provider or version. A CVE can contribute in multiple intervals.</p>')
    table(periods[['start','end','first_scores','numeric_changes','band_changes']],order='Start ↑')
    numeric=scores.dropna(subset=['score_before','score_after'])
    numeric=numeric[numeric.score_before!=numeric.score_after]
    introduced=set(data['publications'].cve_id)
    later=int(numeric.cve_id.isin(introduced).sum())
    first=int((scores.cve_id.isin(introduced)&(scores.category=='first score')).sum())
    parts.append(f'<p>Of {len(numeric):,} numeric changes, {later:,} involved CVEs that entered the published set during this window. Across all CVEs entering during the window, {first:,} gained a first score after their initial appearance.</p>')
    parts.append('<h3>Largest numeric changes · up to 20</h3>')
    table(numeric.sort_values('delta',key=lambda x:x.abs(),ascending=False).head(20)[['cve_id','end','score_before','score_after','delta','severity_before','severity_after','category']],order='Delta ↓ (absolute value)')
    parts.append('<h2>KEV membership</h2><p>Catalog dates bound the observed changes. A removal does not establish remediation. The first catalog establishes the baseline.</p>')
    table(data['catalogs'],order='Catalog ↑')
    table(k.groupby(['from_catalog','to_catalog','change']).size().reset_index(name='events'),order='From catalog ↑ · To catalog ↑ · Change ↑')
    parts.append(f'<h2>Persistent EPSS movements</h2><p>Rising and falling require at least {n} consecutive daily changes in the same direction. Elevated requires at least {n} days at or above {meta["threshold"]:.1%}. Groups can overlap. Missing days, missing IDs and model changes reset streaks. Linked indicates continuity with the preceding feed.</p>')
    table(daily,order='Observed ↑')
    p=data['persistent']
    parts.append('<h3>Active directional streaks · up to 20</h3><p>Probability is a fraction. Net change is in percentage points over the current directional streak.</p>')
    table(p[(p.up_steps>=n)|(p.down_steps>=n)].head(20),order='Net pp ↓ (absolute change)')
    parts.append('<h2>Coverage by snapshot</h2><p>Percent of published records at each cutoff. Missing data stays blank. The CVE row measures publication date completeness. NVD coverage counts independent NVD scores only.</p>')
    table(data['coverage'][['source','start','end','matched_before','matched_after','pct_before','pct_after','change_pp']],order='Start ↑')
    parts.append('<p>Generated '+escape(meta['generated'])+'. The accompanying ZIP includes all events, source dates, checksums and local paths. Snapshot dates indicate when a change was observed. Exact revision times may be unknown.</p></main></html>')
    return ''.join(parts)

def package(meta,data):
    buf=BytesIO()
    with ZipFile(buf,'w',ZIP_DEFLATED) as z:
        csv_export.mark(z)
        z.writestr('report.html',html_report(meta,data))
        z.writestr('settings.json',json.dumps(meta,indent=2))
        for k,f in data.items(): z.writestr(k+'.csv',csv_export.export(f))
    return buf.getvalue()

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('output',type=Path)
    p.add_argument('snapshots',nargs='+')
    p.add_argument('--threshold',type=float,default=.1)
    p.add_argument('--minimum',type=int,default=3)
    p.add_argument('--window',type=int,default=7)
    a=p.parse_args()
    if a.output.exists(): raise FileExistsError(a.output)
    m,d=consolidate(a.snapshots,a.threshold,a.minimum,a.window)
    result=package(m,d)
    with a.output.open('xb') as f: f.write(result)
