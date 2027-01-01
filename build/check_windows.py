"""Run with packaging installed against extracted Windows runtime/lib."""
import sys
from importlib.metadata import distributions
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name as n
d={n(i.name):i for i in distributions(path=[sys.argv[1]])}
if not d:raise ValueError('Missing package metadata')
errors=[]
for pkg in d.values():
    for req in pkg.requires or []:
        r=Requirement(req)
        if r.marker and not r.marker.evaluate(dict(sys_platform='win32',platform_system='Windows',os_name='nt',platform_machine='AMD64',python_version='3.14',python_full_version='3.14.11')):continue
        if n(r.name) not in d or d[n(r.name)].version not in r.specifier:errors.append((pkg.name,str(r)))
if errors:raise SystemExit(str(errors))
print(len(d),'Windows packages checked')
