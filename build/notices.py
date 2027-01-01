from pathlib import Path
from email.parser import BytesParser
import zipfile
import sys
import re, os
runtime, output, apache=map(Path,sys.argv[1:])
normalize=lambda name: re.sub(r'[-_.]+','-',name.lower())
expected={normalize(line) for line in (Path(__file__).resolve().parents[1]/'app/requirements.lock').read_text().splitlines()}
lib=runtime/'lib'
index=['VulnWatch Trends · bundled Windows dependencies','', 'Python 3.14.11 x64 · see Python/LICENSE.txt','']
with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED) as out:
    out.write(runtime/'LICENSE.txt','Python/LICENSE.txt')
    source=Path(__file__).resolve().parents[1]
    out.write(source/'docs/DEPENDENCIES.md','DEPENDENCIES.md')
    out.write(source/'build/OFL.txt','Fonts/OFL-1.1.txt')
    out.write(apache,'Fonts/Material-Symbols-Apache-2.0.txt')
    out.write('/usr/share/common-licenses/MPL-2.0','certifi/MPL-2.0.txt')
    out.write(os.getenv('NSIS_COPYRIGHT','/usr/share/doc/nsis/copyright'),'Installer/NSIS-copyright.txt')
    for file in sorted(lib.rglob('*')):
        if not file.is_file() or any(p.endswith('.dist-info') for p in file.parts):continue
        if (file.is_relative_to(lib/'certifi') or any(x in file.name.lower() for x in
                ('license','licence','copyright','notice','copying','authors'))):
            if file.suffix!='.pyc':out.write(file,file.relative_to(lib).as_posix())
    packages=sorted(lib.glob('*.dist-info'))

    for pkg in packages:
        meta=BytesParser().parsebytes((pkg/'METADATA').read_bytes(),headersonly=True)
        name=meta['Name']+' '+meta['Version']
        expected.remove(normalize(meta['Name']+'=='+meta['Version']))
        index.append(name+' · '+(meta.get('License-Expression') or 'See package files'))
        for file in sorted(pkg.rglob('*')):
            if file.is_file() and (file.name=='METADATA' or 'licenses' in file.parts or any(x in file.name.lower() for x in ['license','copying','notice','licence','copyright','authors'])):
                out.write(file,str(file.relative_to(lib)))
        if meta['Name'].lower()=='streamlit':
            if meta['License-Expression']!='Apache-2.0': raise ValueError(name)
            out.write(apache,'streamlit/Apache-2.0.txt')
    if expected: raise ValueError(expected)
    out.writestr('INDEX.txt','\n'.join(index)+'\n')
