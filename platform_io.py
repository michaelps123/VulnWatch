"""Local filesystem primitives for desktop Windows and Linux."""
from pathlib import Path
from contextlib import contextmanager
import errno,os,re

@contextmanager
def exclusive(path):
    """Nonblocking process lock. Windows locks the first byte, even past EOF."""
    with open(path,'a+b') as handle:
        if os.name=='nt':
            import msvcrt
            handle.seek(0)
            try: msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
            except OSError as exc:
                if exc.errno in (errno.EACCES,errno.EAGAIN,errno.EDEADLK):
                    raise BlockingIOError(errno.EAGAIN,'Operation already running') from exc
                raise
            try: yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield

def publish_new(temp,destination):
    """Move a closed, same-volume staged file without overwriting a winner."""
    if os.name=='nt':
        os.rename(temp,destination)
    else:
        os.link(temp,destination)
        os.unlink(temp)

def peak():
    if os.name=='nt': return ''
    import resource
    return f', peak KiB {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}'

def disk_bytes(stat):
    blocks=getattr(stat,'st_blocks',None)
    return stat.st_size if blocks is None else blocks*512

def redirected(path):
    return path.is_symlink() or path.is_junction()

def settings_dir(snapshot):
    """Sibling snapshot names keep preferences stable without symlink privileges."""
    root=Path(snapshot)
    pointer=root/'settings-owner.txt'
    if not pointer.exists(): return root/'local'
    if redirected(pointer): raise ValueError('Unexpected settings redirect')
    name=pointer.read_text(encoding='utf-8').strip()
    if not re.fullmatch(r'(?:snapshot|restored)-[0-9]{8}-[0-9]{6}-[0-9a-f]{6}|imported',name):
        raise ValueError('Invalid settings owner')
    owner=root.parent/name
    if redirected(owner) or redirected(owner/'local') or not (owner/'local/preferences.sqlite').is_file():
        raise ValueError('Original settings folder unavailable')
    return owner/'local'

def share_settings(stage,old):
    owner=settings_dir(old).resolve()
    if owner.parent.parent!=Path(old).resolve().parent: raise ValueError('Settings must be in a sibling snapshot')
    (stage/'settings-owner.txt').write_text(owner.parent.name,encoding='utf-8')
