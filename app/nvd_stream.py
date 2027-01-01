"""Incremental JSON reader for a single complete NVD annual feed."""
import json

class Reader:
    def __init__(self,stream):
        self.stream=stream
        self.buf=''
        self.pos=0
        self.decoder=json.JSONDecoder()

    def more(self):
        self.buf=self.buf[self.pos:]
        self.pos=0
        if len(self.buf)>16*1024*1024:
            raise ValueError('Oversized or malformed NVD item')
        chunk=self.stream.read(65536)
        self.buf+=chunk
        return bool(chunk)

    def peek(self):
        while True:
            while self.pos<len(self.buf):
                c=self.buf[self.pos]
                if c not in ' \t\r\n': return c
                self.pos+=1
            if not self.more(): return ''

    def expect(self,c):
        if self.peek()!=c: raise ValueError(f'Expected {c} in NVD feed')
        self.pos+=1

    def value(self):
        self.peek()
        while True:
            try:
                value,end=self.decoder.raw_decode(self.buf,self.pos)
            except json.JSONDecodeError:
                if self.more(): continue
                raise
            if end==len(self.buf) and self.more(): continue
            self.pos=end
            return value

def records(stream,metadata):
    r=Reader(stream)
    r.expect('{')
    keys=set()
    count=0
    while True:
        key=r.value()
        if not isinstance(key,str) or key in keys: raise ValueError('Invalid NVD key')
        keys.add(key)
        r.expect(':')
        if key=='vulnerabilities':
            r.expect('[')
            while r.peek()!=']':
                item=r.value()
                if not isinstance(item,dict): raise ValueError('Invalid NVD item')
                count+=1
                yield item
                if r.peek()==']': break
                r.expect(',')
                if r.peek()==']': raise ValueError('Trailing comma')
            r.expect(']')
        else:
            value=r.value()
            if key in ('timestamp','totalResults','startIndex','version','resultsPerPage'):
                metadata[key]=value
        if r.peek()=='}': break
        r.expect(',')
    r.expect('}')
    if r.peek() or not count or metadata.get('startIndex',0)!=0 or metadata.get('totalResults',count)!=count:
        raise ValueError('Empty, partial or malformed NVD feed')
