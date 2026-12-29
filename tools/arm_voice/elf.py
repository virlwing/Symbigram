from struct import unpack_from as get, pack, iter_unpack
from pathlib import Path
from collections import namedtuple
Section=namedtuple('Section','name type flags addr offset size link info align entsize')
Symbol=namedtuple('Symbol','name value size info other section')
def string(data,pos):
    return data[pos:data.index(b'\0',pos)].decode('latin1')
class Elf:
    def __init__(self,path):
        d=self.data=Path(path).read_bytes()
        assert d[:6]==b'\x7fELF\x01\x01' and get('<H',d,18)[0]==40
        self.entry,ph,sh=get('<III',d,24)
        n,idx=get('<HH',d,48)
        sections=[Section(*get('<10I',d,sh+40*i)) for i in range(n)]
        self.sections=[s._replace(name=string(d,sections[idx].offset+s.name)) for s in sections]
        self.byname={s.name:s for s in self.sections}
    def content(self,s):
        if isinstance(s,str):s=self.byname[s]
        return self.data[s.offset:s.offset+s.size]
    def symbols(self,name='.symtab'):
        tab=self.byname[name]
        st=self.content(self.sections[tab.link])
        return [Symbol(string(st,x[0]),*x[1:]) for x in iter_unpack('<IIIBBH',self.content(tab))]
