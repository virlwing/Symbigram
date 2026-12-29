"""Emit an uncompressed Symbian E32 V executable for the local test profile."""
from collections import defaultdict
from struct import pack_into
import zlib
from link import *

BASE=0x8000
DATA=0x400000
def word(n):return pack('<I',n)
def align(b):return b+b'\0'*(-len(b)%4)

def relocations(entries):
    pages=defaultdict(list)
    for address,kind in sorted(entries.items()):
        assert address%4==0
        pages[address&~4095].append((address&4095)|(kind<<12))
    blocks=bytearray()
    for page,items in sorted(pages.items()):
        body=align(pack('<%dH'%len(items),*items))
        blocks+=word(page)+word(8+len(body))+body
    return word(len(blocks))+word(len(entries))+blocks if blocks else b''

def import_table(groups):
    n=4+sum(8+4*len(v) for v in groups.values())
    entries,names=bytearray(),bytearray()
    for dll,offsets in sorted(groups.items()):
        entries+=word(n+len(names))+word(len(offsets))
        entries+=b''.join(map(word,sorted(offsets)))
        names+=dll.encode()+b'\0'
    blob=align(entries+names)
    return word(4+len(blob))+blob

def build():
    e=Elf(out/'voice.elf')
    sym={s.name:s.value for s in e.symbols()}
    dsos=imports()
    refs=defaultdict(list)
    code=bytearray(sym['__code_end']-BASE)
    bss=e.byname['.bss']
    data=bytearray(bss.addr-DATA)
    for sec in e.sections:
        if not sec.flags&2 or sec.type==8:continue
        blob,start=(data,DATA) if sec.addr>=DATA else (code,BASE)
        off=sec.addr-start
        assert 0<=off and off+sec.size<=len(blob),sec.name
        blob[off:off+sec.size]=e.content(sec)
    imp=e.byname['.imports']
    imported={}
    def record(addr,name,delta=0):
        dll,ordinal,kind=dsos[name]
        assert addr%4==0 and BASE<=addr<BASE+len(code) and 0<ordinal<65536
        assert addr not in imported and -32768<=delta<=32767
        pack_into('<I',code,addr-BASE,ordinal|((delta&65535)<<16))
        refs[dll].append(addr-BASE)
        imported[addr]=name
    for name,address in sym.items():
        if imp.addr<=address<imp.addr+imp.size and name in dsos:
            assert get('<II',code,address-BASE)==(0xe51ff004,dsos[name][1])
            record(address+4,name)
    assert len(imported)*8==imp.size
    markers={v:k for k,v in sym.items() if v>=0x50000000}
    cr,dr={},{}
    def relocate(a):
        buf,base,table=(data,DATA,dr) if a>=DATA else (code,BASE,cr)
        off=a-base
        v=get('<I',buf,off)[0]
        assert a not in imported and off not in table
        if v>=0x50000000:
            marker=(v+32768)&~65535
            record(a,markers[marker],v-marker)
        elif BASE<=v<=BASE+len(code):table[off]=1
        elif DATA<=v<=bss.addr+bss.size:table[off]=2
        else:raise ValueError((hex(a),hex(v)))
    for sec in e.sections:
        if sec.type!=9 or not e.sections[sec.info].flags&2:continue
        for a,i in iter_unpack('<II',e.content(sec)):
            typ=i&255
            if typ in (2,38):relocate(a)
            else:assert typ in (0,10,28,29,41,42),typ
    # LLD doesn't emit relocation records for its own ARM-to-Thumb veneers.
    for symbol in e.symbols():
        if symbol.name.startswith('__ARMv5LongLdrPcThunk_'):
            assert symbol.size==8 and get('<I',code,symbol.value-BASE)[0]==0xe51ff004
            relocate(symbol.value+4)
    got=e.byname.get('.got')
    if got:
        for a in range(got.addr,got.addr+got.size,4):relocate(a)
    # Keep UID, version, stack/heap and capabilities from this app's last
    # GCCE build. No old executable code is reused.
    h=bytearray.fromhex(config['header'])
    assert h[16:20]==b'EPOC' and get('<I',h,8)[0]==0xe4b1c2d3
    assert get('<I',h,100)[0]==len(h) and get('<I',h,92)[0]==0
    def put(i,v): pack_into('<I',h,i,v)
    put(20,0xc90fdaa2)
    put(28,0)
    put(48,len(code));put(52,len(data));put(68,bss.size)
    put(72,e.entry-BASE);put(76,BASE);put(80,DATA);put(84,len(refs))
    put(96,len(code));put(104,len(h)+len(code))
    put(144,(sym['Symbian$$CPP$$Exception$$Descriptor']-BASE)|1)
    body=code+data
    for loc,blob in [(108,import_table(refs)),(112,relocations(cr)),(116,relocations(dr))]:
        put(loc,len(h)+len(body) if blob else 0)
        body+=blob
    put(124,len(body))
    put(20,zlib.crc32(h,0xffffffff)^0xffffffff)
    (out/'Symbigram.exe').write_bytes(h+body)
    print('E32',len(h+body),'bytes;',len(refs),'DLLs;',len(imported),'imports;',len(cr),len(dr),'relocations')
if __name__=='__main__':build()
