"""Rebuild and verify this project's developer SIS from the fixed 1.0.162 template."""
import binascii, zlib
from signing import identity
from struct import unpack_from,pack
from build import app,root,out,subprocess,hashlib
from image import word,align

def field(t,payload):
    return word(t)+word(len(payload))+align(payload)
def compressed(blob):
    return field(3,pack('<IQ',1,len(blob))+zlib.compress(blob,9))
def array(t,items):
    return field(2,word(t)+b''.join(word(len(i))+align(i) for i in items))
def fields(data,expected):
    offset=0
    parts=[]
    for t in expected:
        typ,n=unpack_from('<II',data,offset)
        assert typ==t and offset+8+n<=len(data)
        parts.append(data[offset+8:offset+8+n])
        offset+=8+((n+3)&~3)
    assert offset==len(data)
    return parts
def checksum(blob):
    return pack('<H',binascii.crc_hqx(blob,0))
def unpack(sis):
    outer,=fields(sis[16:],[12])
    crc1,crc2,c,data=fields(outer,[34,35,3,30])
    assert checksum(field(3,c))==crc1 and checksum(field(30,data))==crc2
    controller,=fields(zlib.decompress(c[12:]),[13])
    assert data[:4]==word(2) and data[8:12]==word(31)
    assert data[16:20]==word(2) and data[24:28]==word(32)
    files=[];pos=28
    while pos<len(data):
        n=unpack_from('<I',data,pos)[0]
        piece=data[pos+4:pos+4+n]
        part,=fields(piece,[3])
        assert unpack_from('<I',part)[0]==1
        raw=zlib.decompress(part[12:])
        assert len(raw)==unpack_from('<Q',part,4)[0]
        files.append((piece,raw))
        pos+=4+((n+3)&~3)
    assert len(files)==4 and pos==len(data)
    return controller,files

def package():
    template=(root/'emulation/software/Symbigram_1.0.162-engine-test-signed.sis').read_bytes()
    assert hashlib.sha256(template).hexdigest()=='5baf5fceba155d626e3b02588137a06479a7782b02abb3c6c04a43fd9f3419a4'
    controller,files=unpack(template)
    pre=controller[:1184]
    chain,idx=fields(controller[1184:],[39,40])
    sigs,certdata=fields(chain,[2,22])
    cert,=fields(certdata,[37])
    # The pinned template has its own historical certificate. Never sign with it.
    old_algorithm,old_sig=fields(sigs[8:],[38,37])
    pub=out/'public.pem'
    def set_public(der):
        pub.write_bytes(subprocess.check_output(
            ['openssl','x509','-inform','der','-pubkey','-noout'],input=der))
    set_public(cert)
    def verify(content,sig):
        (out/'verify.bin').write_bytes(content)
        (out/'signature.der').write_bytes(sig)
        subprocess.run(['openssl','dgst','-sha1','-verify',pub,'-signature',out/'signature.der',out/'verify.bin'],check=True)
    verify(pre,old_sig[:2+old_sig[1]])
    exe=(out/'Symbigram.exe').read_bytes()
    old=files[0][1]
    assert old[:20]==exe[:20] and old[128:144]==exe[128:144]
    desc=508+8+8+4+4
    assert pre[desc+8:desc+56].decode('utf-16le').lower()=='!:\\sys\\bin\\symbigram.exe'
    new=compressed(exe)
    def metadata(blob,raw):
        return hashlib.sha1(raw).digest()+pack('<IIQQI',1,0x8000,unpack_from('<I',blob,4)[0]-12,len(raw),0)
    previous=metadata(*files[0])
    assert pre.count(previous)==1
    pre=pre.replace(previous,metadata(new,exe))
    files[0]=(new,exe)
    key,certificate=identity()
    der=subprocess.check_output(['openssl','x509','-in',certificate,'-outform','der'])
    if cert==der:
        raise ValueError('Refusing the public template identity')
    set_public(der)
    certdata=field(37,der)
    # S60 SIS controller signatures use the legacy SHA-1/RSA identifier.
    # The new self-signed X.509 certificate itself uses SHA-256.
    algorithm=field(1,'1.2.840.113549.1.1.5'.encode('utf-16le'))
    sig=subprocess.check_output(['openssl','dgst','-sha1','-sign',key],input=pre)
    chain=array(36,[field(38,algorithm)+field(37,sig)])+field(22,certdata)
    c=compressed(field(13,pre+field(39,chain)+field(40,idx)))
    data=field(30,array(31,[array(32,[f for f,raw in files])]))
    result=template[:16]+field(12,field(34,checksum(c))+field(35,checksum(data))+c+data)
    got,actual=unpack(result)
    assert actual==files and got[:1184]==pre
    sc,index=fields(got[1184:],[39,40])
    arr,cert2=fields(sc,[2,22])
    alg,signature=fields(arr[8:],[38,37])
    assert alg==algorithm and cert2==certdata and index==idx
    verify(got[:1184],signature)
    (out/'Symbigram-voice.sis').write_bytes(result)
    print(len(result),'bytes',hashlib.sha256(result).hexdigest())
if __name__=='__main__':package()
