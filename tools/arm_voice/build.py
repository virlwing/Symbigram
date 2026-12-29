"""Local clean ARMv5 build using Qt 4.7.3 headers and SDK artifacts."""
import os, re, subprocess, json, hashlib, sys, tempfile
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

root=Path(__file__).resolve().parents[3]
app=Path(__file__).resolve().parents[2]
kit=root/'emulation/toolchains/QtSDK112-win/Symbian'
qt=kit/'SDKs/Symbian1Qt473'
sdk=qt/'epoc32/include'
arm=qt/'epoc32/release/armv5'
out=Path(os.environ.get('SG_ARM_BUILD','/tmp/sg-arm-build'))
out.mkdir(mode=0o700,exist_ok=True)
tools=Path(__file__).parent

def overlay():
    # Only adjust the two ordinary allocation overloads, never placement new.
    roots=[]
    for name in ('e32cmn.h','symcpp.h'):
        f=sdk/name
        t,n=re.subn(rb'(operator new(?:\[\])?\((?:unsigned int|TUint) aSize\)) __NO_THROW;',rb'\1;',f.read_bytes())
        assert n==2
        (out/name).write_bytes(t)
        roots.append(dict(type='file',name=str(f),**{'external-contents':str(out/name)}))
    f=sdk/'biditext.h'
    # gdi.h has already defined this nested enum.
    (out/f.name).write_bytes(f.read_bytes().replace(b'enum CGraphicsContext::TTextAlign;',b''))
    roots.append(dict(type='file',name=str(f),**{'external-contents':str(out/f.name)}))
    (out/'overlay.json').write_text(json.dumps(dict(version=0,roots=roots,**{'use-external-names':False})))

config=json.loads((tools/'s60v5.json').read_text())
if not __debug__:
    raise RuntimeError("Run without -O so package and image checks are active")

def sources():
    entries={}
    for name in config['sources']:
        f=(out if name.startswith(('moc_','qrc_')) else app)/name
        entries[f.stem]=f
    for f in re.findall(r'engine/(\w+\.c)\b',(app/'tgvoip.pri').read_text()):
        entries[Path(f).stem]=app/'third_party/tgvoip/engine'/f
    return entries

def flags():
    return [x.replace('@out',str(out)).replace('@qt',str(qt)).replace('@app',str(app))
            for x in config['flags']]

def generate():
    host=next((root/'emulation/toolchains/QtSDK12-mac/archives').glob('*474.gcc/Desktop/Qt/474/gcc'))
    env=dict(os.environ,DYLD_FRAMEWORK_PATH=str(host/'lib'),DYLD_LIBRARY_PATH=str(host/'lib'))
    for f in sources().values():
        if f.name.startswith('moc_'):
            h,=(app/'src').rglob(f.stem[4:]+'.h')
            subprocess.run([host/'bin/moc','-DSGM_S60V5','-D__SYMBIAN32__',h,'-o',f],check=True,env=env)
        elif f.name.startswith('qrc_'):
            subprocess.run([host/'bin/rcc','-name','translations',app/'translations.qrc','-o',f],check=True,env=env)

def compile_all():
    generate()
    overlay()
    opts=flags()
    def compile_one(f):
        obj=out/(f.stem+'.o')
        cpp=f.suffix=='.cpp'
        args=(['clang++','-std=gnu++98','-DQT_NO_STL','-fexceptions','-fcxx-exceptions']
              if cpp else ['clang','-std=gnu89'])
        cmd=args+opts+['-c',f,'-o',obj]
        if obj.exists():obj.unlink()
        with (out/(f.stem+'.log')).open('w') as log:
            rc=subprocess.run(cmd,cwd=app,stderr=log).returncode
        if rc:print('Failed',f.name,flush=True)
        return rc
    files=sources()
    print(len(files),'source files',flush=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        failed=sum(pool.map(compile_one,files.values()))
    if failed:raise SystemExit(str(failed)+' failed')
    print('All objects built')

if __name__=='__main__':compile_all()
