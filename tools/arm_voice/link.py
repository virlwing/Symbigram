"""ARM static link with SDK ordinal imports and retained relocation records."""
from build import *
from elf import *

rust=Path(subprocess.check_output(['rustc','--print','sysroot'],text=True).strip())
lld=next((rust/'lib/rustlib').glob('*/bin/rust-lld'))
def link(args):
    subprocess.run([lld,'-flavor','gnu','-m','armelf',*args],cwd=out,env=dict(os.environ,DYLD_LIBRARY_PATH=str(rust/'lib')),check=True)

def imports():
    d={}
    for lib in config['libraries']:
        e=Elf(arm/'lib'/lib)
        dll=e.content('.strtab').rstrip(b' \0').split(b'\0')[-1].decode()
        assert dll.lower().endswith('.dll'),dll
        for s in e.symbols('.dynsym')[1:]:
            ordinal=get('<I',e.content('ER_RO'),s.value)[0]
            d.setdefault(s.name,(dll,ordinal,s.info&15))
    return d

def merge():
    link(['-r','-u','_E32Startup','-o','combined.o',*[str(k)+'.o' for k in sources()],
          *[arm/'urel'/x for x in ('EEXE.LIB','usrt2_2.lib','qtmain.lib')],kit/'tools/gcce4/arm-none-symbianelf/lib/libsupc++.a'])
    e=Elf(out/'combined.o')
    symbols=imports()
    unresolved=[s.name for s in e.symbols() if s.section==0 and s.name]
    print('Unresolved',len(unresolved),'without DSO',[s for s in unresolved if s not in symbols][:55])
    return {s:symbols[s] for s in unresolved if s in symbols}

def finish():
    imports_used=merge()
    imports_used['_Unwind_VRS_Pop']=imports()['_Unwind_VRS_Pop']
    asm=['.syntax unified','.arm','.section .sgimport,"ax",%progbits','.balign 4']
    values={}
    for i,(name,(dll,ordinal,kind)) in enumerate(imports_used.items()):
        if kind==2 or (kind==0 and name.startswith(("_Zn","_Zd"))):
            asm.extend(['.global '+name,'.type '+name+',%function',name+':','ldr pc, [pc, #-4]', '.word '+str(ordinal)])
        else:
            assert kind==1 or name.startswith("_ZTI")
            values[name]=0x50000000+i*65536
    (out/'imports.s').write_text('\n'.join(asm)+'\n')
    subprocess.run(['clang','-target','armv5te-none-eabi','-c','imports.s','-o','imports.o'],cwd=out,check=True)
    link(['--emit-relocs','-T',tools/'voice.ld','-o','voice.elf','combined.o','imports.o',
          kit/"tools/gcce4/lib/gcc/arm-none-symbianelf/4.4.1/libgcc.a",
          *['--defsym='+n+'='+str(v) for n,v in values.items()]])
    print('linked',len(imports_used),'imports')
if __name__=='__main__':finish()
