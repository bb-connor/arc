import subprocess, tomllib, json, sys, re
R='/Users/connor/backbay/chio/arc'
def show(p):
    r=subprocess.run(['git','-C',R,'show',f'origin/main:{p}'],capture_output=True)
    return r.stdout.decode() if r.returncode==0 else None
root=tomllib.loads(show('Cargo.toml'))
members=root['workspace']['members']
excl=set(root['workspace'].get('exclude',[]))
pk={}
def deps_of(t):
    out={'n':set(),'d':set()}
    def add(sec,kind):
        for k,v in (sec or {}).items():
            name=v.get('package',k) if isinstance(v,dict) else k
            out[kind].add(name)
    add(t.get('dependencies'),'n'); add(t.get('build-dependencies'),'n'); add(t.get('dev-dependencies'),'d')
    for tg in (t.get('target') or {}).values():
        add(tg.get('dependencies'),'n'); add(tg.get('build-dependencies'),'n'); add(tg.get('dev-dependencies'),'d')
    return out
for m in members:
    if '*' in m: print('GLOB',m,file=sys.stderr); continue
    s=show(m+'/Cargo.toml')
    if s is None: print('MISSING',m,file=sys.stderr); continue
    t=tomllib.loads(s)
    name=t['package']['name']
    pk[name]={'path':m,**deps_of(t)}
names=set(pk)
for n in pk:
    pk[n]['n']=sorted(pk[n]['n']&names-{n}); pk[n]['d']=sorted(pk[n]['d']&names-{n})
# levels over normal deps
lvl={}
def L(n,stack=()):
    if n in lvl: return lvl[n]
    if n in stack: raise SystemExit('cycle '+str(stack))
    lvl[n]=1+max([L(d,stack+(n,)) for d in pk[n]['n']],default=-1)
    return lvl[n]
for n in pk: L(n)
json.dump({'pk':pk,'lvl':lvl},open(sys.argv[1],'w'),indent=1)
print(len(pk),'crates; max level',max(lvl.values()))
