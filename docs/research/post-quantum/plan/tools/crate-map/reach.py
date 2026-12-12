import json,subprocess,re,collections
R='/Users/connor/backbay/chio/arc'; REF='origin/main'
pk=json.load(open('graph.json'))['pk']
crates={n:v['path'] for n,v in pk.items()}
ids=[l.strip() for l in open('deleted.txt') if l.strip()]
def gg(args,path):
    r=subprocess.run(['git','-C',R,'grep','-n']+args+[REF,'--',path+'/*.rs'],capture_output=True,text=True)
    return [l[len(REF)+1:] for l in r.stdout.splitlines()]
istest=re.compile(r'(/tests?/|_tests?\.rs|/test_|tests?_support|/fixtures?/|/benches/|/examples/|fixture)')
# step 1: literal sites
open('ids.pat','w').write('\n'.join(ids)+'\n')
lit=collections.defaultdict(list)
for n,p in crates.items():
    for l in gg(['-F','-f',R and '/private/tmp/claude-501/s/291893090670/scratchpad/cmap/ids.pat'],p):
        for i in ids:
            if '"'+i+'"' in l: lit[i].append((n,l))
# step 2: symbols: const names bound to the literal, and Signed* structs in defining files
syms=collections.defaultdict(set); home=collections.defaultdict(set)
for i,ls in lit.items():
    for n,l in ls:
        m=re.search(r'const\s+([A-Z0-9_]+)\s*:\s*&(?:\'static\s+)?str\s*=\s*"'+re.escape(i)+'"',l)
        if m: syms[i].add(m.group(1)); home[i].add(n)
        f=l.split(':',1)[0]
        if m:
            src=subprocess.run(['git','-C',R,'show',f'{REF}:{f}'],capture_output=True,text=True).stdout
            for s in re.findall(r'pub(?:\(crate\))?\s+struct\s+(Signed[A-Z][A-Za-z0-9]*)',src): syms[i].add(s)
json.dump({'lit':lit,'syms':{k:sorted(v) for k,v in syms.items()},'home':{k:sorted(v) for k,v in home.items()}},open('reach1.json','w'),indent=1)
print('ids with literal sites',len(lit),'of',len(ids),'; with const',len(syms))
