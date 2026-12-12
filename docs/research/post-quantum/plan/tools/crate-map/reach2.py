import json,subprocess,re,collections
R='/Users/connor/backbay/chio/arc'; REF='origin/main'
pk=json.load(open('graph.json'))['pk']; crates={n:v['path'] for n,v in pk.items()}
d=json.load(open('reach1.json')); lit=d['lit']; syms=d['syms']
ids=[l.strip() for l in open('deleted.txt') if l.strip()]
istest=re.compile(r'(/tests?/|_tests?\.rs|/test_|tests?_support|/fixtures?/|/benches/|/examples/|fixture|/testing/|_test_|testkit|test_util)')
sym2ids=collections.defaultdict(set)
for i,ss in syms.items():
    for s in ss: sym2ids[s].add(i)
pats=sorted(sym2ids)
open('syms.pat','w').write('\n'.join(pats)+'\n')
defcrate={}
for i,ls in lit.items():
    defcrate[i]=sorted({n for n,l in ls})
hits=collections.defaultdict(list)
for n,p in crates.items():
    r=subprocess.run(['git','-C',R,'grep','-n','-w','-f','syms.pat',REF,'--',p+'/*.rs'],capture_output=True,text=True)
    for l in r.stdout.splitlines():
        l=l[len(REF)+1:]; f=l.split(':',1)[0]
        if istest.search(f): continue
        for s in pats:
            if re.search(r'\b'+re.escape(s)+r'\b',l):
                for i in sym2ids[s]: hits[i].append((n,s,l[:160]))
# literal non-test sites too
for i,ls in lit.items():
    for n,l in ls:
        f=l.split(':',1)[0]
        if not istest.search(f): hits[i].append((n,'<literal>',l[:160]))
out=[]
for i in ids:
    h=hits.get(i,[])
    crs=sorted({n for n,_,_ in h})
    homes=set(d['home'].get(i,[])) or set(defcrate.get(i,[])[:1])
    outside=[x for x in h if x[0] not in homes]
    out.append((i,sorted(homes),crs,outside))
json.dump(out,open('reach2.json','w'),indent=1)
o=sum(1 for x in out if x[3])
print('ids with non-test hits outside home crate:',o,'of',len(out))
for i,homes,crs,outside in out:
    if outside: print(i,'home',homes,'outside crates',sorted({n for n,_,_ in outside}))
