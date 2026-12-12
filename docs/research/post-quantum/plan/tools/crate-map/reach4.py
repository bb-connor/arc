import json,subprocess,re,collections
R='/Users/connor/backbay/chio/arc'; REF='origin/main'
pk=json.load(open('graph.json'))['pk']; crates={n:v['path'] for n,v in pk.items()}
d=json.load(open('reach1.json')); lit=d['lit']
ids=[l.strip() for l in open('deleted.txt') if l.strip() and l.strip()!='chio.receipt.v1']
istest=re.compile(r'(/tests?/|_tests?\.rs|/test_|tests?_support|/fixtures?/|/benches/|/examples/|fixture|/testing/|_test_|testkit|test_util)')
GENERIC={'validate','new','from_signed','sign','verify','body','schema','into_body','as_body','from_json','to_json'}
syms=collections.defaultdict(set); defs=collections.defaultdict(set)
cache={}
for i in ids:
    for n,l in lit.get(i,[]):
        f=l.split(':',1)[0]
        if istest.search(f): continue
        if f not in cache: cache[f]=subprocess.run(['git','-C',R,'show',f'{REF}:{f}'],capture_output=True,text=True).stdout
        src=cache[f]
        # only take symbols if the literal line is a const definition in this file
        m=re.search(r'const\s+([A-Z0-9_]+)\s*:\s*&(?:\'static\s+)?str\s*=\s*$|const\s+([A-Z0-9_]+)\s*:\s*&(?:\'static\s+)?str\s*=\s*"'+re.escape(i),l)
        cn=None
        mm=re.search(r'const\s+([A-Z0-9_]+)\s*:',l)
        if mm: cn=mm.group(1)
        else:
            # multi-line const: look back one line in src
            ln=int(l.split(':',2)[1]); lines=src.split('\n')
            prev=lines[ln-2] if ln>=2 else ''
            mm=re.search(r'const\s+([A-Z0-9_]+)\s*:',prev)
            if mm: cn=mm.group(1)
        if not cn: continue
        syms[i].add(cn); defs[i].add(n)
        for a,b in re.findall(r'pub\s+type\s+(\w+)\s*=\s*\w+<(\w+)>',src):
            syms[i].update([a,b])
        for s in re.findall(r'pub(?:\(crate\))?\s+struct\s+(Signed\w+|Verified\w+)',src): syms[i].add(s)
sym2ids=collections.defaultdict(set)
for i,ss in syms.items():
    for s in ss:
        if s not in GENERIC: sym2ids[s].add(i)
pats=sorted(sym2ids); open('syms2.pat','w').write('\n'.join(pats)+'\n')
hits=collections.defaultdict(list)
for n,p in crates.items():
    r=subprocess.run(['git','-C',R,'grep','-n','-w','-f','/private/tmp/claude-501/s/291893090670/scratchpad/cmap/syms2.pat',REF,'--',p+'/*.rs'],capture_output=True,text=True)
    for l in r.stdout.splitlines():
        l=l[len(REF)+1:]; f=l.split(':',1)[0]
        if istest.search(f): continue
        for s in pats:
            if re.search(r'\b'+re.escape(s)+r'\b',l):
                for i in sym2ids[s]:
                    if n not in defs[i]: hits[i].append((n,s,l[:170]))
for i,ls in lit.items():
    if i not in ids: continue
    for n,l in ls:
        f=l.split(':',1)[0]
        if istest.search(f) or n in defs[i]: continue
        if n=='chio-core-types': continue
        hits[i].append((n,'<literal>',l[:170]))
tool={'chio-conformance','chio-spec-validate','xtask','chio-formal-diff-tests'}
res=[]
for i in ids:
    h=[x for x in hits.get(i,[]) if x[0] not in tool and not (x[0]=='chio-core-types')]
    res.append({'id':i,'defs':sorted(defs[i]),'syms':sorted(syms[i]),'outside':h})
json.dump(res,open('reach4.json','w'),indent=1)
for r in res:
    if 'marketplace' in r['id']: print(r['id'],sorted({x[0] for x in r['outside']}))
print('flagged',sum(1 for r in res if r['outside']),'of',len(res))
