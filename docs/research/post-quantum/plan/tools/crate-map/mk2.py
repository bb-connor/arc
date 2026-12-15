import json
from collections import defaultdict
m=json.load(open('map.json'));rows=m['rows'];cards=m['cards']
def size(h): return 'none' if h==0 else 'XS' if h<15 else 'S' if h<60 else 'M' if h<250 else 'L' if h<700 else 'XL'
named={'w1a','w1x-pheromone-transit-deletion','w2a','w2b','w2c','w2d','w2e','w3a-0','w3c','w3d','w3e','w3r','w3x','w4i'}
split={'chio-store-sqlite':'w5-store-sqlite','chio-control-plane':'w5-control-plane','chio-cli':'w6-cli','chio-manifest':'w3-sweep','chio-tool-call-fabric':'w3-sweep'}
final={}
for c,(k,h,ns) in cards.items():
    for n in ns:
        if n in split: final[n]=split[n]
        elif c in named: final[n]=c
        elif h>=60: final[n]=c
        else: final[n]='w%s-sweep'%c[1]
agg=defaultdict(lambda:[0,0])
hit={r[1]:r[5] for r in rows}
for n,c in final.items(): agg[c][0]+=1; agg[c][1]+=hit[n]
out=[]
out.append('# Crate migration order and ownership\n')
out.append('Generated 2026-12-12 by the steward from the workspace manifests on `origin/main` (`2949907fc5`): 189 members, levels by longest path over normal and build dependencies (dev-dependencies excluded). "Hits" counts lines in the crate matching the classical key API on main (`Keypair`, `PublicKey`, `Signature`, Ed25519, `verify_integrity_embedded_key`, `SigningBackend`, `SigningAlgorithm`, `sign_canonical`, `to_hex()`, `from_hex(`); it sizes mechanical work and over-counts, it is not a work list. Regenerate with `plan/tools/crate-map/graph.py` and `mk.py`; a worker confirms against `cargo metadata` on ws2.\n')
out.append('## Rules (chio-lead, 2026-12-12)\n')
out.append('1. Every workspace crate on the cutover is owned by **exactly one** card, which delivers it compiling and tested on the stack: mechanical migration plus semantic changes. Feature cards that touch an owned crate (for example w3a on chio-kernel, w8k on chio-cli) layer on after the owner card merges.')
out.append('2. A card migrates its crates only after every workspace dependency of those crates is migrated. A card\'s wave is at least the wave of its deepest dependency; it may be later, never earlier.')
out.append('3. A crate the cutover deletes is deleted before anything migrates it, by its deletion card, at the start of the cutover (wave 1x).')
out.append('4. **Dev-dependency back edges.** Where a crate\'s tests need a crate of a later wave (20 edges, listed below), the earlier card\'s acceptance runs its lib, bins and every test target whose dev-dependencies are migrated; the owner card of the later crate re-runs the earlier crate\'s remaining test targets in its own acceptance. No `cfg` gate or feature is added to hide a test.')
out.append('5. Each wave has one **sweep** card that owns every crate whose family has under 60 hits in that wave, including crates with no hits (they must still build and pass tests on the stack).')
out.append('6. Mechanical rewrites use committed codemods (`plan/tools/codemods/`), named in the owning card.\n')
out.append('## Cards\n')
out.append('| Card | Wave | Crates | Hits | Size | Status |')
out.append('|---|---|---|---|---|---|')
existing={'w1a','w2a','w2b','w2c','w2d','w3a-0','w3c','w3r','w4i'}
for c,(k,h) in sorted(agg.items(),key=lambda x:(x[0][1],x[0])):
    st='card written' if c in existing and c!='w3a-0' else 'to write'
    out.append(f'| `{c}` | {c[1]} | {k} | {h} | {size(h)} | {st} |')
out.append('\n## Crates in topological order\n')
out.append('| Level | Crate | Path | Wave | Owner card | Hits | Workspace deps |')
out.append('|---|---|---|---|---|---|---|')
for l,n,p,w,c,h,deps in sorted(rows,key=lambda r:(r[0],r[1])):
    ow=final[n]
    out.append(f'| {l} | `{n}` | `{p}` | {ow[1]} | `{ow}` | {h} | {", ".join(deps) if deps else "(none)"} |')
g=json.load(open('graph.json'));pk=g['pk'];lvl=g['lvl']
out.append('\n## Dev-dependency back edges (rule 4)\n')
out.append('| Crate (owner) | Needs in tests (owner) |'); out.append('|---|---|')
for n,v in sorted(pk.items()):
    for d in v['d']:
        if int(final[d][1])>int(final[n][1]): out.append(f'| `{n}` (`{final[n]}`) | `{d}` (`{final[d]}`) |')
open('crate-migration-order.md','w').write('\n'.join(out)+'\n')
for c,(k,h) in sorted(agg.items(),key=lambda x:(x[0][1],x[0])): print(c,k,h,size(h))
