import json
from collections import defaultdict
g=json.load(open('graph.json'));pk=g['pk'];lvl=g['lvl'];hits=g['hits']
def wave(l): return 1 if l<=1 else 2 if l<=8 else 3 if l<=12 else 4 if l<=17 else 5 if l<=20 else 6
explicit={
 'chio-core-types':'w1a','chio-kernel-core':'w2c','chio-keyring':'w2a','chio-did':'w2b','chio-federation':'w2d',
 'chio-kernel':'w3a-0','chio-signing-remote':'w3r',
 'chio-kernel-browser':'w3c','chio-kernel-mobile':'w3c','chio-cpp-kernel-ffi':'w3c',
 'chio-federation-transport-iroh':'w4i','chio-pheromone-relay':'w1x-pheromone-transit-deletion','chio-pheromone-runtime':'w1x-pheromone-transit-deletion',
 'chio-binding-helpers':'w3x','xtask':'w3x',
 'chio-core':'w3d','chio-credentials':'w3d','chio-settle':'w3e',
}
waveover={'chio-web3-bindings':2,'chio-kernel-browser':3,'chio-kernel-mobile':3,'chio-cpp-kernel-ffi':3,'chio-binding-helpers':3,'xtask':3,'chio-pheromone-relay':1,'chio-pheromone-runtime':1}
fam_card={(2,'economy'):'w2e',(3,'economy'):'w3e'}
rows=[];cards=defaultdict(lambda:[0,0,[]])
for n,v in pk.items():
    fam=v['path'].split('/')[1] if v['path'].startswith('crates/') else v['path'].split('/')[0]
    w=waveover.get(n,wave(lvl[n]))
    c=explicit.get(n) or fam_card.get((w,fam)) or f'w{w}-{fam}'
    rows.append((lvl[n],n,v['path'],w,c,hits[n][0],v['n']))
    cards[c][0]+=1;cards[c][1]+=hits[n][0];cards[c][2].append(n)
def size(h): return 'none' if h==0 else 'XS' if h<15 else 'S' if h<60 else 'M' if h<250 else 'L' if h<700 else 'XL (split)'
json.dump({'rows':rows,'cards':cards},open('map.json','w'))
for c,(k,h,ns) in sorted(cards.items(),key=lambda x:(x[0])):
    print(f'{c:32s} crates={k:3d} hits={h:5d} {size(h)}')
