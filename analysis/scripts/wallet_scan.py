import pathlib,re,json,hashlib,datetime
pat=re.compile(rb'[48][1-9A-HJ-NP-Za-km-z]{94}')
terms=[b'xmrig',b'xmr-stak',b'cpuminer',b'minerd',b'cryptonight',b'randomx',b'stratum',b'moneroocean',b'supportxmr',b'nanopool',b'hashvault',b'unmineable']
tr=bytes(x^90 for x in range(256));count=0;total=0;errors=[]
for p in sorted(pathlib.Path('/srv/honeypot/samples').iterdir()):
 if not re.fullmatch('[a-f0-9]{64}',p.name) or not p.is_file():continue
 try:
  b=p.read_bytes();count+=1;total+=len(b);low=b.lower();ind=[t.decode() for t in terms if t in low];hits=[]
  for enc,data in [('ascii',b),('xor_5a',b.translate(tr))]:
   for m in pat.finditer(data):hits.append({'encoding':enc,'offset':m.start(),'address':m.group().decode(),'context':repr(data[max(0,m.start()-60):m.end()+100])})
  if hits or ind: print(json.dumps({'sha256':p.name,'size':len(b),'hash_verified':hashlib.sha256(b).hexdigest()==p.name,'mining_terms':ind,'wallet_candidates':hits}),flush=True)
 except Exception as e:errors.append(str(e))
print(json.dumps({'summary':{'files':count,'bytes':total,'errors':errors,'completed_utc':str(datetime.datetime.now(datetime.timezone.utc))}}))
