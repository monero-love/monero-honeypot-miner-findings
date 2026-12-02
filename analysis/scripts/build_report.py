import json,pathlib,csv,collections,re
from validate_wallets import validate
P=pathlib.Path(__file__).parent
snap={x['section']:x['rows'] for l in open(P/'snapshot.jsonl') if (x:=json.loads(l)) and 'section' in x}
scan=[json.loads(l) for l in open(P/'wallet-scan.jsonl')]
summary=scan[-1]['summary'];samples={s['sha256']:s for s in snap['samples']}
wallets=collections.defaultdict(list)
for r in scan:
 for w in r.get('wallet_candidates',[]):
  if validate(w['address'])['valid']:wallets[w['address']].append({'sha256':r['sha256'],**w})
sessions=[json.loads(l) for l in open(P/'script-sessions.jsonl')]
a4='86dUB9nfevZBA63EEQ4bAvhpmohm6kwFXDNZu5L2HfryLbc9qjq2JRMaugzFHc62NabNLtns38a41DiFWEzuKoCnFq13nUS'
commands=[c for r in sessions for c in r['commands'] if a4 in (c['command'] or '')]
pairs={(c['sensor'],c['session']) for c in commands};script_ids=sorted({r['sha256'] for r in snap['sightings'] if (r['sensor'],r['session']) in pairs})
pools=['pool-'+x+'.supportxmr.com:5555' for x in ['fr','phx','nyc','hk','sg','aus','ca']]
configs={
'89PN':('XOR-encoded XMRig-related group',['project0.cc:443','5.189.149.171:443','169.58.248.162:443']+pools,'Embedded wallet and destinations, XOR 0x5a. Configuration-construction code verified in representative a151d3f4 sample.'),
'4ALM':('.b0s variant',['fvbi.cc:443','130.12.182.19:443']+pools,'Plaintext wallet in embedded pool configuration. Primary host names use XOR 0x5a. Configured pass is b0s, donate-level is 0.'),
'43cL':('Miner-capable akbarniga.x86_64 payload',['pool.supportxmr.com:3333'],'Compiled fallback wallet and pool. Static branch analysis shows these defaults are selected if runtime values are empty. Overrides are possible.'),
'86dU':('XMR deployment/redirection scripts',['pool.hashvault.pro:443'],'Wallet supplied as ADDR and destination as POOL in captured launch commands. PTLS=1 requests TLS. Six script hashes and fourteen sessions.')}
results=[]
for a in list(wallets)+[a4]:
 label,dests,note=configs[a[:4]];evidence=wallets.get(a,[]);ids=sorted({r['sha256'] for r in evidence}) if evidence else script_ids
 sight=[r for r in snap['sightings'] if r['sha256'] in ids]
 results.append({'wallet':a,'validation':validate(a),'group':label,'destinations':dests,'sample_count':len(ids),'sample_sha256':ids,'sighting_records':len(sight),'sensor_count':len({r['sensor'] for r in sight}),'first_seen':min(samples[i]['first_seen'] for i in ids),'last_seen':max(samples[i]['last_seen'] for i in ids),'note':note,'evidence':evidence or commands})
(P/'findings.json').write_text(json.dumps({'scan':summary,'database_sample_count':len(samples),'findings':results},indent=2))
with open(P/'wallets-and-pools.csv','w',newline='') as f:
 w=csv.writer(f);w.writerow(['wallet','checksum_valid','group','destination','sample_count','sighting_records','sensor_count','evidence_note'])
 for r in results:
  for dest in r['destinations']:w.writerow([r['wallet'],True,r['group'],dest,r['sample_count'],r['sighting_records'],r['sensor_count'],r['note']])
with open(P/'sample-wallet-mapping.csv','w',newline='') as f:
 w=csv.writer(f);w.writerow(['sha256','wallet','group','size','first_seen','last_seen','file_type'])
 for r in results:
  for sha in r['sample_sha256']:
   s=samples[sha];w.writerow([sha,r['wallet'],r['group'],s['size'],s['first_seen'],s['last_seen'],(s['report'] or {}).get('file','')])
lines=['Honeypot miner and wallet findings — 2026-11-03','',f"Scanned {summary['files']:,} quarantined files ({summary['bytes']:,} bytes). Completed {summary['completed_utc']}.",'Recovered four checksum-valid Monero addresses associated with 64 distinct sample hashes. These are configured destinations or captured launch settings, not proof of successful mining or payouts.','', 'FINDINGS','']
for i,r in enumerate(results,1):
 lines += [f"{i}. {r['group']}",r['wallet'],f"Monero prefix {r['validation']['prefix']}, Keccak checksum verified.",f"Samples: {r['sample_count']}. Sighting records: {r['sighting_records']:,}. Sensors: {r['sensor_count']}.",f"First seen: {r['first_seen']}",f"Last seen: {r['last_seen']}",r['note'],'Destinations:']+['  '+d for d in r['destinations']]+['Representative SHA-256: '+r['sample_sha256'][0],'']
lines+=['EVIDENCE AND INTERPRETATION','',
'The 56-file XOR group includes a full 3,373,344-byte ELF and many shorter captures. Distinct hashes do not imply 56 independent miner builds. The same recovered wallet occurs in each of these files.',
'For a151d3f4f2422531f30a843ffb35479596c86722bb103bdf8591105687f9b125, wallet bytes start at offset 1390912 (0x153940). XOR with 0x5a recovers the 89PN... address. The decoder at virtual address 0x450aac applies XOR 0x5a. The configuration builder at 0x405aee decodes the wallet and three hosts, appends :443 to the hosts, and adds the seven SupportXMR entries.',
'For fba55fd42a6cb14c417c3922d09fbcd105bdce13aff48ef908e6a201174a535d, the plaintext configuration repeats the 4ALM... wallet with the seven SupportXMR entries. Encoded host constants at offsets 1363416 and 1363429 decode to 130.12.182.19 and fvbi.cc. The primary pool strings use :443. Port 443 by itself does not imply TLS, and this embedded configuration has tls=false.',
'For 3afe4a4e7a6c51b32f6dfed59064e78e4e50efa55b1434829386d848a22bbf9a, the 43cL... wallet begins at offset 1593296 and pool.supportxmr.com:3333 begins at offset 1593071. Branches at 0x4780af and 0x4781f4 select the embedded defaults when supplied values are empty. This establishes default configuration, not the destination actually used in a live run.',
'The six deployment scripts were linked by exact sensor/session keys to fourteen commands containing the 86dU... address and pool.hashvault.pro:443. The observed command source was 158.178.158.86 on hp-vultr-ams-01. This is a network source, not attribution to an individual. The scripts also contain logic to change local monerod mining settings and redirect existing miners.',
'The 77.239.124.165:80 address in the akbarniga capture is a download source. It is not included as a mining destination.',
'', 'METHOD AND LIMITS','',
'Work was read-only on the collector. No samples were executed, no pool or suspected attacker infrastructure was contacted, and nothing was published or sent externally.',
'The database export covered 1,017 samples, 1,016 saved research-static records, 9,414 extracted features and 68,249 sighting records. A new file arrived during analysis, so the completed raw scan covered 1,018 files. This is a rolling collection rather than an atomic filesystem/database snapshot.',
'The complete scan searched raw bytes for mining signatures and 95-character Monero address candidates in plaintext and XOR-0x5a form. Candidates were decoded with Monero block Base58 and verified against Keccak-256 checksums. All matching files were SHA-256 checked against their names. Regex-shaped random data that failed validation was excluded.',
'108 files contained mining-related terms. Such terms alone are not a miner verdict. Some other binaries contain generic mining feature names or competitor-miner strings. The high-confidence mappings here cover 58 binary artifacts and six deployment scripts. A seventh script is an xmrig restart helper without a recovered wallet association.',
'Saved strings can be truncated. Reading full bytes recovered the default wallet in the akbarniga payload that was missing from its saved string excerpt. Packed, compressed, differently encrypted or runtime-delivered configuration may still hide additional wallets. This was not an exhaustive decompilation or a scan for every cryptocurrency address format.',
'A broad all-command export failed and was replaced with successful bounded lookups for all 15 sessions associated with seven mining-related scripts, plus the akbarniga capture session. No claim is made that every historical command was searched.',
'Sighting records are database observations, not unique victims or infections. The data establishes intended configuration and attempted deployment. It does not establish pool acceptance, shares, earnings, address ownership or successful installation.',
'', 'FILES','',
'wallets-and-pools.csv — full addresses and destinations',
'sample-wallet-mapping.csv — all 64 sample hashes and metadata',
'findings.json — structured findings, offsets, validation and supporting commands',
'wallet-scan.jsonl — complete raw scan and completion record',
'destinations.jsonl — exact destination matches per wallet-bearing binary',
'script-sessions.jsonl and sessions.jsonl — captured session evidence',
'snapshot.jsonl — retained sample reports, static analysis, features and sightings',
'raw-hits.jsonl and decoded-hits.jsonl — partial exploratory scans, superseded by wallet-scan.jsonl',
'*.sample.bin — inert local evidence copies, do not execute',
'*.disassembly.txt — static disassembly used to verify configuration references','']
(P/'REPORT.txt').write_text('\n'.join(lines))
print(json.dumps([{k:r[k] for k in ['wallet','group','sample_count','sighting_records','sensor_count']} for r in results],indent=2))
