import subprocess,json,pathlib
from functools import lru_cache
alphabet='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
@lru_cache(maxsize=None)
def validate(a):
 try:
  raw=b''
  for i in range(0,len(a),11):
   s=a[i:i+11];n=0
   for ch in s:n=n*58+alphabet.index(ch)
   length={2:1,3:2,5:3,6:4,7:5,9:6,10:7,11:8}[len(s)]
   raw+=n.to_bytes(length,'big')
  h=subprocess.run(['openssl','dgst','-KECCAK-256','-binary'],input=raw[:-4],capture_output=True,check=True).stdout
  return {'valid':h[:4]==raw[-4:],'prefix':raw[0],'decoded_bytes':len(raw),'checksum':raw[-4:].hex(),'expected':h[:4].hex()}
 except Exception as e:return {'valid':False,'error':str(e)}
if __name__=='__main__':
 P=pathlib.Path(__file__).parent
 aa=list(json.load(open(P/'wallet-candidates.json')))+['89PNDJssF3RbL6m7aSydYB4tLrvjZ28Cr8n4LucmFHat8botWkWr6oDPEaSHfeZn4wfA3dC5QsE7nZV1P6tE81sK2i9heam','86dUB9nfevZBA63EEQ4bAvhpmohm6kwFXDNZu5L2HfryLbc9qjq2JRMaugzFHc62NabNLtns38a41DiFWEzuKoCnFq13nUS']
 for a in aa:print(a,validate(a))
