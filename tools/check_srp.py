#!/usr/bin/env python3
import ctypes, hashlib, re, sys
from pathlib import Path
class SRP(ctypes.Structure):
    _fields_=[('private',ctypes.c_uint8*40),('public',ctypes.c_uint8*384),('size',ctypes.c_size_t),('proof',ctypes.c_uint8*64),('server',ctypes.c_uint8*64),('key',ctypes.c_uint8*64),('initialized',ctypes.c_int),('proved',ctypes.c_int)]
lib=ctypes.CDLL(sys.argv[1])
lib.recovery_srp_begin_seed.argtypes=[ctypes.POINTER(SRP),ctypes.c_void_p]
lib.recovery_srp_challenge.argtypes=[ctypes.POINTER(SRP),ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_char_p]
lib.recovery_srp_verify.argtypes=[ctypes.POINTER(SRP),ctypes.c_void_p,ctypes.c_size_t]
body=(Path(__file__).resolve().parents[1]/'src/srp_group.h').read_text().split('= {')[1].split('}')[0]
nb=bytes(int(x,16) for x in re.findall(r'0x([0-9a-f]{2})',body));n=int.from_bytes(nb,'big')
def H(*parts): return hashlib.sha512(b''.join(parts)).digest()
def integer(x): return int.from_bytes(x,'big')
def minimal(x): return x.to_bytes(max(1,(x.bit_length()+7)//8),'big')
seed=bytes(range(32));salt=bytes(range(16));code=b'123456';a=integer(seed)+3072
A=pow(5,a,n);ab=minimal(A);x=integer(H(salt,H(b'Pair-Setup:',code)))
k=integer(H(nb,(5).to_bytes(384,'big')));b=0x123456789abcdef
B=(k*pow(5,x,n)+pow(5,b,n))%n;bb=minimal(B)
u=integer(H(A.to_bytes(384,'big'),B.to_bytes(384,'big')))
S=pow((A*pow(pow(5,x,n),u,n))%n,b,n);K=H(minimal(S))
M=H(bytes(a^b for a,b in zip(H(nb),H(b'\x05'))),H(b'Pair-Setup'),salt,ab,bb,K)
server=H(ab,M,K)
s=SRP();assert lib.recovery_srp_begin_seed(ctypes.byref(s),seed)==0
assert lib.recovery_srp_challenge(ctypes.byref(s),salt,len(salt),bb,len(bb),code)==0
assert bytes(s.key)==K;assert bytes(s.proof)==M;assert bytes(s.server)==server
assert lib.recovery_srp_verify(ctypes.byref(s),server,64)==0
bad=bytes([server[0]^1])+server[1:]
assert lib.recovery_srp_verify(ctypes.byref(s),bad,64)==-1
assert not any(bytes(s))
print('SRP shared key, client/server proofs and invalid-proof clearing match independent server calculation.')
