#!/usr/bin/env python3
"""Offline Python SRP peer for the C pairing flow; no device access."""
import ctypes, hashlib, re, sys
from pathlib import Path
lib=ctypes.CDLL(sys.argv[1])
TRANSFER=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_size_t)
PROMPT=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p)
class Stream(ctypes.Structure):
    _fields_=[('context',ctypes.c_void_p),('read',TRANSFER),('write',TRANSFER)]
lib.recovery_pair.argtypes=[ctypes.POINTER(Stream),PROMPT,ctypes.c_void_p,ctypes.c_void_p]
body=(Path(__file__).resolve().parents[1]/'src/srp_group.h').read_text().split('= {')[1].split('}')[0]
nb=bytes(int(x,16) for x in re.findall(r'0x([0-9a-f]{2})',body));n=int.from_bytes(nb,'big')
def H(*values):return hashlib.sha512(b''.join(values)).digest()
def num(value):return int.from_bytes(value,'big')
def raw(value):return value.to_bytes(max(1,(value.bit_length()+7)//8),'big')
def tlv(tag,value):
    if not value:return bytes([tag,0])
    return b''.join(bytes([tag,len(value[i:i+255])])+value[i:i+255] for i in range(0,len(value),255))
def decode_tlv(data):
    out={};offset=0
    while offset<len(data):
        tag,length=data[offset:offset+2];offset+=2
        assert offset+length<=len(data)
        out[tag]=out.get(tag,b'')+data[offset:offset+length];offset+=length
    return out
def wrap(data):
    size=len(data)
    length=bytes([0x70+size]) if size<=32 else bytes([0x91,size]) if size<256 else b'\x92'+size.to_bytes(2,'little')
    value=b'\xe1\x43_pd'+length+data
    return b'\x03'+len(value).to_bytes(3,'big')+value
def unwrap(data):
    assert data[:5]==b'\xe1\x43_pd'
    tag=data[5];offset=6
    if tag<=0x90:length=tag-0x70
    elif tag==0x91:length=data[offset];offset+=1
    else:assert tag==0x92;length=int.from_bytes(data[offset:offset+2],'little');offset+=2
    assert len(data)-offset==length
    return decode_tlv(data[offset:])
def run(tamper=False):
    salt=bytes(range(16));code=b'123456';x=num(H(salt,H(b'Pair-Setup:',code)))
    k=num(H(nb,(5).to_bytes(384,'big')));b=0x123456789abcdef
    B=(k*pow(5,x,n)+pow(5,b,n))%n;bb=raw(B)
    incoming=bytearray();outgoing=bytearray();errors=[];key=None;stage=0
    @TRANSFER
    def write(context,pointer,size):
        nonlocal key,stage
        try:
            outgoing.extend(ctypes.string_at(pointer,size))
            if len(outgoing)<4:return 0
            length=int.from_bytes(outgoing[1:4],'big')
            if len(outgoing)<length+4:return 0
            frame=bytes(outgoing);outgoing.clear();assert len(frame)==length+4
            fields=unwrap(frame[4:])
            if stage==0:
                assert frame[0]==2 and fields=={0:b'\0',6:b'\1',19:b'\x10'}
                incoming.extend(wrap(tlv(6,b'\2')+tlv(2,salt)+tlv(3,bb)));stage=1
            else:
                assert stage==1 and frame[0]==3 and fields[6]==b'\3'
                ab=fields[3];A=num(ab);u=num(H(A.to_bytes(384,'big'),B.to_bytes(384,'big')))
                shared=pow((A*pow(pow(5,x,n),u,n))%n,b,n);key=H(raw(shared))
                proof=H(bytes(a^b for a,b in zip(H(nb),H(b'\x05'))),H(b'Pair-Setup'),salt,ab,bb,key)
                assert fields[4]==proof
                server=H(ab,proof,key)
                if tamper:server=bytes([server[0]^1])+server[1:]
                incoming.extend(wrap(tlv(6,b'\4')+tlv(4,server)));stage=2
            return 0
        except Exception as error:errors.append(repr(error));return -1
    @TRANSFER
    def read(context,pointer,size):
        if len(incoming)<size:errors.append('unexpected read');return -1
        ctypes.memmove(pointer,bytes(incoming[:size]),size);del incoming[:size];return 0
    @PROMPT
    def prompt(context,pointer):ctypes.memmove(pointer,code+b'\0',7);return 0
    stream=Stream(None,read,write);output=ctypes.create_string_buffer(64)
    result=lib.recovery_pair(ctypes.byref(stream),prompt,None,output)
    assert not errors,errors
    assert stage==2
    if tamper:assert result==-1 and output.raw==bytes(64)
    else:assert result==0 and output.raw==key
run();run(True)
print('Full M1-M4 pairing passed against independent simulated server; altered M4 rejected.')
