import h2.connection, h2.config, h2.events, hpack
from scapy.all import IP, TCP, Ether, wrpcap
# send header values as plain literals so they stay readable in the byte pane (valid HPACK, RFC 7541 5.2)
_orig = hpack.Encoder.encode
hpack.Encoder.encode = lambda self, headers, huffman=True: _orig(self, headers, huffman=False)
C, S = '203.0.113.7', '192.0.2.10'
cp, sp = 51544, 80
cc = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True))
sc = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
pkts=[]; seq={C:1000, S:5000}; t=[1765400000.0]
def tx(src, data, dt=0.0004):
    if not data: return
    t[0]+=dt
    dst = S if src==C else C
    sport,dport = (cp,sp) if src==C else (sp,cp)
    for i in range(0,len(data),1448):
        seg=data[i:i+1448]
        p = Ether(src='02:00:00:00:00:01' if src==C else '02:00:00:00:00:02', dst='02:00:00:00:00:02' if src==C else '02:00:00:00:00:01')/IP(src=src,dst=dst,ttl=64)/TCP(sport=sport,dport=dport,flags='PA',seq=seq[src],ack=seq[dst],window=64240)/seg
        p.time=t[0]; pkts.append(p); seq[src]+=len(seg); t[0]+=0.00005
# handshake
syn=Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src=C,dst=S)/TCP(sport=cp,dport=sp,flags='S',seq=999); syn.time=t[0]; pkts.append(syn)
t[0]+=0.0002; sa=Ether(src='02:00:00:00:00:02',dst='02:00:00:00:00:01')/IP(src=S,dst=C)/TCP(sport=sp,dport=cp,flags='SA',seq=4999,ack=1000); sa.time=t[0]; pkts.append(sa)
t[0]+=0.0002; a=Ether(src='02:00:00:00:00:01',dst='02:00:00:00:00:02')/IP(src=C,dst=S)/TCP(sport=cp,dport=sp,flags='A',seq=1000,ack=5000); a.time=t[0]; pkts.append(a)
def pump(src_conn, dst_conn, src):
    d=src_conn.data_to_send(); tx(src,d); return dst_conn.receive_data(d) if d else []
cc.initiate_connection(); pump(cc,sc,C)
sc.initiate_connection(); pump(sc,cc,S); pump(cc,sc,C); pump(sc,cc,S)
auth='iis.example.com'
# stream 1: short-name probe
cc.send_headers(1,[(':method','GET'),(':scheme','http'),(':authority',auth),(':path','/WEB~1.CON'),('user-agent','probe/1.0')],end_stream=True)
pump(cc,sc,C)
sc.send_headers(1,[(':status','404'),('content-length','0'),('server','Microsoft-IIS/10.0')],end_stream=True)
pump(sc,cc,S)
# stream 3: overlapping open-ended ranges, 41 s later
t[0]+=41.2
cc.send_headers(3,[(':method','GET'),(':scheme','http'),(':authority',auth),(':path','/index.htm'),('user-agent','probe/1.0'),('range','bytes=4096-,64-')],end_stream=True)
pump(cc,sc,C)
b='THIS_IS_A_BOUNDARY'
sc.send_headers(3,[(':status','206'),('content-type','multipart/byteranges; boundary='+b),('server','Microsoft-IIS/10.0')])
pump(sc,cc,S)
page=b'<!DOCTYPE html>\r\n<html><head><title>Sample site</title></head><body>\r\n'
line=b'<p>Sample page served by IIS for this reconstruction.</p>\r\n'
while len(page)<4352-len(b'</body></html>\r\n'): page+=line
page=(page[:4352-len(b'</body></html>\r\n')]+b'</body></html>\r\n')
assert len(page)==4352
open('./index.htm','wb').write(page)
def part(a,z): return ('--'+b+'\r\nContent-Type: text/html\r\nContent-Range: bytes %d-%d/4352\r\n\r\n'%(a,z)).encode()+page[a:z+1]+b'\r\n'
body=part(4096,4351)+part(64,4351)+('--'+b+'--\r\n').encode()
sc.send_data(3, body, end_stream=True)
pump(sc,cc,S)
wrpcap('./iis2bleed-reconstruction.pcap', pkts)
print(len(pkts),'packets')
