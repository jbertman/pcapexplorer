#!/usr/bin/env python
try:
    from scapy.all import *
except Exception,e:
    print 'Error: %s' % (str(e))

try:
    from scapy.layers import http
except Exception,e:
    print 'Error: %s' % (str(e))

from collections import defaultdict
import subprocess,sys

def recurse(d):
    if isinstance(d, dict):
        for k in d:
            print k # k -> d[k]
            recurse(d[k])
            print 'I AM HERE'
            
    else:
        print d

data = {}
#data = defaultdict(list)
hosts = defaultdict(list)

packets = rdpcap('test.pcap')
for p in packets:
    if p.haslayer(IP) and p.haslayer('HTTPRequest'):
        data[p[IP].src] = {}

for p in packets:
    if p.haslayer(IP) and p.haslayer('HTTPRequest'):
        if p['HTTP'].Host not in data[p[IP].src]:
            data[p[IP].src][p['HTTP'].Host] = {}
            data[p[IP].src][p['HTTP'].Host][p['HTTP'].Path[:20]] = {}
            #hosts[p['HTTP'].Host].append(p['HTTP'].Path[:20])
        else:
            #if p['HTTP'].Path[:20] not in hosts[p['HTTP'].Host]:
            if p['HTTP'].Path[:20] not in data[p[IP].src][p['HTTP'].Host]:
                data[p[IP].src][p['HTTP'].Host][p['HTTP'].Path[:20]] = {}
                
        """if p.haslayer('HTTPRequest') and 'ookla' in p['HTTP'].Host:
            print p.show()"""
    
recurse(data)
#print hosts
print '%s source addresse(s) with %s contacted host(s)' % (len(data),len(hosts))

with open('test.dot','w') as f:
    f.write('digraph test_graph {\n')
    for src in data:
        for dst in data[src]:
            f.write('"%s" -> "%s";\n' % (src,dst))
    """for host in hosts:
        for get in hosts[host]:
            f.write('"%s" -> "%s";\n' % (host,get))"""
    f.write('}')
print 'DOT file created successfully. Running GraphViz.'
try:
    cat = subprocess.Popen(['cat', 'test.dot'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    gen = subprocess.call(['dot', '-Tsvg', '-o', 'test.svg'], stdin=cat.stdout, stderr=subprocess.STDOUT)
    print 'Command finished.'
except Exception,e:
    print 'Error: %s' % (str(e))
