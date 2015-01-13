#!/usr/bin/env python
try:
    from scapy.all import *
except Exception,e:
    print 'Error: %s' % (str(e))

try:
    from scapy.layers import http
except Exception,e:
    print 'Error: %s' % (str(e))

import subprocess,sys
from collections import defaultdict

paths = defaultdict(list)
hosts = defaultdict(list)
packets = rdpcap('test.pcap')

for p in packets:
    if p.haslayer(IP) and p.haslayer('HTTPRequest'):
        if p['HTTP'].Host not in hosts[p[IP].src]:
            hosts[p[IP].src].append(p['HTTP'].Host)
            
        if p['HTTP'].Path[:20] not in paths[p['HTTP'].Host]:
            paths[p['HTTP'].Host].append(p['HTTP'].Path[:20])
                
        """if p.haslayer('HTTPRequest') and 'ookla' in p['HTTP'].Host:
            print p.show()"""

with open('test.dot','w') as f:
    f.write('digraph test_graph {\n')
    for src,dstlst in hosts.iteritems():
        for dst in dstlst:
            f.write('"%s" -> "%s"\n' % (src,dst))
            for path in paths[dst]:
                f.write('"%s" -> "%s"\n' % (dst,path))
    f.write('}')
print paths
#print '%s source addresse(s) with %s contacted host(s)' % (len(data),len(hosts))
print 'DOT file created successfully. Running GraphViz.'
try:
    cat = subprocess.Popen(['cat', 'test.dot'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    gen = subprocess.call(['dot', '-Tsvg', '-o', 'test.svg'], stdin=cat.stdout, stderr=subprocess.STDOUT)
    print 'Command finished.'
except Exception,e:
    print 'Error: %s' % (str(e))
