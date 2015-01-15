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

def hasHTTP(plist):
    for i in plist:
        if i.haslayer('HTTP'):
            return True
    return False

httpSessions = []
paths = defaultdict(list)
hosts = defaultdict(list)
packets = rdpcap('test.pcap')
sessions = packets.sessions()

for plist in sessions.values():
    if hasHTTP(plist):
        httpSessions.append(plist)
        
for plist in httpSessions:
    for p in plist:
        if p.haslayer('HTTPRequest'):
            if p['HTTP'].Host not in hosts[p[IP].src]:
                hosts[p[IP].src].append(p['HTTP'].Host)
                
            if p['HTTP'].Path[len(p['HTTP'].Path)-20:] not in paths[p['HTTP'].Host]:
                paths[p['HTTP'].Host].append(p['HTTP'].Path[len(p['HTTP'].Path)-20:])
                    
            """if p.haslayer('HTTPRequest') and 'ookla' in p['HTTP'].Host:
                print p.show()"""
with open('test.dot','w') as f:
    f.write('digraph test_graph {\n')
    f.write('rankdir = "LR";\nranksep=".08 equally";\npoint1[label="", width=.01, height=.01, shape=circle];\n')
    for host in hosts.keys():
        f.write('"%s" -> point1;\n' % (host))
    for src,dstlst in hosts.iteritems():
        for dst in dstlst:
            f.write('"%s" -> "%s"\n' % ('point1',dst))
            for path in paths[dst]:
                f.write('"%s" -> "%s"\n' % (dst,path))
    f.write('}')
#print paths
#print '%s source addresse(s) with %s contacted host(s)' % (len(data),len(hosts))
print 'DOT file created successfully. Running GraphViz.'
try:
    cat = subprocess.Popen(['cat', 'test.dot'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    gen = subprocess.call(['dot', '-Tsvg', '-o', 'test.svg'], stdin=cat.stdout, stderr=subprocess.STDOUT)
    print 'Command finished.'
except Exception,e:
    print 'Error: %s' % (str(e))
