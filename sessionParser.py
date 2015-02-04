#!/usr/bin/python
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

packets = rdpcap('test.pcap')
sessions = packets.sessions()
streams = {}
httpSessions = []
for i in sessions:
    try:
        spl = str(i).split(' > ')
        resp = '%s %s > %s' % (i[0:3], spl[1], spl[0][4:])
        streams['%s' % (i.replace('>','<=>'))] = [sessions[i],sessions[resp]]
    except KeyError, e:
        print 'Can not find response: %s' % (str(e))
print streams['UDP 192.168.182.2:53 <=> 192.168.182.169:21748']
for plist in streams['UDP 192.168.182.2:53 <=> 192.168.182.169:21748']:
    print plist

print streams['UDP 192.168.182.169:21748 <=> 192.168.182.2:53']
for plist in streams['UDP 192.168.182.169:21748 <=> 192.168.182.2:53']:
    print plist

for plist in sessions.values():
    if hasHTTP(plist):
        httpSessions.append(plist)
"""     
for plist in httpSessions:
    for p in plist:
        if p.haslayer('HTTPRequest'):
            if p['HTTP'].Host not in hosts[p[IP].src]:
                hosts[p[IP].src].append(p['HTTP'].Host)
                
            if p['HTTP'].Path[len(p['HTTP'].Path)-20:] not in paths[p['HTTP'].Host]:
                paths[p['HTTP'].Host].append(p['HTTP'].Path[len(p['HTTP'].Path)-20:])

"""
