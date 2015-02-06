import nids
import zlib, sys

end_states = (nids.NIDS_CLOSE, nids.NIDS_TIMEOUT, nids.NIDS_RESET)
def handle_tcp_stream(tcp):
    if tcp.nids_state == nids.NIDS_JUST_EST:
        ((src, sport), (dst, dport)) = tcp.addr
        tcp.client.collect = 1
        tcp.server.collect = 1

    elif tcp.nids_state == nids.NIDS_DATA:
        tcp.discard(0)

    elif tcp.nids_state in end_states:
        ((src, sport), (dst, dport)) = tcp.addr
        if dport in (80,8000,8080):
            print "[+] %s:%s - %s:%s (Bytes out: %dB | Bytes in: %dB)" % (src, sport, dst, dport,
                    len(tcp.server.data[:tcp.server.count]),
                    len(tcp.client.data[:tcp.client.count]))
            
            if "HTTP/" in tcp.client.data:
                srvdata = tcp.server.data.split('\r\n\r\n')
                clidata = tcp.client.data.split('\r\n\r\n')
                """
                print srvdata[0] # Header
                print
                print clidata[0] # Header
                print
                """
                """
                if 'Content-Encoding: gzip' in clidata[0]:
                    try:
                        print 'Detected gzip, trying to decompress'
                        print zlib.decompress(clidata[1], 16+zlib.MAX_WBITS)
                        print 'DONE'
                    except Exception,e:
                        print 'Error decompressing: %s' % (str(e))
                        print clidata[1]
                """
                for line in clidata[0].split('\r\n'):
                    if 'Content-Type:' in line:
                        print clidata[1]
                        

def extract(pcap_file):
    nids.param("scan_num_hosts", 0)          # disable portscan detection
    nids.chksum_ctl([('0.0.0.0/0', False)])  # disable checksumming

    nids.param("filename", pcap_file)
    nids.init()
    nids.register_tcp(handle_tcp_stream)

    try:
        nids.run()
    except Exception, e:
        print "Exception ", pcap_file + " ", e


def main():
    extract("2015-01-21-Angler-EK-traffic.pcap")

if __name__ == "__main__":
    main()
