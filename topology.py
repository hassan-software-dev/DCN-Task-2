#!/usr/bin/env python3
"""
Enterprise campus network for the intent-based DDoS project.

Design follows the Cisco hierarchical (three-tier) campus model:
  - Core layer:          c1, c2      (redundant pair, fully meshed)
  - Distribution layer:  d1, d2      (each dual-homed to both cores)
  - Access layer:        a1, a2      (each dual-homed to both distribution switches)
  - Server block / DC:   sv1         (dual-homed to the core) -> web server + honeypot
  - Internet edge:       e1          (dual-homed to the core) -> external users / botnet

Every switch is an Open vSwitch speaking OpenFlow 1.3 to ONOS (127.0.0.1:6653).
The server access link is the bottleneck (10 Mbit/s) so a flood visibly hurts users.

Run standalone:   sudo python3 topology.py
Import:           from topology import build_net, HOSTS
"""
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.link import TCLink
from mininet.cli import CLI
from mininet.log import setLogLevel

CONTROLLER_IP = '127.0.0.1'
CONTROLLER_PORT = 6653

# switch name -> datapath id (ONOS shows them as of:000000000000000X)
SWITCHES = {
    'c1': 1, 'c2': 2,          # core
    'd1': 3, 'd2': 4,          # distribution
    'a1': 5, 'a2': 6,          # access
    'sv1': 7,                  # server block
    'e1': 8,                   # internet edge
}

# host name -> (ip, mac, switch, link bandwidth in Mbit/s, role)
HOSTS = {
    'u1':   ('10.0.0.11',  '00:00:00:00:00:11', 'a1',  100, 'campus user'),
    'u2':   ('10.0.0.12',  '00:00:00:00:00:12', 'a1',  100, 'campus user'),
    'u3':   ('10.0.0.13',  '00:00:00:00:00:13', 'a2',  100, 'campus user'),
    'att3': ('10.0.0.63',  '00:00:00:00:00:63', 'a2',  100, 'attacker (compromised insider)'),
    'srv':  ('10.0.0.100', '00:00:00:00:01:00', 'sv1', 10,  'web server (victim)'),
    'hpot': ('10.0.0.200', '00:00:00:00:02:00', 'sv1', 10,  'honeypot'),
    'ext1': ('10.0.0.51',  '00:00:00:00:00:51', 'e1',  100, 'external legitimate user'),
    'att1': ('10.0.0.61',  '00:00:00:00:00:61', 'e1',  100, 'attacker (internet bot)'),
    'att2': ('10.0.0.62',  '00:00:00:00:00:62', 'e1',  100, 'attacker (internet bot)'),
}

# switch-to-switch links (bandwidth in Mbit/s)
TRUNKS = [
    ('c1', 'c2', 100),                                        # core interconnect
    ('c1', 'd1', 100), ('c1', 'd2', 100),                     # core <-> distribution
    ('c2', 'd1', 100), ('c2', 'd2', 100),
    ('d1', 'a1', 100), ('d2', 'a1', 100),                     # distribution <-> access
    ('d1', 'a2', 100), ('d2', 'a2', 100),
    ('c1', 'sv1', 100), ('c2', 'sv1', 100),                   # server block
    ('c1', 'e1', 100), ('c2', 'e1', 100),                     # internet edge
]

SERVER_QUEUE = 200   # packets of buffer on the server link (bounded queue)


def build_net():
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                  autoSetMacs=False, build=False)
    net.addController('onos', controller=RemoteController,
                      ip=CONTROLLER_IP, port=CONTROLLER_PORT)

    sw = {}
    for name, dpid in SWITCHES.items():
        sw[name] = net.addSwitch(name, dpid='%016x' % dpid,
                                 protocols='OpenFlow13')

    for name, (ip, mac, s, bw, _role) in HOSTS.items():
        h = net.addHost(name, ip=ip + '/24', mac=mac)
        opts = dict(bw=bw)
        if name == 'srv':
            opts['max_queue_size'] = SERVER_QUEUE
        net.addLink(h, sw[s], **opts)

    for a, b, bw in TRUNKS:
        net.addLink(sw[a], sw[b], bw=bw)

    net.build()
    return net


if __name__ == '__main__':
    setLogLevel('info')
    net = build_net()
    net.start()
    print('\n*** Hosts:')
    for n, (ip, mac, s, bw, role) in HOSTS.items():
        print('   %-5s %-11s %s on %-3s %3d Mbit/s  %s' % (n, ip, mac, s, bw, role))
    print('\nTip: ONOS learns hosts from ARP. With the intent app running, '
          'run "pingall" twice.\n')
    CLI(net)
    net.stop()
