#!/usr/bin/env python3
"""
AT&T North America backbone from the Internet Topology Zoo, as a Mininet network.

Source: S. Knight, H. X. Nguyen, N. Falkner, R. Bowden, M. Roughan,
"The Internet Topology Zoo", IEEE JSAC 29(9), 2011, https://doi.org/10.1109/JSAC.2011.111002
Data file: AttMpls.graphml (topology-zoo.org; Network "ATT North America", 2007-2008,
Commercial, Backbone, Layer IP; provenance: AT&T "Domestic OC-768 Network" map).
25 PoPs, 56 links (the graphml has 57 edges; one is a duplicate).

Real speeds
  * Link delay = great-circle distance x ROUTE_FACTOR / speed of light in fibre
    (2/3 c, 200 km per ms).  Fibre does not run in straight lines: measured US backbone
    RTTs are about 1.4x the straight-line value (New York - Los Angeles: 58.9 ms measured
    by Hats Network, AS203314, Oct 2026, versus 41 ms straight line), so ROUTE_FACTOR =
    1.4.  `sudo python3 run_detection.py --topo att --suite check` pings every host and
    writes measured vs expected RTT to rtt_check.csv.
  * Real AT&T links are OC-768 (40 Gbit/s), which a laptop cannot emulate; backbone links
    are scaled to 1 Gbit/s.  Host access links are 100 Mbit/s and the web server's link
    is 10 Mbit/s, the same as in the campus topology.

Hosts keep the names and addresses of the campus topology (topology.py), so every
script (detection, mitigation, experiments) runs unchanged on either topology:
  srv, hpot          New York (NY54)        - data centre with the protected web server
  u1, u2, u3, ext1   San Francisco, Atlanta, Washington, Seattle   - legitimate users
  att1, att2, att3   Los Angeles, Chicago, Dallas                  - botnet

Run standalone:   sudo python3 topology_zoo.py
Plot (slides):    python3 topology_zoo.py --plot att_topology.png
"""
import math
import sys

CONTROLLER_IP = '127.0.0.1'
CONTROLLER_PORT = 6653
NAME = 'AT&T North America (Internet Topology Zoo)'

# PoP label (as in AttMpls.graphml) -> (city, latitude, longitude)
POPS = {
    'SNFN': ('San Francisco', 37.77, -122.42), 'SCRM': ('Sacramento', 38.58, -121.49),
    'PTLD': ('Portland', 45.52, -122.68),      'STTL': ('Seattle', 47.61, -122.33),
    'SLKC': ('Salt Lake City', 40.76, -111.89), 'LA03': ('Los Angeles', 34.05, -118.24),
    'SNDG': ('San Diego', 32.72, -117.16),     'PHNX': ('Phoenix', 33.45, -112.07),
    'DNVR': ('Denver', 39.74, -104.99),        'KSCY': ('Kansas City', 39.10, -94.58),
    'CHCG': ('Chicago', 41.88, -87.63),        'CLEV': ('Cleveland', 41.50, -81.69),
    'NY54': ('New York', 40.71, -74.01),       'CMBR': ('Cambridge', 42.37, -71.11),
    'PHLA': ('Philadelphia', 39.95, -75.17),   'WASH': ('Washington', 38.91, -77.04),
    'RLGH': ('Raleigh', 35.78, -78.64),        'ATLN': ('Atlanta', 33.75, -84.39),
    'NSVL': ('Nashville', 36.16, -86.78),      'STLS': ('St Louis', 38.63, -90.20),
    'DLLS': ('Dallas', 32.78, -96.80),         'SNAN': ('San Antonio', 29.42, -98.49),
    'HSTN': ('Houston', 29.76, -95.37),        'NWOR': ('New Orleans', 29.95, -90.07),
    'ORLD': ('Orlando', 28.54, -81.38),
}

# the 56 distinct links of AttMpls.graphml
LINKS = [
    ('ATLN', 'DLLS'), ('ATLN', 'NSVL'), ('ATLN', 'ORLD'), ('ATLN', 'RLGH'), ('ATLN', 'STLS'),
    ('ATLN', 'WASH'), ('CHCG', 'CLEV'), ('CHCG', 'DNVR'), ('CHCG', 'KSCY'), ('CHCG', 'NY54'),
    ('CHCG', 'PHLA'), ('CHCG', 'SLKC'), ('CHCG', 'SNFN'), ('CHCG', 'STLS'), ('CHCG', 'STTL'),
    ('CLEV', 'NSVL'), ('CLEV', 'PHLA'), ('CLEV', 'STLS'), ('CMBR', 'NY54'), ('CMBR', 'PHLA'),
    ('DLLS', 'DNVR'), ('DLLS', 'HSTN'), ('DLLS', 'KSCY'), ('DLLS', 'LA03'), ('DLLS', 'NSVL'),
    ('DLLS', 'NWOR'), ('DLLS', 'SNAN'), ('DLLS', 'SNFN'), ('DLLS', 'STLS'), ('DNVR', 'KSCY'),
    ('DNVR', 'SLKC'), ('DNVR', 'SNFN'), ('HSTN', 'NWOR'), ('HSTN', 'ORLD'), ('HSTN', 'SNAN'),
    ('KSCY', 'SNFN'), ('KSCY', 'STLS'), ('LA03', 'PHNX'), ('LA03', 'SLKC'), ('LA03', 'SNDG'),
    ('LA03', 'SNFN'), ('LA03', 'STLS'), ('NSVL', 'STLS'), ('NWOR', 'ORLD'), ('NY54', 'PHLA'),
    ('NY54', 'WASH'), ('PHLA', 'WASH'), ('PHNX', 'SNAN'), ('PHNX', 'SNDG'), ('PTLD', 'SNFN'),
    ('PTLD', 'STTL'), ('RLGH', 'WASH'), ('SCRM', 'SLKC'), ('SCRM', 'SNFN'), ('SLKC', 'SNFN'),
    ('SNFN', 'STTL'),
]

BACKBONE_MBPS = 1000          # OC-768 (40 Gbit/s) scaled down for emulation
FIBRE_KM_PER_MS = 200.0       # light in fibre: ~2/3 c = 200 km per ms
ROUTE_FACTOR = 1.4            # real fibre path / straight line (see docstring)

# measured backbone RTTs (ms) used to validate the delays: Hats Network looking glass,
# https://hatsnet.io/docs/network/latency (AS203314, Oct 2026, city-pair averages)
MEASURED_RTT_MS = {('NY54', 'LA03'): 58.9, ('NY54', 'STTL'): 58.7}
SERVER_QUEUE = 200

# Mininet switch name = PoP label in lower case; dpid = position in POPS + 1
SWITCHES = {pop.lower(): i + 1 for i, pop in enumerate(POPS)}
SERVER_SWITCH = 'ny54'

# host -> (ip, mac, switch, access bw Mbit/s, role)  (same names/IPs as topology.py)
HOSTS = {
    'u1':   ('10.0.0.11',  '00:00:00:00:00:11', 'snfn', 100, 'user, San Francisco'),
    'u2':   ('10.0.0.12',  '00:00:00:00:00:12', 'atln', 100, 'user, Atlanta'),
    'u3':   ('10.0.0.13',  '00:00:00:00:00:13', 'wash', 100, 'user, Washington'),
    'ext1': ('10.0.0.51',  '00:00:00:00:00:51', 'sttl', 100, 'user, Seattle'),
    'att1': ('10.0.0.61',  '00:00:00:00:00:61', 'la03', 100, 'bot, Los Angeles'),
    'att2': ('10.0.0.62',  '00:00:00:00:00:62', 'chcg', 100, 'bot, Chicago'),
    'att3': ('10.0.0.63',  '00:00:00:00:00:63', 'dlls', 100, 'bot, Dallas'),
    'srv':  ('10.0.0.100', '00:00:00:00:01:00', 'ny54', 10,  'web server (victim), New York'),
    'hpot': ('10.0.0.200', '00:00:00:00:02:00', 'ny54', 10,  'honeypot, New York'),
}


def distance_km(a, b):
    """Great-circle (haversine) distance between two PoPs."""
    _, la1, lo1 = POPS[a]
    _, la2, lo2 = POPS[b]
    p1, p2 = math.radians(la1), math.radians(la2)
    dp, dl = p2 - p1, math.radians(lo2 - lo1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * 6371.0 * math.asin(math.sqrt(h))


def link_delay_ms(a, b):
    return distance_km(a, b) * ROUTE_FACTOR / FIBRE_KM_PER_MS


def pop_rtt_ms(a, b):
    """Delay-shortest RTT between two PoPs over the backbone."""
    return 2 * _dijkstra(a)[b]


def _dijkstra(src):
    import heapq
    adj = {p: [] for p in POPS}
    for x, y in LINKS:
        d = link_delay_ms(x, y)
        adj[x].append((y, d))
        adj[y].append((x, d))
    dist = {src: 0.0}
    q = [(0.0, src)]
    while q:
        d, u = heapq.heappop(q)
        if d > dist.get(u, 1e9):
            continue
        for v, w in adj[u]:
            if d + w < dist.get(v, 1e9):
                dist[v] = d + w
                heapq.heappush(q, (d + w, v))
    return dist


def build_net():
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    net = Mininet(controller=None, switch=OVSSwitch, link=TCLink,
                  autoSetMacs=False, build=False)
    net.addController('onos', controller=RemoteController,
                      ip=CONTROLLER_IP, port=CONTROLLER_PORT)
    sw = {name: net.addSwitch(name, dpid='%016x' % dpid, protocols='OpenFlow13')
          for name, dpid in SWITCHES.items()}
    for name, (ip, mac, s, bw, _role) in HOSTS.items():
        h = net.addHost(name, ip=ip + '/24', mac=mac)
        opts = dict(bw=bw, delay='0.1ms')
        if name in ('srv', 'hpot'):
            opts['max_queue_size'] = SERVER_QUEUE
        net.addLink(h, sw[s], **opts)
    for a, b in LINKS:
        net.addLink(sw[a.lower()], sw[b.lower()], bw=BACKBONE_MBPS,
                    delay='%.2fms' % link_delay_ms(a, b))
    net.build()
    return net


def expected_rtt_ms():
    """Delay-shortest RTT from every host to the server (a lower bound: ONOS intents
    pick the path with the fewest hops, which can be a little slower)."""
    dist = _dijkstra(SERVER_SWITCH.upper())
    # one-way = backbone + two 0.1 ms access links
    return {h: 2 * (dist[s.upper()] + 0.2) for h, (_ip, _m, s, _b, _r) in HOSTS.items()
            if h != 'srv'}


LABEL_OFFSET = {'PHLA': (-8, 6, 'right'), 'SCRM': (6, 2, 'left'),
                'SNFN': (-8, -16, 'left'), 'SNDG': (-6, -14, 'right'),
                'PHNX': (6, 2, 'left'), 'HSTN': (4, -15, 'left'),
                'SNAN': (-6, -14, 'right'), 'CLEV': (4, -15, 'left'),
                'STLS': (6, -14, 'left'), 'NY54': (8, 2, 'left'),
                'WASH': (8, -6, 'left'), 'LA03': (-8, 6, 'right'),
                'KSCY': (-4, 7, 'right')}


def plot(path):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(12, 6.8))
    for a, b in LINKS:
        ax.plot([POPS[a][2], POPS[b][2]], [POPS[a][1], POPS[b][1]], '-', color='0.7',
                lw=1.2, zorder=1)
    role = {}
    for h, (_ip, _m, s, _b, r) in HOSTS.items():
        role.setdefault(s.upper(), []).append(h)
    colors = {'srv': '#7b3fa0', 'hpot': '#7b3fa0', 'att1': '#d1495b', 'att2': '#d1495b',
              'att3': '#d1495b'}
    for p, (city, la, lo) in POPS.items():
        hs = role.get(p, [])
        c = colors.get(hs[0], '#1f5fa8') if hs else '0.45'
        ax.scatter(lo, la, s=110 if hs else 45, color=c, zorder=3,
                   edgecolor='white', linewidth=1)
        dx, dy, ha = LABEL_OFFSET.get(p, (5, 5, 'left'))
        ax.annotate(city + (' (' + ', '.join(hs) + ')' if hs else ''), (lo, la),
                    xytext=(dx, dy), textcoords='offset points', ha=ha,
                    fontsize=13 if hs else 11, color=c if hs else '0.35', zorder=4)
    for lab, c in (('Web server + honeypot', '#7b3fa0'), ('Legitimate users', '#1f5fa8'),
                   ('Attackers (botnet)', '#d1495b'), ('Backbone PoP', '0.45')):
        ax.scatter([], [], color=c, s=80, label=lab)
    ax.legend(loc='upper center', bbox_to_anchor=(0.5, -0.02), ncol=4, frameon=False,
              fontsize=13)
    ax.set_title('AT&T North America backbone, Internet Topology Zoo '
                 '(25 PoPs, 56 links)', loc='left', fontsize=16)
    ax.set_axis_off()
    ax.set_aspect(1.25)
    fig.savefig(path, dpi=200, bbox_inches='tight')
    print('saved', path)


if __name__ == '__main__':
    if len(sys.argv) > 2 and sys.argv[1] == '--plot':
        plot(sys.argv[2])
    elif len(sys.argv) > 1 and sys.argv[1] == '--rtt':
        for h, r in sorted(expected_rtt_ms().items(), key=lambda kv: kv[1]):
            print('%-5s %-32s expected RTT to srv %6.1f ms' % (h, HOSTS[h][4], r))
    else:
        from mininet.cli import CLI
        from mininet.log import setLogLevel
        setLogLevel('info')
        net = build_net()
        net.start()
        print('\n*** %s: %d switches, %d links' % (NAME, len(SWITCHES), len(LINKS)))
        for h, r in sorted(expected_rtt_ms().items(), key=lambda kv: kv[1]):
            print('   %-5s %-32s expected RTT to srv %6.1f ms' % (h, HOSTS[h][4], r))
        CLI(net)
        net.stop()
