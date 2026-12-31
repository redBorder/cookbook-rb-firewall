default['firewalld']['user'] = 'firewall'

# 161/udp (snmpd) is not in the lists: it is only opened to the NMSs of
# node['redborder']['snmp']['allowed_sources']
default['firewall']['roles'] = {
  'manager' => {
    'home' => {
      'tcp_ports' => [
        80, 443, 514, 2056,
        2057, 2058, 2181, 2888, 3000,
        3001, 3002, 3003, 3888,
        4443, 5432, 7946, 7980, 7983, 7984, 7985, 8001,
        8047, 8080, 8081, 8082, 8083,
        8089, 8090, 8091, 8888, 9092,
        11211, 8478,
        # redborder-vortex read-only status (GET /v1/status) for the monitor of the webui
        8479,
        # redborder-monitor status (errors per sensor) for the monitor of the webui
        8480,
        # SeaweedFS (S3): S3 gateway, master, volume and filer (HTTP and gRPC)
        8333, 18333, 9333, 19333, 9340, 19340, 9350, 19350,
        26379, 26380, 11434, 9191,
        7777, 8099
      ],
      'udp_ports' => [123, 162, 514, 1812, 1813, 2055, 5353, 6343, 7946, 11211],
      'protocols' => %w(igmp 112),
      'rich_rules' => ['rule family="ipv4" source address="224.0.0.18" accept'],
    },
    'public' => {
      # 7777 (redborder-reputation) only in home: the mail gateways reach it through nginx (443)
      'tcp_ports' => [80, 443, 2056, 2057, 2058, 7779, 9191],
      'udp_ports' => [123, 162, 1812, 1813, 2055, 5353],
      'protocols' => ['112'],
      'rich_rules' => ['rule family="ipv4" source address="224.0.0.18" accept'],
    },
    'libvirt' => {
      'tcp_ports' => [2042],
    },
  },
  'proxy' => {
    'public' => {
      'tcp_ports' => [2056, 2057, 2058, 7779],
      'udp_ports' => [162, 1812, 1813, 2055],
    },
  },
  'ips' => {
    'public' => {
      'udp_ports' => [162],
    },
  },
  # Mail gateway: postfix receives the mail to filter (cookbook-rb-mailgateway)
  'gateway' => {
    'public' => {
      'tcp_ports' => [25],
    },
  },
}
