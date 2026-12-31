# Cookbook:: firewall
# Provider:: config

include Firewall::Helpers

action :manage_libvirt_zone do
  if is_manager?
    zone_action = new_resource.libvirt_zone_action

    case zone_action
    when :create
      Chef::Log.info('Configuring libvirt zone for virtualization services')

      has_virbr0 = system('ip link show virbr0 > /dev/null 2>&1')

      if has_virbr0
        execute 'add_virbr0_to_libvirt_zone' do
          command 'firewall-cmd --permanent --zone=libvirt --add-interface=virbr0'
          not_if 'firewall-cmd --permanent --zone=libvirt --query-interface=virbr0'
          notifies :run, 'execute[reload_after_libvirt_manage]', :immediately
        end

        Chef::Log.info('Interface virbr0 added to libvirt zone')
      else
        Chef::Log.warn('Interface virbr0 not found, cannot configure libvirt zone')
      end

      # Add port 2042 to the libvirt zone
      execute 'add_port_to_libvirt_zone' do
        command 'firewall-cmd --permanent --zone=libvirt --add-port=2042/tcp'
        not_if 'firewall-cmd --permanent --zone=libvirt --query-port=2042/tcp'
        notifies :run, 'execute[reload_after_libvirt_manage]', :immediately
      end

      Chef::Log.info('Port 2042/tcp configured in libvirt zone')

    when :delete
      Chef::Log.info('Cleaning up libvirt zone configuration')

      # Remove the virbr0 interface from the zone
      execute 'remove_virbr0_from_libvirt_zone' do
        command 'firewall-cmd --permanent --zone=libvirt --remove-interface=virbr0'
        only_if 'firewall-cmd --permanent --zone=libvirt --query-interface=virbr0'
        ignore_failure true
        notifies :run, 'execute[reload_after_libvirt_manage]', :immediately
      end

      # Remove port 2042 from the zone
      execute 'remove_port_from_libvirt_zone' do
        command 'firewall-cmd --permanent --zone=libvirt --remove-port=2042/tcp'
        only_if 'firewall-cmd --permanent --zone=libvirt --query-port=2042/tcp'
        ignore_failure true
        notifies :run, 'execute[reload_after_libvirt_manage]', :immediately
      end

      Chef::Log.info('Libvirt zone configuration has been cleaned up')
    end

    execute 'reload_after_libvirt_manage' do
      command 'firewall-cmd --reload'
      action :nothing
    end
  end
end

action :add do
  sync_ip = new_resource.sync_ip
  ip_addr = new_resource.ip_addr
  flow_sensors = new_resource.flow_sensors || []
  flow_sensor_in_proxy_nodes = new_resource.flow_sensor_in_proxy_nodes || []
  ip_address_ips_nodes = get_ip_of_manager_ips_nodes
  vault_sensor_in_proxy_nodes = new_resource.vault_sensor_in_proxy_nodes || []
  all_managed_rich_rules = Hash.new { |hash, key| hash[key] = [] }
  needs_libvirt = new_resource.needs_libvirt_zone
  manager_services = new_resource.manager_services || {}
  proxy_services = new_resource.proxy_services || {}

  dnf_package 'firewalld' do
    action :upgrade
  end

  service 'firewalld' do
    service_name 'firewalld'
    supports status: true, reload: true, restart: true, start: true, enable: true
    action [:enable, :start]
  end

  template '/etc/firewalld.conf' do
    source 'firewalld.conf.erb'
    cookbook 'rb-firewall'
    notifies :restart, 'service[firewalld]', :delayed
  end

  # Add sync interface and subnet to home zone
  if is_manager?
    sync_interface = interface_for_ip(sync_ip)
    sync_subnet = ip_to_subnet(sync_ip)

    firewall_rule 'Add sync interface to home' do
      interface sync_interface
      zone 'home'
      action :create
      permanent true
      not_if "firewall-cmd --zone=home --query-interface=#{sync_interface}"
      notifies :reload, 'service[firewalld]', :delayed
    end

    firewall_rule 'Add sync subnet to home' do
      sources sync_subnet
      zone 'home'
      action :create
      permanent true
      not_if "firewall-cmd --zone=home --query-source=#{sync_subnet}"
      notifies :reload, 'service[firewalld]', :delayed
    end
  end

  manager_zones = needs_libvirt ? %w(home public libvirt) : %w(home public)

  roles = {
    'manager' => manager_zones,
    'proxy' => %w(public),
    'ips' => %w(public),
    'gateway' => %w(public),
  }
  roles.each do |role, zones|
    next unless send("is_#{role}?")
    zones.each do |zone|
      # Check if the zone exists
      unless zone_exists?(zone)
        Chef::Log.warn("Zone '#{zone}' does not exist, skipping configuration")
        next
      end
      zone_rules = node['firewall']['roles'][role][zone].to_hash
      next if zone_rules.nil?

      # vsftpd (cookbook-vsftpd, config-snapshot backup/rollback
      # feature) only needs tcp 21 + the passive range reachable while the
      # service is actually enabled -- keep it out of the static attribute
      # table so it stays closed (and gets closed again if toggled off,
      # via the removal pass below) on managers that don't use it.
      # Opened in both home and public: network devices push their config
      # over whichever zone they actually reach this manager on -- home
      # alone isn't enough, since devices are typically only routable via
      # public (confirmed live: device's FTP push never reached vsftpd at
      # all when only home had the port open).
      # Same on a proxy (public only), for devices only that proxy reaches.
      ftp_enabled = (role == 'manager' && %w(home public).include?(zone) && manager_services['ftp']) ||
                    (role == 'proxy' && zone == 'public' && proxy_services['ftp'])
      if ftp_enabled
        zone_rules = zone_rules.dup
        zone_rules['tcp_ports'] = Array(zone_rules['tcp_ports']) | ([21] + (21000..21010).to_a)
      end

      # Consul is no longer used (the cluster names are in /etc/hosts), but during
      # the migration it keeps running in this manager until every manager has
      # migrated (cookbook rb-manager, recipe configure_hosts): keep its ports
      # open until then, they are closed in the run after its removal
      if role == 'manager' && zone == 'home' && ::File.exist?('/usr/lib/systemd/system/consul.service')
        zone_rules = zone_rules.dup
        zone_rules['tcp_ports'] = Array(zone_rules['tcp_ports']) | [53, 8300, 8301, 8302, 8500]
        zone_rules['udp_ports'] = Array(zone_rules['udp_ports']) | [53, 8301, 8302]
      end

      # Ports of optional manager services: in the zone list only while the service is
      # enabled, so the removal pass below closes them when it is not. Deleting them
      # apart in every run (and adding 8010 back after the removal pass had closed
      # it) reloaded firewalld in every chef run
      if role == 'manager'
        optional_ports = {
          'redborder-hub'  => { 'home' => [8010] },
          'grr-fleetspeak' => { 'home' => [8443], 'public' => [8443] },
          'grr-adminui'    => { 'home' => [8002], 'public' => [8002] },
          'grr-frontend'   => { 'home' => [8084] },
        }
        optional_ports.each do |service_name, ports_by_zone|
          next unless manager_services[service_name] && ports_by_zone[zone]

          zone_rules = zone_rules.dup
          zone_rules['tcp_ports'] = Array(zone_rules['tcp_ports']) | ports_by_zone[zone]
        end
      end

      all_managed_rich_rules[zone].concat(zone_rules['rich_rules'] || [])

      existing_tcp_ports, existing_udp_ports = get_existing_ports_in_zone(zone)
      existing_protocols = get_existing_protocols_in_zone(zone)

      Array(zone_rules['tcp_ports']).each do |port|
        apply_rule(:port, { port: port, action: :create }, zone, 'tcp') unless existing_tcp_ports.include?(port.to_s)
      end
      Array(zone_rules['udp_ports']).each do |port|
        apply_rule(:port, { port: port, action: :create }, zone, 'udp') unless existing_udp_ports.include?(port.to_s)
      end
      Array(zone_rules['protocols']).each do |protocol|
        unless existing_protocols.include?(protocol)
          apply_rule(:protocol, { protocol: protocol, action: :create }, zone)
        end
      end

      # Remove firewall ports and protocols that aren't in the attributes/default.rb zone rules
      allowed_tcp = (zone_rules['tcp_ports'] || []).map(&:to_s)
      Array(existing_tcp_ports).each do |port|
        apply_rule(:port, { port: port.to_i, action: :delete }, zone, 'tcp') unless allowed_tcp.include?(port)
      end
      allowed_udp = (zone_rules['udp_ports'] || []).map(&:to_s)
      Array(existing_udp_ports).each do |port|
        apply_rule(:port, { port: port.to_i, action: :delete }, zone, 'udp') unless allowed_udp.include?(port)
      end
      allowed_protocols = zone_rules['protocols'] || []
      Array(existing_protocols).each do |protocol|
        apply_rule(:protocol, { protocol: protocol, action: :delete }, zone) unless allowed_protocols.include?(protocol)
      end
    end
  end

  if is_manager? && sync_ip != ip_addr
    port = 9092 # Kafka
    allowed_addresses = ip_address_ips_nodes.empty? ? [] : ip_address_ips_nodes.map { |ips| ips[:ipaddress] }
    allowed_addresses.each do |ip|
      all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"tcp\" accept"
    end
  end

  # Vault
  if is_proxy?
    port = 514
    allowed_addresses = get_ips_allowed_for_syslog_in_proxy(vault_sensor_in_proxy_nodes)
    allowed_addresses.each do |ip|
      all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"tcp\" accept"
      all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"udp\" accept"
    end
  elsif !is_ips? && !is_gateway?
    port = 514
    proxy_vault_ips = get_vault_ips_in_proxies(vault_sensor_in_proxy_nodes)
    query = 'role:manager OR role:vault-sensor'
    allowed_nodes = search(:node, query).reject { |n| n['ipaddress'] == ip_addr }.sort_by(&:name)
    allowed_addresses = allowed_nodes.reject { |n| proxy_vault_ips.include?(n['ipaddress']) }.map { |n| n['ipaddress'] }
    allowed_addresses.each do |ip|
      all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"tcp\" accept"
      if is_manager?
        all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"udp\" accept"
      end
    end
  end

  # sFlow
  if is_manager?
    port = 6343
    allowed_addresses = get_ips_allowed_for_sflow(flow_sensors, flow_sensor_in_proxy_nodes, ip_addr)
    allowed_addresses.each do |ip|
      all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"udp\" accept"
    end
  end
  if is_proxy?
    port = 6343
    allowed_addresses = get_ips_allowed_for_sflow_in_proxy(flow_sensor_in_proxy_nodes)
    allowed_addresses.each do |ip|
      all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{port}\" protocol=\"udp\" accept"
    end
  end

  # redborder-netflow2kafka, redborder-sflow2kafka and redborder-syslog2kafka /health, checked by keepalived on every manager
  if is_manager?
    get_ips_of_other_managers.each do |ip|
      [7983, 7984, 7985].each do |health_port|
        all_managed_rich_rules['public'] << "rule family=\"ipv4\" source address=\"#{ip}\" port port=\"#{health_port}\" protocol=\"tcp\" accept"
      end
    end
  end

  # snmpd, only for the external NMSs. On managers also in home: it gets all the traffic
  # when the sync network is the management one
  if is_manager? || is_proxy? || is_ips?
    snmp_rules = snmp_allowed_sources.map do |family, source|
      "rule family=\"#{family}\" source address=\"#{source}\" port port=\"161\" protocol=\"udp\" accept"
    end
    (is_manager? ? %w(home public) : %w(public)).each do |zone|
      all_managed_rich_rules[zone].concat(snmp_rules)
    end
  end

  all_managed_rich_rules.each do |zone, final_rules|
    # Check if the zone exists
    unless zone_exists?(zone)
      Chef::Log.warn("Zone '#{zone}' does not exist, skipping configuration")
      next
    end
    final_rich_rules_list = final_rules.uniq
    existing_perm_rules = get_existing_rules_in_zone(zone)

    (final_rich_rules_list - existing_perm_rules).each do |rule|
      apply_rule(:rich_rule, { rule: rule, action: :create }, zone)
    end
    (existing_perm_rules - final_rich_rules_list).each do |rule|
      apply_rule(:rich_rule, { rule: rule, action: :delete }, zone)
    end
  end

  if is_manager?
    white_networks = Array(node.dig('redborder', 'white_networks')).map { |h| h['network'].to_s }
    black_networks = Array(node.dig('redborder', 'black_networks')).map { |h| h['network'].to_s }
    existing_white_networks = get_existing_sources('trusted')
    existing_black_networks = get_existing_sources('block')

    (white_networks - existing_white_networks).each do |network|
      apply_rule(:network, { network: network, action: :create }, 'trusted')
    end
    (existing_white_networks - white_networks).each do |network|
      apply_rule(:network, { network: network, action: :delete }, 'trusted')
    end
    (black_networks - existing_black_networks).each do |network|
      apply_rule(:network, { network: network, action: :create }, 'block')
    end
    (existing_black_networks - black_networks).each do |network|
      apply_rule(:network, { network: network, action: :delete }, 'block')
    end
  end

  # The serf RPC (127.0.0.1:7373) has no auth, and its queries certificate-admin and
  # databag-secret return the chef admin key and the data bag secret: only root may connect
  # to it. The zones do not filter lo and a rich rule can not match the user, so it is a
  # direct rule (permanent, and runtime so that it applies without a reload)
  if is_manager?
    serf_rpc_rule = 'ipv4 filter OUTPUT 0 -o lo -p tcp -d 127.0.0.1 --dport 7373 -m owner ! --uid-owner 0 -j REJECT --reject-with tcp-reset'
    { 'serf_rpc_root_only_permanent' => '--permanent ', 'serf_rpc_root_only' => '' }.each do |name, permanent|
      execute name do
        command "firewall-cmd #{permanent}--direct --add-rule #{serf_rpc_rule}"
        not_if "firewall-cmd #{permanent}--direct --query-rule #{serf_rpc_rule}"
      end
    end
  end

  execute 'reload_firewalld' do
    command 'firewall-cmd --reload'
    # firewalld lists the runtime and the permanent rich rules in different orders:
    # compared as text they always differed and firewalld was reloaded in every run
    only_if do
      runtime_rules = `firewall-cmd --zone=public --list-rich-rules`.split("\n").sort
      permanent_rules = `firewall-cmd --permanent --zone=public --list-rich-rules`.split("\n").sort
      runtime_rules != permanent_rules
    end
    action :run
  end

  Chef::Log.info('Firewall configuration has been applied.')
end

action :remove do
  service 'firewalld' do
    action [:disable, :stop]
  end

  Chef::Log.info('Firewall configuration has been removed.')
end

action :cleanup_virtual_ip_rules do
  if is_manager?
    previous_nginx_vip = new_resource.previous_nginx_vip
    current_nginx_vip = new_resource.current_nginx_vip
    manager_services = new_resource.manager_services || {}

    if previous_nginx_vip && (previous_nginx_vip != current_nginx_vip || !manager_services['keepalived'] || !manager_services['nginx'])
      execute 'remove_old_webui_iptables_rule' do
        command "iptables -t nat -D PREROUTING -d #{previous_nginx_vip} -j REDIRECT"
        only_if "iptables -t nat -C PREROUTING -d #{previous_nginx_vip} -j REDIRECT"
        ignore_failure true
      end
    end
  end
end
