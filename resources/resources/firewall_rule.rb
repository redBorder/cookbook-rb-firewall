require 'shellwords'

resource_name :firewall_rule
provides :firewall_rule

unified_mode true

property :port, kind_of: [Integer, Array, Range], required: false
property :protocol, kind_of: [String, Symbol], default: :tcp
property :zone, kind_of: String, default: 'public'
property :protocols, kind_of: String, required: false
property :rules, kind_of: [String, Array], required: false
property :interface, kind_of: String, required: false
property :sources, kind_of: String, required: false
property :permanent, kind_of: [TrueClass, FalseClass], default: true

action :create do
  apply_firewall_items('add')
end

action :delete do
  apply_firewall_items('remove')
end

action_class do
  include Firewall::Helpers

  # Each item is queried first and changed only when needed: a rule that converges
  # without changing anything notifies a reload of firewalld, and a reload removes
  # the runtime rules of other services (FlushAllOnReload=yes)
  def apply_firewall_items(verb)
    unless shell_out('firewall-cmd --state').stdout =~ /^running$/
      Chef::Log.warn('firewalld is not running. Firewall rule will not be applied.')
      return
    end
    unless zone_exists?(new_resource.zone)
      Chef::Log.warn("Zone '#{new_resource.zone}' does not exist. Skipping firewall rule.")
      return
    end

    items = []
    Array(new_resource.port).each { |port| items << ['port', "#{port}/#{new_resource.protocol}"] } if new_resource.port
    Array(new_resource.protocols).each { |prot| items << ['protocol', prot] } if new_resource.protocols
    Array(new_resource.rules).each { |rule| items << ['rich-rule', rule] } if new_resource.rules
    Array(new_resource.interface).each { |inf| items << ['interface', inf] } if new_resource.interface
    Array(new_resource.sources).each { |src| items << ['source', src] } if new_resource.sources

    base = "firewall-cmd --zone=#{new_resource.zone}"
    base += ' --permanent' if new_resource.permanent
    items.each do |kind, value|
      arg = "--#{kind}=#{Shellwords.escape(value)}"
      present = shell_out("#{base} --query-#{kind}=#{Shellwords.escape(value)}").exitstatus.zero?
      next if present == (verb == 'add')

      command = "#{base} --#{verb}-#{arg.delete_prefix('--')}"
      converge_by("execute #{command}") { shell_out!(command) }
    end
  end
end
