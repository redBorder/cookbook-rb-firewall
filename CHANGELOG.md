cookbook-rb-firewall CHANGELOG
===============

## 4.3.3

  - Miguel Negrón
    - [6d7613d] Merge pull request #105 from redBorder/improvement/#28026_cookbook_sbom_deps
  - manegron
    - [7906f6a] Add the cookbook dependencies and the installed packages to the SBOM

## 4.3.2

  - Miguel Negrón
    - [deaa532] Merge pull request #104 from redBorder/improvement/#28023_actions_node24
  - manegron
    - [74d7996] Update the pinned actions to their Node 24 versions

## 4.3.1

  - Miguel Negrón
    - [3446eb2] Merge pull request #100 from redBorder/improvement/#27985_pin_ci_tools
  - manegron
    - [7934ec5] Pin the CI tools and restrict the workflow token

## 4.3.0

  - Miguel Negrón
    - [3c725bc] Merge pull request #99 from redBorder/improvement/#27940_monitor_status_tcp
  - manegron
    - [1ad774c] Open the status port of redborder-monitor in the home zone

## 4.2.4

  - Miguel Negrón
    - [ecd0c89] Merge pull request #98 from redBorder/bugfix/#27904_idempotent_firewall_rules
  - manegron
    - [ecd0c89] Change the firewall rules only when they differ from the current ones

## 4.2.3

  - Miguel Negrón
    - [617cc82] Merge pull request #97 from redBorder/bugfix/#27893_close_rb_reputation_public
  - manegron
    - [617cc82] Do not open 7777 (redborder-reputation) in the public zone of the managers

## 4.2.2

  - Miguel Negrón
    - [0ad4048] Merge pull request #96 from redBorder/improvement/#27844_vortex_status_http
  - manegron
    - [0ad4048] Open the status port of vortex (8479) between the managers

## 4.2.1

  - Miguel Negrón
    - [303b8ad] Merge pull request #95 from redBorder/feature/sbom
  - manegron
    - [303b8ad] Generate the SBOM and the vulnerability report of each release

## 4.2.0

  - Miguel Negrón
    - [1cbc147] Merge pull request #94 from redBorder/feature/gateway_smtp_port
  - manegron
    - [1cbc147] Merge pull request #94 from redBorder/feature/gateway_smtp_port
    - [87b318d] Open the SMTP port in the mail gateways

## 4.1.1

  - Miguel Negrón
    - [f066e99] Merge pull request #93 from redBorder/bugfix/serf_rpc_root_only
  - manegron
    - [f066e99] Merge pull request #93 from redBorder/bugfix/serf_rpc_root_only
    - [520b99e] Allow only root to connect to the serf RPC

## 4.1.0

  - Juan Soto
    - [964ee83] Open the redborder-syslog2kafka health port between managers

## 4.0.0

  - Miguel Negrón
    - [374aaa0] Merge pull request #88 from redBorder/improvement/#27292_remove_consul
  - manegron
    - [374aaa0] Merge pull request #88 from redBorder/improvement/#27292_remove_consul
    - [a98061c] Remove consul dependencies

## 3.0.0

  - Miguel Negrón
    - [2d46957] Merge pull request #87 from redBorder/improvement/#27293_minio_to_seaweed
  - manegron
    - [2d46957] Merge pull request #87 from redBorder/improvement/#27293_minio_to_seaweed
    - [b0a4144] Swap minio by seaweed

## 2.2.0

  - Miguel Negrón
    - [4aca2a7] Merge pull request #79 from redBorder/feature/#26715_make_backup_policy_compatible_with_proxies
  - manegron
    - [4aca2a7] Merge pull request #79 from redBorder/feature/#26715_make_backup_policy_compatible_with_proxies
    - [bff71c9] resources/
    - [55d83bc] Merge branch 'development' into feature/#26715_make_backup_policy_compatible_with_proxies
  - Juan Soto
    - [9b02595] Open FTP ports in a proxy's public zone when its ftp service is enabled

## 2.1.0

  - manegron
    - [8d6e961] Only open 8010 in zone home
  - vimesa
    - [d4e8869] Release 2.0.1
  - flopez-redborder
    - [7cf322e] Bugfix/#27215 add 8443 to home zone (#85)

## 2.0.1

  - flopez-redborder
    - [7cf322e] Bugfix/#27215 add 8443 to home zone (#85)

## 2.0.0

  - Miguel Negrón
    - [c8d7d61] Merge pull request #80 from redBorder/Improvement/#27136_replace_services_with_x2kafka
  - flopez-redborder
    - [e507eb1] Fix typo in RPM build command
  - manegron
    - [c8d7d61] Merge pull request #80 from redBorder/Improvement/#27136_replace_services_with_x2kafka
    - [6075e2a] Rename netflow2kafka and sflow2kafka
  - Juan Soto
    - [570aac3] Open the health ports to every address of the other managers
    - [9fd48f9] Open the f2k and sfacctd health ports between managers

## 1.0.2

  - Vimesa
    - [4b1ce31] Add the FleetSpeak port to the public zone (#81)

## 1.0.1

  - manegron
    - [f4439a9] Upload cookbook only if opscode-erchef is active

## 1.0.0

  - Miguel Negrón
    - [88dcafc] Merge pull request #75 from redBorder/feature/#26031_implement_snapshot_configuration_rollback
  - Juan Soto
    - [861b702] Also open the FTP port range in the public zone
    - [3c204e9] Reapply "Fix %install chmod stripping directory execute bits"
    - [0bb0a72] Merge remote updates into feature branch
    - [098a18d] Update comment referencing cookbook-rb-backup-transfer (renamed to cookbook-vsftpd)
    - [d294787] Revert "Fix %install chmod stripping directory execute bits"
    - [6c36a47] Revert "Ignore Gemfile.lock"
    - [a9fe516] Gate FTP firewall ports on manager_services['ftp'] inside the provider
    - [cc54f5f] Revert "Build source tarball via tar instead of git archive"
    - [e58ccc3] Merge development into feature/#26031_implement_snapshot_configuration_rollback
    - [770f1f9] Move FTP/TFTP ports out of the static firewall port table
    - [29de08a] Fix %install chmod stripping directory execute bits
    - [829cd92] Merge branch 'development' of github.com:redBorder/cookbook-rb-firewall into feature/#26031_implement_snapshot_configuration_rollback
    - [398e4f4] Open FTP/TFTP ports for config-snapshot backup transfer
    - [ab5b226] Build source tarball via tar instead of git archive
    - [4d35ab6] Ignore Gemfile.lock
  - manegron
    - [88dcafc] Merge pull request #75 from redBorder/feature/#26031_implement_snapshot_configuration_rollback
    - [160491f] Merge branch 'master' into feature/#26031_implement_snapshot_configuration_rollback

## 0.14.0

  - Vimesa
    - [4561161] Feature/#26201 integrate grr (#76)

## 0.13.0

  - vimesa
    - [f8ce0a0] Add redborder-hub port

## 0.12.2

  - Pablo Pérez
    - [758a87e] Open 8047 for drill in home tcp (#67)

## 0.12.1

  - aguzman
    - [9607057] resolve bugs and fixed drag proxy issue
    - [3d178c9] Fix port 514 not open after vault sensor dragged to organization

## 0.12.0

  - Pablo Torres
    - [e710234] Feature #22343: Add default ports for cape services

## 0.11.3

  - Miguel Negrón
    - [6fa78e1] Merge pull request #66 from redBorder/bugfix/#24064_check_if_manager_node_has_an_ip_before_adding_firewall_rule
  - Rafael Gomez
    - [9f62662] Registering the port 8478 (CEP) in zone home

## 0.11.2

  - nilsver
    - [ccb2058] handle map call on nil object

## 0.11.1

  - nilsver
    - [a35e322] add black/white networks in appropriate zone
    - [ecce369] add reload
    - [9d6cb6f] add black white networks to rich rules

## 0.11.0

  - Rafael Gomez
    - [21f1257] Open web airflow in zone public
  - vimesa
    - [50cd642] Modify airflow port
    - [7fe6568] Add airflow port

## 0.10.2

  - nilsver
    - [9d4c562] fix typo

## 0.10.1

  - manegron
    - [b05fcfe] Adjust condition for iptables redirect

## 0.10.0

  - manegron
    - [25c32b0] Open 7777 (rb-reputation)

## 0.9.2

  - nilsver
    - [7bcea41] Merge pull request #50 from redBorder/Bugfix/#20693_3_light_alternative
    - [d150cb5] fix from other task iptables

## 0.9.1

  - Juan Soto
    - [b0e7bad] Enhance firewall rule management for vault sensors by adding UDP support and improving address filtering logic

## 0.9.0

  - nilsver
    - [e55b61b] manage iptables rules in action

## 0.8.2

  - Rafael Gomez
    - [b733d92] Remove mongodb port

## 0.8.1

  - Pablo Pérez
    - [15e727c] Update default.rb

## 0.8.0

  - Rafael Gomez
    - [bf541ad] Remove redborder-llm 50505 port service

## 0.7.0

  - Rafael Gomez
    - [ccf8ce6] Open aerospike ports

## 0.6.1

  - manegron
    - [5a3d750] Merge pull request #34 from redBorder/feature/#20809_mcp
    - [43806dd] Open redborder-agents port

## 0.6.0

  - Rafael Gomez
    - [f9451c0] Open TCP port for redis sentinel (26380) in zone home.
    - [ff71e25] Open TCP port for redis in zone home

## 0.5.0

  - nilsver
    - [abc2d44] remove mongo port

## 0.4.5

  - Rafael Gomez
    - [60210b2] Add firewall rules for keepalived in home zone

## 0.4.4

  - nilsver
    - [fca9ba5] remove flush cache

## 0.4.3

  - Juan Soto
    - [45109cc] Apply firewall rule for sFlow port 6343 to IPs from dstAddress match or nodes with flow-sensor role
    - [f382ba1] Add unified method to allow sFlow traffic based on dstAddress match or flow-sensor role

## 0.4.2

  - Pablo Pérez
    - [d1e0860] Only open 514 port in manager if the vault sensor is in the manager and not in proxy or similar
    - [d486bfe] manage open 514 in proxies using udp
    - [0bc7411] Refactor get_ips_allowed_for_syslog_in_proxy to get the info from node data
    - [9b3cb07] Added properties
    - [c374469] Fix to get the proxy info from the node
    - [aba8e32] Add rules only for the vault sensors in the proxy
    - [80300da] added get_ips_allowed_for_syslog_in_proxy method
    - [fe8a161] Dont open syslog por in proxy - public
    - [35e2253] Don't create rules in home zone bc is open
    - [8c0530d] dont open the port 514 to public to all traffic. Should be only with sensors

## 0.4.1

  - ljblancoredborder
    - [9335889] close port 8084

## 0.4.0

  - Miguel Alvarez
    - [3191f85] Add new druid ports

## 0.3.0

  - Daniel Castro
    - [40c5e47] Open port for CEP on public zone

## 0.2.2

  - jnavarrorb
    - [4e88a8a] Add license
    - [2d9184d] Add more validations
    - [5917a2e] Add valid_ip method
    - [b1d1ab9] Add an IPv4 validation method

## 0.2.1

  - Daniel Castro
    - [534b339] Only open 514/udp for manager

## 0.2.0

  - David Vanhoucke
    - [9fa9cda] open port 9092 for intrusion-sensor

## 0.1.3

  - Miguel Alvarez
    - [1d522d5] Add port 80 to firewall (public zone)

## 0.1.2

  - Pablo Pérez
    - [d7ab30b] delete random file
    - [39f0883] deleted unnecesary notifies
    - [f6ae60e] Check if needs to reload or not

## 0.1.1

  - manegron
    - [3aa377e] Merge pull request #4 from redBorder/avoid_reloading_all_time
    - [a0b70bc] Avoid reloading all time

## 0.1.0

  - manegron
    - [530f692] Merge pull request #2 from redBorder/fix_missing_ports
    - [18d94f5] Add missing ports

## 0.0.2

  - Luis Blanco
    - [edc37b1] open rsyslog port
    - [6d82494] remove execution permission. Cookbooks generally don't need it
    - [bb31d1b] fix wrong pkg name
    - [8d29494] cookbook build instructions
  - nilsver
    - [b857350] fix helper file and refactor
    - [7792e08] add workflow

## 0.0.1
- Nils Verschaeve
    - Initial release of firewall cookbook
