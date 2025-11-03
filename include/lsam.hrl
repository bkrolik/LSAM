%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright 2018-2020
%%% @author Portfolio Project - Commercial SD-WAN Implementation
%%%
%%% This code is provided for portfolio and demonstration purposes only.
%%% Originally developed as part of a commercial SD-WAN solution.
%%% All rights reserved.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc Configuration Constants and Type Definitions
%%%
%%% This header file defines constants, macros, and type definitions used
%%% throughout the LSAM application. Includes:
%%%
%%% - JSON configuration keys for interface and firewall settings
%%% - iptables pattern definitions for template processing
%%% - File paths and networking constants
%%% - Type definitions for network interfaces and addresses
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 22-Aug-2018  Initial version
%%% 12-Sep-2018  Added PINGER_ROLE and CFWALL
%%% 28-Sep-2018  Added DHCP key
%%% 09-Oct-2018  Added definitions for ets
%%% 30-Oct-2018  GO UP and GO DOWN ping thresholds are now configurable
%%% 09-Jan-2019  Added new defines for the firewall
%%% 22-Jan-2019  Renamed DHCP macro to DHCP_EVENT to keep consistency
%%% 30-Jan-2019  Added the pipe name definition for plumber module
%%% 07-Feb-2019  Added a new <<"add-on">> definition of JSON firewall config
%%% 19-Feb-2019  Removed obsolete defines
%%% 02-Mar-2019  Added some new and updated definitions
%%% 11-Mar-2019  Removed or re-defined all definitions related to obsolete LSM config
%%% 29-Mar-2019  Add \n to iptables patterns
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-type ip_address() :: string() | undefined.
-type interface() :: string().
-type dhcp() :: binary().
-type name() :: binary().
-type gateway() :: binary().

-define(APP, lsam).                 % the application name
-define(SAFE_MODE, safe_mode).      % neither routing nor iptables are applied if it is 'true' (see sys.config file)

%% BEGIN config keys names
-define(NAME, <<"name">>).              % network interface/device name e.g. "wan1", "lan0"
-define(TYPE, <<"type">>).              % interface role e.g. "public" or "private"
-define(DHCP, <<"dhcp">>).              % key of DHCP event
-define(RELEASED, released).            % interface IP address is released by DHCP
-define(MODE, <<"configurationMode">>). % interface mode "static" or "dhcp"
-define(PUBLIC, <<"public">>).
-define(PRIVATE, <<"private">>).
-define(STATIC, <<"static">>).
-define(WEIGHT, <<"weight">>).          % network interface route weight
-define(GATEWAY, <<"gateway">>).        % network route gateway IP
-define(INTERFACES, <<"interfaces">>).
-define(IFADDR1, <<"primaryIPAddress">>).  % interface primary IP address
-define(IFADDR2, <<"secondaryIPAddresses">>).  % interface secondary IP address
-define(NETMASK, <<"netmask">>).
-define(PING_IP, <<"pingIPaddress">>).  % host IP to ping e.g. "8.8.8.8"
-define(INTERVAL, <<"pingInterval">>).  % ping interval in ms
%%-define(SBY_PING_INTERVAL, <<"pingSecondaryInterval">>).  % ping interval in ms of the standby pinger (secondary interface aka LTE)
%%-define(ECHO_WAIT_INTERVAL, <<"pingEchoInterval">>).    % how long to wait for ICMP echo
-define(PING_FAILURE_TO_GO_DOWN, <<"pingFailureBeforeDown">>). % max pings loss to bring interface down
-define(PING_SUCCESS_TO_GO_UP, <<"pingSuccessBeforeUp">>).   % min pings loss to bring interface up after down
%%-define(IP_WAIT_INTERVAL, <<"ifaceIpWaitInterval">>).  % timeout between attempts of getting interface IP or gateway IP
%%-define(IP_WAIT_PERIOD,  <<"ifaceIpWaitPeriod">>).     % number of attempts

-define(PEER, peer).            % name of a peer pinger
-define(IS_PRIMARY, primary_pinger).  % it's 'true' if the pinger attached to the primary interface
%% END config keys names

%%--------------------------------------------------------------------
%% BEGIN netconfig module definitions
-define(CONFIG, config).
-define(PINGER_SPEC, pinger_spec).
-define(IP_WAIT_INTERVAL, ip_wait_interval).  % timeout between attempts of getting interface IP or gateway IP
-define(IP_WAIT_PERIOD,  ip_wait_period).     % number of attempts
-define(NET_PATT, netPatterns). % map key of a list of network patterns like {"IF0", "lan0"}

%%-define(CONF_PATH, "/mnt/config/current/scm/").
%%-ifdef(TEST).
%%  -define(LSAM_CFG_FILENAME,
%%    fun() ->
%%      {ok, Cwd} = file:get_cwd(),
%%      Cwd ++ "/test/lsam.json"
%%    end()).
%%  -define(INTERFACES_CFG_FILENAME,
%%    fun() ->
%%      {ok, Cwd} = file:get_cwd(),
%%      Cwd ++ "/test/lsam-interfaces.json"
%%    end()).
%%  -define(SVC_DEF_CFG_FILENAME,
%%    fun() ->
%%      {ok, Cwd} = file:get_cwd(),
%%      Cwd ++ "/test/svcdef.json"
%%    end()).
%%-else.
  -define(LSAM_CFG_FILENAME, lsam_cfg_filename).
  -define(INTERFACES_CFG_FILENAME, interfaces_cfg_filename).
%%-endif.

-define(ROUTING_TEMPLATE, "routing.tpl").
-define(ROUTING_UPDATED,  "routing.upd").

-define(IPTABLES_TEMPLATE, "iptables.tpl").
-define(IPTABLES_UPDATED,  "iptables.upd").
-define(IPTABLES_RESTORE,  "iptables-restore").
-define(CONNTRACK_FLUSH, "conntrack -F 2> /dev/null;").
%% END netconfig module definitions

%%--------------------------------------------------------------------
%% BEGIN firewall module definitions and iptables patterns
%%-define(PING_STEALTH_CMD, "sysctl net.ipv4.icmp_echo_ignore_all=").

-define(SSH, <<"ssh">>).
-define(RULES, <<"rules">>).
-define(IP2_BLOCK, ip2_block).  % block secondary IPs in INPUT iptables chain
-define(RAW_RULES, <<"rawRules">>).
-define(PING_STEALTH, <<"pingStealth">>).
-define(FIREWALL_IS_ON, <<"firewallIsOn">>).
-define(ICMP_TO_IP1, icmp2ip1). % do not forward ICMP requests over primary IPs in case of port forwarding for the whole interface

-define(NVORTEX, <<"nVortex">>).
-define(CUSTOMER, <<"customer">>).
-define(ORDER, <<"order">>).
-define(ACTION, <<"action">>).
-define(FORWARD, <<"forward">>).
-define(SRC_ADDR, <<"sAddr">>).
-define(SRC_PORT, <<"sPort">>).
-define(DST_ADDR, <<"dAddr">>).
-define(DST_PORT, <<"dPort">>).
-define(FWD_ADDR, <<"fwdAddr">>).
-define(FWD_PORT, <<"fwdPort">>).
-define(OUT_IFACE, <<"outIface">>).
-define(IN_IFACE, <<"inIface">>).
-define(PROTOCOL, <<"protocol">>).
-define(ADD_ON, <<"add-on">>).
-define(TCP, <<"tcp">>).
-define(CONN_MARK, conn_mark).

%% firewall rules patterns of the iptables template file
%% BBMS_ADDRESS1              : eTunnel gateway IP
%% BBMS_ADDRESS2              : eTunnel gateway IP
%% HOSTED_PBX_ADDRESS         : PBX IP
%% IF0 IP0 SUBNET0 NETMASK0   : lan0
%% IF1 IP1 SUBNET1 NETMASK1   : wan1
%% IF2 IP2 SUBNET2 NETMASK2   : wan2
%% SPECIAL_K_ADDRESS          : customerer firewall IP
-define(PRE_NAT_NVORTEX,        "PRE_NAT_nV").
-define(PRE_NAT_CUSTOMER,       "PRE_NAT_cust").
-define(POST_NAT_NVORTEX,       "POST_NAT_nV").
-define(POST_NAT_CUSTOMER,      "POST_NAT_cust").
-define(FWD_FLTR_NVORTEX,       "FWD_FLTR_nV").
-define(FWD_FLTR_CUSTOMER,      "FWD_FLTR_cust").
-define(PRE_MANGLE_NVORTEX,     "PRE_MANGLE_nV").
-define(PRE_MANGLE_CUSTOMER,    "PRE_MANGLE_cust").
-define(PRE_NAT_NVORTEX_PATT,   "PRE_NAT_nV.pattern\n").
-define(PRE_NAT_CUSTOMER_PATT,  "PRE_NAT_cust.pattern\n").
-define(POST_NAT_NVORTEX_PATT,  "POST_NAT_nV.pattern\n").
-define(POST_NAT_CUSTOMER_PATT, "POST_NAT_cust.pattern\n").
-define(FWD_FLTR_NVORTEX_PATT,  "FWD_FLTR_nV.pattern\n").
-define(FWD_FLTR_CUSTOMER_PATT, "FWD_FLTR_cust.pattern\n").
-define(IP2_BLOCK_PATT,         "IP2_BLOCK.pattern\n").
-define(PING_STEALTH_PATT,      "PING_STEALTH.pattern\n").
-define(PRE_MANGLE_NVORTEX_PATT, "PRE_MANGLE_nV.pattern\n").
-define(PRE_MANGLE_CUSTOMER_PATT, "PRE_MANGLE_cust.pattern\n").
-define(POST_MANGLE_NVORTEX_PATT, "POST_MANGLE_nV.pattern\n").
-define(POST_MANGLE_CUSTOMER_PATT, "POST_MANGLE_cust.pattern\n").
-define(SSH_PATT, "SSH.pattern\n").
-define(FIREWALL_PATTERNS, #{
  ?IP2_BLOCK_PATT => "",
  ?PRE_NAT_NVORTEX_PATT  => "",
  ?PRE_NAT_CUSTOMER_PATT   => "",
  ?POST_NAT_NVORTEX_PATT => "",
  ?POST_NAT_CUSTOMER_PATT  => "",
  ?FWD_FLTR_NVORTEX_PATT => "",
  ?FWD_FLTR_CUSTOMER_PATT  => "",
  ?PRE_MANGLE_NVORTEX_PATT => "",
  ?PRE_MANGLE_CUSTOMER_PATT => "",
  ?POST_MANGLE_NVORTEX_PATT => "",
  ?POST_MANGLE_CUSTOMER_PATT => "",
  ?PING_STEALTH_PATT => "",
  ?SSH_PATT => ""
}).
%% END firewall module definitions and iptables patterns

%%--------------------------------------------------------------------
%% BEGIN pinger module definitions
-define(IPTAB_TRIGGER_PREFIX, "/proc/net/nf_condition/"). % e.g. interface="wan1" -> "/proc/net/nf_condition/wan1_up"
-define(IPTAB_TRIGGER_SUFIX, "_up").

-define(ECHO_WAIT_MS, 500).   % default value for timeout in which gen_icmp waits for ping echo/reply
-define(SBY_PING_MS, 60000).  % default value for ping interval of a standby pinger

-define(SBY_PING_INTERVAL, standby_ping_interval).  % reference to app env var (see sys.config)
-define(ECHO_WAIT_INTERVAL, ping_wait_interval).    % reference to app env var (see sys.config)

-define(INTERFACE_STATE_REQ, <<"LSAM.network.interface.request">>).
-define(INTERFACES_STATE_RESP, <<"LSAM.network.interface.response">>).
-define(SWITCHOVER_EVENT, <<"event.network.route.switchover">>).
-define(INTERFACES_STATUS_EVENT, <<"event.network.interface.status">>).
%% END pinger module definitions

%%--------------------------------------------------------------------
%% BEGIN evnt_mgr module definitions
-define(REVISION_FILE, "/mnt/config/current/scm/revision.txt").
-define(PIPE_IN_NAME, "/tmp/erl_pipes/lsam-in.pipe").  % named pipe to send network events from the  network hook scripts to LSAM
-define(PIPE_OUT_NAME, "/tmp/erl_pipes/lsam-out.pipe").
-define(PIPE_IN, pipe_in).
-define(PIPE_OUT, pipe_out).
-define(FIFO_IN, fifo_in).
-define(FIFO_OUT, fifo_out).
-define(RESPONSE_TYPE, response_type).
-define(REASON, reason).
-define(NETCONFIG_RELOAD, <<"LSAM.netconfig.reload">>).
-define(NETCONFIG_STATUS, <<"LSAM.netconfig.status">>).
-define(SVC_DEF_RELOAD, <<"LSAM.svcdef.reload">>).
-define(SVC_DEF_STATUS, <<"LSAM.svcdef.status">>).
-define(REVISION_ID, <<"revision_id">>).
-define(STATUS, <<"status">>).
-define(ACK, "ok").
-define(CONFIG_ERROR, "config_errror").
-define(IPTABLES_ERROR, "iptables_error").
%% END plumber module definitions

%%--------------------------------------------------------------------
%% BEGIN mES module definitions
-define(SVC_DEF_CFG_FILENAME, svc_def_cfg_filename).
-define(DNS_TUN_NAME, dns_tun_name).
-define(DNS_TUN_REF, dns_ref).
-define(DNS_TUN_MONITOR, dns_mon).  % name of DNS monitor TUN interface owner
-define(DNS_TUN_MARK, "3"). % connection tracking mark for DNS TUN interface
-define(DNS_TUN_IP, dns_tun_ip).
-define(SVC_DEF_LIST, <<"svcDefs">>).
-define(SVC_DEF_REV, <<"rev">>).
-define(SVC_DEF_ID, <<"id">>).
-define(SVC_DEF_IP, <<"service_ip">>).
-define(SVC_as_AOT, <<"tunnel_down_as_AOT">>).
-define(SVC_OPT_PARAMS, <<"optional_parameters">>).
-define(SVC_TYPE_NAME, <<"service_type_name">>).
-define(PHONE, <<"mHV">>).
-define(RT_RULES_SAVE, "rules.sav").
-define(IPTABLES_SAVE, "iptables.sav").
%% END mES module definitions