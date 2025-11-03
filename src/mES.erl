%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright 2019-2020
%%% @author Portfolio Project - Commercial SD-WAN Implementation
%%%
%%% This code is provided for portfolio and demonstration purposes only.
%%% Originally developed as part of a commercial SD-WAN solution.
%%% All rights reserved.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc
%%% The APIs that are used to manage iptables and routing rules for mES tunnels.
%%%  mES is stands for Managed Enhanced Service.
%%%  mES config is located in /mnt/config/current/scm/serviceDefinitions.json
%%%  The idea behind mES is to forward LAN traffic that fulfills FQDN and/or IP and/or protocol, port, and other
%%%  filters that are propagated in mES config. For every configured mES there are two TUN interfaces.
%%%  TUN-in interface is served for traffic from LAN via aTunnel app to a SDN gateway. There is SNAT on TUN-in.
%%%  All mES traffic from the SDN gateway passes through aTunnel and went out of TUN-out interface to LAN.
%%% @end
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
-module(mES).
-author("rmikhailov").

-behaviour(gen_server).

-include("lsam.hrl").
-include("log.hrl").


%% API
-export([
  start_link/0,

  start/1,
  reset/0,
  reload/0,

  get_dns_tun/1,
  close_dns_tun/1,

  get_tun_in/1,
  close_tun_in/1,

  get_tun_out/1,
  close_tun_out/1,

  conntrack_flush_AOT/0
]).

%% gen_server callbacks
-export([init/1,
  handle_call/3,
  handle_cast/2,
  handle_info/2,
  terminate/2,
  code_change/3]).

-define(SERVER, ?MODULE).

-type state() :: #{}.

%%%===================================================================
%%% API
%%%===================================================================

%%--------------------------------------------------------------------
%% @doc
%% Starts the server
%%
%% @end
%%--------------------------------------------------------------------
-spec start_link() ->
  {ok, Pid :: pid()} | ignore | {error, Reason :: term()}.
start_link() ->
  gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%%--------------------------------------------------------------------
start(NetPatterns) ->
  gen_server:cast(?SERVER, {mES_start, NetPatterns}).

reload() ->
  gen_server:cast(?SERVER, mES_start).

reset() ->
  gen_server:cast(?SERVER, mES_reset).

%%--------------------------------------------------------------------
%% DNS_MON app calls this API to setup DNS TUN interface and appropriate routing to forward DNS
%% request from LAN to DNS_MON sniffer app
-spec get_dns_tun(DnsTunIP :: list()) ->
  {ok, TunRef :: pid()} | {error, Reason :: term()}.
get_dns_tun(DnsTunIP) when is_list(DnsTunIP) ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN"),
      undefined;
    _ ->
      gen_server:call(?SERVER, {get_dns_tun, DnsTunIP})
  end;

get_dns_tun(DnsTunIP) ->
  ?WARNING("wrong DNS TUN interface IP format:: ~p", [DnsTunIP]),
  {error, wrong_ip}.

-spec close_dns_tun(TunRef :: pid()) -> ok.
close_dns_tun(TunRef) when is_pid(TunRef) ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN"),
      ok;
    Pid ->
      tuncer:controlling_process(TunRef, Pid),
      gen_server:cast(?SERVER, {close_dns_tun, TunRef})
  end;
close_dns_tun(Data) ->
  ?WARNING("WRONG ARGUMENTS:: ~p", [Data]).

%%--------------------------------------------------------------------
-spec get_tun_in({IfaceName :: [string()], SvcId :: integer(), SvcIP :: pos_integer()}) ->
  {ok, TunRef :: pid()} | {error, Reason :: term()}.
get_tun_in(Iface_SvcId) ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN"),
      undefined;
    _ ->
      gen_server:call(?SERVER, {get_tun_in, Iface_SvcId})
  end.

-spec close_tun_in({TunRef :: pid(), SvcId :: integer(), SvcIP :: pos_integer()}) -> ok.
close_tun_in({TunRef,_,_} = Data) when is_pid(TunRef) ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN"),
      ok;
    Pid ->
      tuncer:controlling_process(TunRef, Pid),
      gen_server:cast(?SERVER, {close_tun_in, Data})
  end;
close_tun_in(Data) ->
  ?WARNING("WRONG ARGUMENTS:: ~p", [Data]).

%%--------------------------------------------------------------------
-spec get_tun_out({IfaceName :: [string()], SvcId :: integer(), SvcIP :: pos_integer()}) ->
  {ok, TunRef :: pid()} | {error, Reason :: term()}.
get_tun_out(Iface_SvcId) ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN"),
      undefined;
    _ ->
      gen_server:call(?SERVER, {get_tun_out, Iface_SvcId})
  end.

-spec close_tun_out({TunRef :: pid(), SvcId :: integer(), SvcIP :: pos_integer()}) -> ok.
close_tun_out({TunRef,_,_} = Data) when is_pid(TunRef) ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN");
    Pid ->
      tuncer:controlling_process(TunRef, Pid),
      gen_server:cast(?SERVER, {close_tun_out, Data})
  end;
close_tun_out(Data) ->
  ?WARNING("WRONG ARGUMENTS:: ~p", [Data]).

%%--------------------------------------------------------------------
conntrack_flush_AOT() ->
  case whereis(?SERVER) of
    undefined ->
      ?WARNING("mES IS DOWN"),
      os:cmd(?CONNTRACK_FLUSH);
    _Pid ->
      gen_server:call(?SERVER, conntrack_flush_AOT)
  end.

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Initializes the server
%%
%% @spec init(Args) -> {ok, State} |
%%                     {ok, State, Timeout} |
%%                     ignore |
%%                     {stop, Reason}
%% @end
%%--------------------------------------------------------------------
-spec init(Args :: term()) ->
  {ok, State :: state()} | {ok, State :: state(), timeout() | hibernate} |
  {stop, Reason :: term()} | ignore.
init([]) ->
  process_flag(trap_exit, true),
  ?INFO("mES SERVER IS STARTED"),
  DnsTunName = application:get_env(?APP, ?DNS_TUN_NAME, "dns_tun"),
  spawn(fun() ->
      os:cmd("sysctl -wq net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.all.forwarding=1")
    end),
  State = #{
    ?DNS_TUN_NAME => DnsTunName,
    ?DNS_TUN_REF => undefined,
    ?DNS_TUN_IP => undefined,
    ?NET_PATT => undefined,
    ?SVC_DEF_REV => undefined,
    ?SVC_DEF_LIST => []
  },
  {ok, State}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Handling call messages
%%
%% @end
%%--------------------------------------------------------------------
-spec handle_call(Request :: term(), From :: {pid(), Tag :: term()},
    State :: state()) ->
  {reply, Reply :: term(), NewState :: state()} |
  {reply, Reply :: term(), NewState :: state(), timeout() | hibernate} |
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), Reply :: term(), NewState :: state()} |
  {stop, Reason :: term(), NewState :: state()}.

handle_call(conntrack_flush_AOT, _From, #{?SVC_DEF_LIST := []} = State) ->
  ?INFO("GOT conntrack_flush_AOT request"),
  Reply = "conntrack -F",
  ?DEBUG("CONNTRACK_FLUSH_AOT:: ~p", [Reply]),
  {reply, Reply, State};

handle_call(conntrack_flush_AOT, _From, #{?SVC_DEF_LIST := SvcDefList} = State) ->
  ?INFO("GOT conntrack_flush_AOT request"),
  Reply = lists:map(fun conntrack_flush__AOT/1, SvcDefList),
  ?DEBUG("CONNTRACK_FLUSH_AOT:: ~p", [Reply]),
  {reply, Reply, State};

handle_call(Request, _From, #{?DNS_TUN_REF := undefined} = State) ->
  ?NOTICE("mES isn't ready, it got request:: ~p", [Request]),
  {reply, busy, State};

handle_call({get_dns_tun, DnsTunIP}, {Pid, _Tag} = From, #{?DNS_TUN_IP := DnsTunIP, ?DNS_TUN_REF := DnsTunRef} = State) ->
  ?INFO("handover DNS TUN interface control to:: ~p(~p)", [?DNS_TUN_MONITOR, From]),
  Reply =
    case tuncer:controlling_process(DnsTunRef, Pid) of
      ok ->
        {ok, DnsTunRef};
      Error ->
        ?WARNING("can't handover DNS TUN to:: ~p", [From]),
        {error, Error}
    end,
  {reply, Reply, State};

handle_call({get_dns_tun, DnsTunIP}, {Pid, _Tag} = From, #{?DNS_TUN_REF := DnsTunRef} = State) ->
  ?INFO("handover DNS TUN interface control to:: ~p(~p)", [?DNS_TUN_MONITOR, From]),
  Reply =
    case tuncer:controlling_process(DnsTunRef, Pid) of
      ok ->
        Text =
          "ip rule add to <DNS_TUN_IP> iif wan1 lookup <DNS_TUN_MARK>; "
          "ip rule add to <DNS_TUN_IP> iif wan2 lookup <DNS_TUN_MARK>; ",
        Cmd = str_replace(Text, [
          {"<DNS_TUN_IP>", DnsTunIP},
          {"<DNS_TUN_MARK>", ?DNS_TUN_MARK}
        ]),
        ?DEBUG("GET_DNS_TUN ROUTING CMD:: ~s", [Cmd]),
        Res = os:cmd(Cmd),
        ?INFO("get_dns_tun request routing result:: ~p", [Res]),
        {ok, DnsTunRef};
      Error ->
        ?WARNING("can't handover DNS TUN to:: ~p", [From]),
        {error, Error}
    end,
  {reply, Reply, State#{?DNS_TUN_IP := DnsTunIP}};

handle_call({get_tun_in, {[_IF], SvcId, SvcIP}}, {Pid, _Tag} = From,
    #{?DNS_TUN_NAME := DnsTunName, ?NET_PATT := NetPatterns, ?SVC_DEF_LIST := SvcDefList} = State) ->
  ?INFO("get_tun_in request from:: ~p, SvcIP:: ~p}", [From, SvcIP]),
  case is_svc_def(SvcId, SvcDefList) of
    true ->
      IpSet = Mark = RtTbl = TunIf = integer_to_list(SvcIP),
      TunRef =
        case tuncer:create("in" ++ TunIf, [tun, no_pi, {active, false}]) of
          {ok, Ref} ->
            ?INFO("TUN In interface:: ~p is created", [SvcIP]),
            Ref;
          Error1 ->
            ?WARNING("can't create TUN In interface:: ~p error:: ~p", [SvcIP, Error1]),
            undefined
        end,
      Reply =
        case tuncer:controlling_process(TunRef, Pid) of
          ok ->
            IPs2Flush = {DnsResolvedIPs, _} = dns_mon_server:get_ips(SvcIP),
            reboot_phones(SvcDefList, SvcIP, DnsResolvedIPs),
            TunnelIP = num_to_ip(SvcIP),
            StaticFltr = ["-m set --match-set s<IPSET> dst", build_filter()],
            DynFltr = ["-m set --match-set d<IPSET> dst", build_filter()],
            Text =
              "ip link set up mtu 1440 txqueuelen 10000 dev in<TUNIF>; "
              "sysctl -wq net.ipv4.conf.in<TUNIF>.rp_filter=0; "
              "iptables -t nat -A mES_TUN -o in<TUNIF> -j SNAT --to-source <TUNNEL_IP>; " % do SNAT to TUN ID for packages forwarded to TUN
              "iptables -t mangle -A mES_TUN <STAT_FLTR> -j MARK --set-mark <MARK>; "
              "iptables -t mangle -A mES_TUN <DYN_FLTR> -j MARK --set-mark <MARK>; "
              "ip route add default dev in<TUNIF> table <TBL>; "
              "ip route add SUBNET0/NETMASK0 dev IF0 src IP0 table <TBL>; "
              "ip route add SUBNET1/NETMASK1 dev IF1 src IP1 table <TBL>; "
              "ip route add SUBNET2/NETMASK2 dev IF2 src IP2 table <TBL>; "
              "ip rule add from <TUNNEL_IP> iif <DNS_TUN> lookup <TBL>; "
              "ip rule add fwmark <MARK> lookup <TBL>; ",
            Cmd = [
              str_replace(Text, [
                {"<STAT_FLTR>", StaticFltr},
                {"<DYN_FLTR>", DynFltr},
                {"<IPSET>", IpSet},
                {"<TUNNEL_IP>", TunnelIP},
                {"<DNS_TUN>", DnsTunName},
                {"<TBL>", RtTbl},
                {"<MARK>", Mark},
                {"<TUNIF>", TunIf}] ++ NetPatterns),
              conntrack_flush__TUN(IPs2Flush)
            ],
            ?DEBUG("GET_TUN_IN ROUTING CMD:: ~s", [Cmd]),
            Res = os:cmd(Cmd),
            ?INFO("get_tun_in request routing result:: ~p", [Res]),
            ?INFO("TUN In interface:: ~p is handouted to:: ~p", [SvcIP, From]),
            {ok, TunRef};
          Error2 ->
            ?WARNING("can't handout TUN IN interface:: ~p to:: ~p", [SvcIP, From]),
            {error, Error2}
        end,
      {reply, Reply, State};
    false ->
      ?WARNING("SvcDef isn't found:: ~p", [SvcIP]),
      {reply, {error, "SvcDef isn't found"}, State}
  end;

handle_call({get_tun_out, {[_IF], SvcId, SvcIP}}, {Pid, _Tag} = From, #{?SVC_DEF_LIST := SvcDefList} = State) ->
  ?INFO("get_tun_out request from:: ~p, SvcIP:: ~p}", [From, SvcIP]),
  case is_svc_def(SvcId, SvcDefList) of
    true ->
      TunIf = integer_to_list(SvcIP),
      TunRef =
        case tuncer:create("out" ++ TunIf, [tun, no_pi, {active, false}]) of
          {ok, Ref} ->
            ?INFO("TUN Out interface:: ~p is created", [SvcIP]),
            Ref;
          Error1 ->
            ?WARNING("can't create TUN Out interface:: ~p error:: ~p", [SvcIP, Error1]),
            undefined
        end,
      Reply =
        case tuncer:controlling_process(TunRef, Pid) of
          ok ->
            TunnelIP = num_to_ip(SvcIP),
            Text =
              "ip link set up txqueuelen 10000 dev out<TUNIF>; "
              "sysctl -wq net.ipv4.conf.out<TUNIF>.rp_filter=0; "
              "ip rule del to <TUNNEL_IP> iif wan2 lookup <DNS_TUN_MARK>; "
              "ip rule del to <TUNNEL_IP> iif wan1 lookup <DNS_TUN_MARK>; "
              "ip rule add to <TUNNEL_IP> iif out<TUNIF> lookup <DNS_TUN_MARK>; ",
            Cmd = str_replace(Text, [
              {"<TUNNEL_IP>", TunnelIP},
              {"<DNS_TUN_MARK>", ?DNS_TUN_MARK},
              {"<TUNIF>", TunIf}
            ]),
            ?DEBUG("GET_TUN_OUT ROUTING CMD:: ~s", [Cmd]),
            Res = os:cmd(Cmd),
            ?INFO("get_tun_out request routing result:: ~s", [Res]),
            ?INFO("TUN Out interface:: ~p is handouted to:: ~p", [SvcIP, From]),
            {ok, TunRef};
          Error2 ->
            ?WARNING("can't handout TUN Out interface:: ~p to:: ~p", [SvcIP, From]),
            {error, Error2}
        end,
      {reply, Reply, State};
    false ->
      ?WARNING("SvcDef isn't found:: ~p", [SvcIP]),
      {reply, {error, "SvcDef isn't found"}, State}
  end;

handle_call(Request, From, State) ->
  ?WARNING("GOT UNEXPECTED REQUEST:: ~p, FROM:: ~p, STATE:: ~p", [Request, From, State]),
  {reply, ok, State}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Handling cast messages
%%
%% @end
%%--------------------------------------------------------------------
-spec handle_cast(Request :: term(), State :: state()) ->
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), NewState :: state()}.

handle_cast(mES_reset, State) ->
  ?INFO("mES server is re-loaded"),
  NewState = State#{
    ?SVC_DEF_REV => undefined,
    ?SVC_DEF_LIST => []
  },
  {noreply, NewState};

handle_cast({mES_start, NetPatterns}, State) ->
  gen_server:cast(?SERVER, mES_start),
  {noreply, State#{?NET_PATT => NetPatterns}};

handle_cast(mES_start, #{?SVC_DEF_LIST := SvcDefList, ?SVC_DEF_REV := Revision, ?DNS_TUN_NAME := DnsTunName} = State) ->
  ?INFO("CONFIGURING Service Definition"),
  SvcDefCfgFile = application:get_env(?APP, ?SVC_DEF_CFG_FILENAME, "/mnt/config/current/scm/serviceDefinitions.json"),
  {NewSvcDefList, NewRevision} =
    case filelib:is_file(SvcDefCfgFile) of
      false ->
        ?WARNING(["THIS NO SERVICE DEFINITION CONFIG FILE:: ", SvcDefCfgFile]),
        evnt_mgr:send_response(?CONFIG_ERROR),
        {[], undefined};
      true ->
        {ok, BinarySvcDefJsonData} = file:read_file(SvcDefCfgFile),
        {ok, #{?SVC_DEF_LIST := SvcDefs, ?SVC_DEF_REV := Rev}, _} = jsone:try_decode(BinarySvcDefJsonData),
        {SvcDefs, Rev}
    end,
  NewState =
    case Revision == NewRevision of
      true -> configure_dns_tun(State);
      false ->
        UpdSvcDefList = del_old_svc_def(SvcDefList, NewSvcDefList, DnsTunName),
        block_svc_as_AOT(UpdSvcDefList),
        configure_dns_tun(State#{?SVC_DEF_LIST => UpdSvcDefList})
    end,
  evnt_mgr:send_response(?ACK),
%%  dns_tun_server ! do_start_tun,  % notify DNS monitor that DNS TUN interface and the routing is ready
  {noreply, NewState#{?SVC_DEF_LIST => NewSvcDefList, ?SVC_DEF_REV => NewRevision}};

handle_cast({close_dns_tun, TunRef}, #{?DNS_TUN_IP := DnsTunIP, ?SVC_DEF_LIST := SvcDefList} = State) ->
  ?INFO("CLOSE_DNS_TUN REQUEST"),
  Text =
    "iptables -t mangle -D DNS_TUN -i lan0 -p udp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
    "ip rule del fwmark <DNS_TUN_MARK> lookup <DNS_TUN_MARK>; "
    "ip rule del to <DNS_TUN_IP> iif wan1 lookup <DNS_TUN_MARK>; "
    "ip rule del to <DNS_TUN_IP> iif wan2 lookup <DNS_TUN_MARK>; "
    "ip route flush table <DNS_TUN_MARK>; ",
  Cmd = [
    fwd_svc_dns("del", SvcDefList),
    str_replace(Text, [
      {"<DNS_TUN_MARK>", ?DNS_TUN_MARK},
      {"<DNS_TUN_IP>", DnsTunIP}]),
    "conntrack -D -p udp --dport 53"
  ],
  ?DEBUG("CLOSE_DNS_TUN ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  ?INFO("DNS TUN interface is closed ref:: ~p, routing result:: ~s", [TunRef, Res]),
  tuncer:destroy(TunRef),
  {noreply, State};

handle_cast({close_tun_in, {TunRef, _SvcId, SvcIP}},
    #{?DNS_TUN_NAME := DnsTunName, ?SVC_DEF_LIST := SvcDefList} = State) ->
  IPs2Flush = {DnsResolvedIPs,_} = dns_mon_server:get_ips(SvcIP),
  reboot_phones(SvcDefList, SvcIP, DnsResolvedIPs),
  IpSet = Mark = RtTbl = TunIf = integer_to_list(SvcIP),
  TunnelIP = num_to_ip(SvcIP),
  StaticFltr = ["-m set --match-set s<IPSET> dst", build_filter()],
  DynFltr = ["-m set --match-set d<IPSET> dst", build_filter()],
  Text =
    "iptables -t nat -D mES_TUN -o in<TUNIF> -j SNAT --to-source <TUNNEL_IP>; " % do SNAT to TUN ID for packages forwarded to TUN
    "iptables -t mangle -D mES_TUN <STAT_FLTR> -j MARK --set-mark <MARK>; "
    "iptables -t mangle -D mES_TUN <DYN_FLTR> -j MARK --set-mark <MARK>; "
    "ip rule del from <TUNNEL_IP> iif <DNS_TUN> lookup <TBL>; "
    "ip rule del fwmark <MARK> lookup <TBL>; "
    "ip route flush table <TBL>; ",
  Cmd = [
    str_replace(Text, [
      {"<STAT_FLTR>", StaticFltr},
      {"<DYN_FLTR>", DynFltr},
      {"<IPSET>", IpSet},
      {"<TUNNEL_IP>", TunnelIP},
      {"<DNS_TUN>", DnsTunName},
      {"<TBL>", RtTbl},
      {"<MARK>", Mark},
      {"<TUNIF>", TunIf}]),
    conntrack_flush__TUN(IPs2Flush)
  ],
  ?DEBUG("CLOSE_TUN_IN ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  tuncer:destroy(TunRef),
  ?INFO("close_dns_in request for service id:: ~p, result:: ~s", [SvcIP, Res]),
  {noreply, State};

handle_cast({close_tun_out, {TunRef, SvcId, SvcIP}}, #{?SVC_DEF_LIST := SvcDefList} = State) ->
  TunIf = integer_to_list(SvcIP),
  TunnelIP = num_to_ip(SvcIP),
  Text =
    case is_svc_def(SvcId, SvcDefList) of
      true ->
        "ip rule del to <TUNNEL_IP> iif out<TUNIF> lookup <DNS_TUN_MARK>; "
        "ip rule add to <TUNNEL_IP> iif wan2 lookup <DNS_TUN_MARK>; "
        "ip rule add to <TUNNEL_IP> iif wan1 lookup <DNS_TUN_MARK>; ";
      false ->
        "ip rule del to <TUNNEL_IP> iif out<TUNIF> lookup <DNS_TUN_MARK>; "
    end,
  Cmd = str_replace(Text, [
    {"<TUNNEL_IP>", TunnelIP},
    {"<DNS_TUN_MARK>", ?DNS_TUN_MARK},
    {"<TUNIF>", TunIf}
  ]),
  ?DEBUG("GET_TUN_OUT ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  tuncer:destroy(TunRef),
  ?INFO("close_dns_out request for service id:: ~p, result:: ~s", [SvcIP, Res]),
  {noreply, State};

handle_cast(Request, State) ->
  ?WARNING("GOT UNEXPECTED REQUEST:: ~p, STATE:: ~p", [Request, State]),
  {noreply, State}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Handling all non call/cast messages
%%
%% @spec handle_info(Info, State) -> {noreply, State} |
%%                                   {noreply, State, Timeout} |
%%                                   {stop, Reason, State}
%% @end
%%--------------------------------------------------------------------
-spec handle_info(Info :: timeout() | term(), State :: state()) ->
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), NewState :: state()}.
handle_info(Info, State) ->
  ?WARNING("GOT UNEXPECTED EVENT:: ~p, STATE:: ~p", [Info, State]),
  {noreply, State}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% This function is called by a gen_server when it is about to
%% terminate. It should be the opposite of Module:init/1 and do any
%% necessary cleaning up. When it returns, the gen_server terminates
%% with Reason. The return value is ignored.
%%
%% @spec terminate(Reason, State) -> void()
%% @end
%%--------------------------------------------------------------------
-spec terminate(Reason :: (normal | shutdown | {shutdown, term()} | term()),
    State :: state()) -> term().
terminate(_Reason, _State) ->
%%  PrivPath = code:priv_dir(?APP),
%%  os:cmd([
%%    "ip rule flush; ip rule restore < ", filename:join([PrivPath, ?RT_RULES_SAVE]), "; "
%%    "iptables-restore ", filename:join([PrivPath, ?IPTABLES_SAVE]), "; "
%%  ]),
  os:cmd("ipset destroy"),
  ok.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Convert process state when code is changed
%%
%% @spec code_change(OldVsn, State, Extra) -> {ok, NewState}
%% @end
%%--------------------------------------------------------------------
-spec code_change(OldVsn :: term() | {down, term()}, State :: state(),
    Extra :: term()) ->
  {ok, NewState :: state()} | {error, Reason :: term()}.
code_change(_OldVsn, State, _Extra) ->
  {ok, State}.

%%%===================================================================
%%% Internal functions
%%%===================================================================

is_svc_def(_, []) -> false;
is_svc_def(SvcId, [#{?SVC_DEF_ID := SvcId} | _]) -> true;
is_svc_def(SvcId, [_| Tail]) -> is_svc_def(SvcId, Tail).

%--------------------------------------------------------------------
del_old_svc_def([], NewSvcDefList,_) -> NewSvcDefList;

del_old_svc_def([OldSvcDef | Tail], NewSvcDefList, DnsTunName) ->
  case lists:member(OldSvcDef, NewSvcDefList) of
    true ->
      del_old_svc_def(Tail, NewSvcDefList -- [OldSvcDef], DnsTunName);
    false ->
      del_svc_def_rules(OldSvcDef, DnsTunName),
      del_old_svc_def(Tail, NewSvcDefList, DnsTunName)
  end.

%--------------------------------------------------------------------
del_svc_def_rules(#{?SVC_DEF_IP := SvcIP} = SvcDef, DnsTunName) ->
  {DnsResolvedIPs,_} = dns_mon_server:get_ips(SvcIP),
  reboot_phones([SvcDef], SvcIP, DnsResolvedIPs),
  IpSet = Mark = RtTbl = TunIf = integer_to_list(SvcIP),
  TunnelIP = num_to_ip(SvcIP),
  StaticFltr = ["-m set --match-set s<IPSET> dst", build_filter()],
  DynFltr = ["-m set --match-set d<IPSET> dst", build_filter()],
  Text =
    "ip rule del to <TUNNEL_IP> iif wan2 lookup <DNS_TUN_MARK>; "
    "ip rule del to <TUNNEL_IP> iif wan1 lookup <DNS_TUN_MARK>; "
    "ip rule del from <TUNNEL_IP> iif <DNS_TUN> lookup <TBL>; "
    "ip rule del fwmark <MARK> lookup <TBL>; "
    "ip route flush table <TBL>; "
    "iptables -t nat -D mES_TUN -o in<TUNIF> -j SNAT --to-source <TUNNEL_IP>; " % do SNAT to TUN ID for packages forwarded to TUN
    "iptables -t mangle -D mES_TUN <STAT_FLTR> -j MARK --set-mark <MARK>; "
    "iptables -t mangle -D mES_TUN <DYN_FLTR> -j MARK --set-mark <MARK>; "
    "iptables -t filter -D mES_TUN -i lan0 -o wan+ <STAT_FLTR> -j REJECT --reject-with icmp-admin-prohibited; "
    "iptables -t filter -D mES_TUN -i lan0 -o wan+ <DYN_FLTR> -j REJECT --reject-with icmp-admin-prohibited; "
    "ipset destroy s<IPSET>; ipset destroy d<IPSET>; ",
  Cmd = [
    str_replace(Text, [
      {"<STAT_FLTR>", StaticFltr},
      {"<DYN_FLTR>", DynFltr},
      {"<IPSET>", IpSet},
      {"<TUNNEL_IP>", TunnelIP},
      {"<DNS_TUN_MARK>", ?DNS_TUN_MARK},
      {"<DNS_TUN>", DnsTunName},
      {"<TBL>", RtTbl},
      {"<MARK>", Mark},
      {"<TUNIF>", TunIf}]),
    conntrack_flush__TUN(SvcIP)
    ],
  ?DEBUG("ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  ?INFO("routing deleting result:: ~s", [Res]).

%--------------------------------------------------------------------
block_svc_as_AOT([]) -> ok;

block_svc_as_AOT([#{?SVC_DEF_IP := SvcIP, ?SVC_OPT_PARAMS := #{?SVC_as_AOT := true}} | Tail]) ->
  IpSet = integer_to_list(SvcIP),
  IpsetCmd = [
    "ipset create -exist d", IpSet, " hash:ip; "  % create ipset tables that are used in iptables
    "ipset create -exist s", IpSet, " hash:net; "
  ],
  os:cmd(IpsetCmd),
  block_svc_as_AOT(Tail);

block_svc_as_AOT([#{?SVC_DEF_IP := SvcIP, ?SVC_OPT_PARAMS := #{?SVC_as_AOT := false}} | Tail]) ->
  IpSet = integer_to_list(SvcIP),
  StaticFltr = ["-m set --match-set s<IPSET> dst", build_filter()],
  DynFltr = ["-m set --match-set d<IPSET> dst", build_filter()],
  Text =
    "ipset create -exist d<IPSET> hash:ip; "  % create ipset tables that are used in iptables
    "ipset create -exist s<IPSET> hash:net; "
    "iptables -t filter -A mES_TUN -i lan0 -o wan+ <STAT_FLTR> -j REJECT --reject-with icmp-admin-prohibited; "
    "iptables -t filter -A mES_TUN -i lan0 -o wan+ <DYN_FLTR> -j REJECT --reject-with icmp-admin-prohibited; ",
  Cmd = str_replace(Text, [
    {"<STAT_FLTR>", StaticFltr},
    {"<DYN_FLTR>", DynFltr},
    {"<IPSET>", IpSet}
  ]),
  ?DEBUG("GET_TUN_OUT ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  ?DEBUG("routing result:: ~s", [Res]),
  block_svc_as_AOT(Tail).

%--------------------------------------------------------------------
%% mES 1st start
configure_dns_tun(#{?DNS_TUN_REF := undefined, ?DNS_TUN_NAME := DnsTunName,
  ?SVC_DEF_LIST := SvcDefList, ?NET_PATT := NetPatterns} = State) ->
  DnsTunRef =
    case catch tuncer:create(DnsTunName, [tun, no_pi, {active, true}]) of
      {ok, Ref} ->
        Text =
          "ip link set up dev <DNS_TUN>; "
          "sysctl -wq net.ipv4.conf.<DNS_TUN>.rp_filter=0; "
%%          "iptables -t mangle -A DNS_TUN -i lan0 -p tcp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
          "iptables -t mangle -A DNS_TUN -i lan0 -p udp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
          "ip route add default dev <DNS_TUN> table <DNS_TUN_MARK>; "
          "ip route add SUBNET0/NETMASK0 dev IF0 src IP0 table <DNS_TUN_MARK>; "
          "ip route add SUBNET1/NETMASK1 dev IF1 src IP1 table <DNS_TUN_MARK>; "
          "ip route add SUBNET2/NETMASK2 dev IF2 src IP2 table <DNS_TUN_MARK>; "
          "ip rule add fwmark <DNS_TUN_MARK> lookup <DNS_TUN_MARK>; ",
        Cmd = [
          str_replace(Text, [
            {"<DNS_TUN>", DnsTunName},
            {"<DNS_TUN_MARK>", ?DNS_TUN_MARK}] ++ NetPatterns),
          fwd_svc_dns("add", SvcDefList),
          "conntrack -D -p udp --dport 53"
        ],
        ?DEBUG("GET_TUN_IN ROUTING CMD:: ~s", [Cmd]),
        Res = os:cmd(Cmd),
        ?INFO("DNS TUN interface is added ref:: ~p, routing result:: ~s", [Ref, Res]),
        Ref;
      Error ->
        ?WARNING("can't create DNS TUN interface:: ~p error:: ~p", [DnsTunName, Error]),
        undefined
    end,
  restore_tunneling(SvcDefList, DnsTunName),
  State#{?DNS_TUN_REF => DnsTunRef};

%% It is netconfig reload
configure_dns_tun(#{?SVC_DEF_REV := undefined, ?DNS_TUN_NAME := DnsTunName, ?DNS_TUN_IP := DnsTunIP,
  ?SVC_DEF_LIST := SvcDefList, ?NET_PATT := NetPatterns} = State) ->
  Text = [
%%    "iptables -t mangle -A DNS_TUN -i lan0 -p tcp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
    "iptables -t mangle -A DNS_TUN -i lan0 -p udp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
    "ip route add default dev <DNS_TUN> table <DNS_TUN_MARK>; "
    "ip route add SUBNET0/NETMASK0 dev IF0 src IP0 table <DNS_TUN_MARK>; "
    "ip route add SUBNET1/NETMASK1 dev IF1 src IP1 table <DNS_TUN_MARK>; "
    "ip route add SUBNET2/NETMASK2 dev IF2 src IP2 table <DNS_TUN_MARK>; "
    "ip rule add fwmark <DNS_TUN_MARK> lookup <DNS_TUN_MARK>; "
    "ip rule add to <DNS_TUN_IP> iif wan1 lookup <DNS_TUN_MARK>; "
    "ip rule add to <DNS_TUN_IP> iif wan2 lookup <DNS_TUN_MARK>; "
  ],
  Cmd = [
    str_replace(Text, [
      {"<DNS_TUN>", DnsTunName},
      {"<DNS_TUN_MARK>", ?DNS_TUN_MARK},
      {"<DNS_TUN_IP>", DnsTunIP}]++ NetPatterns),
    fwd_svc_dns("add", SvcDefList),
    "conntrack -D -p udp --dport 53"
  ],
  ?DEBUG("GET_TUN_IN ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  ?INFO("Restore DNS TUN routing result:: ~s", [Res]),
  restore_tunneling(SvcDefList, DnsTunName),
  State;

%% It is scvdef reload
configure_dns_tun(#{?SVC_DEF_LIST := SvcDefList} = State) ->
  Cmd = fwd_svc_dns("add", SvcDefList),
  Res = os:cmd(Cmd),
  ?DEBUG("RESTORE DNS TUN ROUTING CMD:: ~s", [Cmd]),
  ?INFO("Restore DNS TUN routing result:: ~s", [Res]),
  State.

%%configure_dns_tun(#{?DNS_TUN_NAME := DnsTunName, ?DNS_TUN_IP := DnsTunIP, ?SVC_DEF_LIST := SvcDefList} = State) ->
%%  TunRouting = [
%%    "ip link set up dev <DNS_TUN>; "
%%    "sysctl -wq net.ipv4.conf.<DNS_TUN>.rp_filter=0; "
%%%%    "iptables -t mangle -A DNS_TUN -i lan0 -p tcp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
%%    "iptables -t mangle -A DNS_TUN -i lan0 -p udp --dport 53 -j MARK --set-mark <DNS_TUN_MARK>; "
%%    "ip route add default dev <DNS_TUN> table <DNS_TUN_MARK>; "
%%    "ip rule add fwmark <DNS_TUN_MARK> lookup <DNS_TUN_MARK>; "
%%    "ip rule add to <DNS_TUN_IP> iif wan1 lookup <DNS_TUN_MARK>; "
%%    "ip rule add to <DNS_TUN_IP> iif wan2 lookup <DNS_TUN_MARK>; "
%%  ],
%%  Res = os:cmd([TunRouting, fwd_svc_dns(SvcDefList), "conntrack -F"]),
%%  ?INFO("DNS TUN routing is added; result:: ~s", [Res]),
%%  State.

%--------------------------------------------------------------------
fwd_svc_dns(_,[]) -> [];
fwd_svc_dns(Action, [#{?SVC_DEF_IP := SvcIP} | Tail]) ->
  TunnelIP = num_to_ip(SvcIP),
  [fwd_svc_dns_rules(Action, TunnelIP, ?DNS_TUN_MARK) ++ conntrack_flush__TUN(SvcIP) | fwd_svc_dns(Action, Tail)].

fwd_svc_dns_rules(Action, TunnelIP, DnsTunMark) ->
  Text =
    "ip rule <ACTION> to <TUNNEL_IP> iif wan2 lookup <DNS_TUN_MARK>; "
    "ip rule <ACTION> to <TUNNEL_IP> iif wan1 lookup <DNS_TUN_MARK>; ",
  str_replace(Text, [
    {"<ACTION>", Action},
    {"<TUNNEL_IP>", TunnelIP},
    {"<DNS_TUN_MARK>", DnsTunMark}
  ]).

%--------------------------------------------------------------------
restore_tunneling([],_) -> ok;

restore_tunneling([#{?SVC_DEF_IP := SvcIP} | Tail], DnsTunName) ->
  IpSet = Mark = RtTbl = TunIf = integer_to_list(SvcIP),
  TunnelIP = num_to_ip(SvcIP),
  StaticFltr = ["-m set --match-set s<IPSET> dst", build_filter()],
  DynFltr = ["-m set --match-set d<IPSET> dst", build_filter()],
  Text1 =
    case aTunnel_sup:has_tun({in, SvcIP}) of
      false -> [];
      true ->
        "iptables -t nat -A mES_TUN -o in<TUNIF> -j SNAT --to-source <TUNNEL_IP>; " % do SNAT to TUN ID for packages forwarded to TUN
        "iptables -t mangle -A mES_TUN <STAT_FLTR> -j MARK --set-mark <MARK>; "
        "iptables -t mangle -A mES_TUN <DYN_FLTR> -j MARK --set-mark <MARK>; "
        "ip route add default dev in<TUNIF> table <TBL>; "
        "ip rule add from <TUNNEL_IP> iif <DNS_TUN> lookup <TBL>; "
        "ip rule add fwmark <MARK> lookup <TBL>; "
    end,
  Text2 =
    case aTunnel_sup:has_tun({out, SvcIP}) of
      false -> [];
      true ->
        "ip rule del to <TUNNEL_IP> iif wan2 lookup <DNS_TUN_MARK>; "
        "ip rule del to <TUNNEL_IP> iif wan1 lookup <DNS_TUN_MARK>; "
        "ip rule add to <TUNNEL_IP> iif out<TUNIF> lookup <DNS_TUN_MARK>; "
    end,
  Cmd = [
    str_replace([Text1, Text2], [
      {"<STAT_FLTR>", StaticFltr},
      {"<DYN_FLTR>", DynFltr},
      {"<IPSET>", IpSet},
      {"<TUNIF>", TunIf},
      {"<TUNNEL_IP>", TunnelIP},
      {"<MARK>", Mark},
      {"<TBL>", RtTbl},
      {"<DNS_TUN_MARK>", ?DNS_TUN_MARK},
      {"<DNS_TUN>", DnsTunName}]),
    conntrack_flush__TUN(SvcIP)
  ],
  ?DEBUG("ROUTING CMD:: ~s", [Cmd]),
  Res = os:cmd(Cmd),
  ?INFO("Restore tun IN/OUT:: ~p; result:: ~p", [TunnelIP, Res]),
  restore_tunneling(Tail, DnsTunName).
%--------------------------------------------------------------------
str_replace(Text, []) -> Text;
str_replace(Text, [{Pattern, Value} | Tail]) ->
  str_replace(string:replace(Text, Pattern, Value, all), Tail);
str_replace(Text, [IDK | Tail]) ->
  ?WARNING("I DON'T KNOW what is:: ~p", [IDK]),
  str_replace(Text, Tail).

%--------------------------------------------------------------------
num_to_ip(Num) ->
  B1 = (Num band 2#11111111000000000000000000000000) bsr 24,
  B2 = (Num band 2#00000000111111110000000000000000) bsr 16,
  B3 = (Num band 2#00000000000000001111111100000000) bsr 8,
  B4 = (Num band 2#00000000000000000000000011111111),
  inet:ntoa({B1, B2, B3, B4}).

%--------------------------------------------------------------------
build_filter() -> [].

%--------------------------------------------------------------------
conntrack_flush__TUN({SvcDnsResolvedIPs, Subnets}) ->
  lists:map(fun(IP) -> ["conntrack -D --orig-dst ", IP, "; "] end,
    SvcDnsResolvedIPs ++ filter_IPs_by_subnets(get_conntrack_IPs(), Subnets));

conntrack_flush__TUN(SvcIP) when is_integer(SvcIP)->
  {DnsResolvedIPs, Subnets} = dns_mon_server:get_ips(SvcIP),
  lists:map(fun(IP) -> ["conntrack -D --orig-dst ", IP, "; "] end,
    DnsResolvedIPs ++ filter_IPs_by_subnets(get_conntrack_IPs(), Subnets)).

%--------------------------------------------------------------------
conntrack_flush__AOT(#{?SVC_DEF_IP := SvcIP}) ->
  IpList = get_conntrack_IPs(),
  TunneledIPs =
    case aTunnel_sup:has_tun({in, SvcIP}) of
      true ->
        {DnsResolvedIPs, Subnets} = dns_mon_server:get_ips(SvcIP),
        DnsResolvedIPs ++ filter_IPs_by_subnets(Subnets, IpList);
      false -> []
    end,
  lists:map(fun(IP) -> ["conntrack -D --orig-dst ", IP, "; "] end, IpList -- TunneledIPs).

%--------------------------------------------------------------------
%% search for destination IP addr from original direction in 'conntrack -L' output
get_conntrack_IPs() ->
  CtList = os:cmd("conntrack -L"),
  case re:run(CtList, "dst=([[:digit:].]+).+dst=", [global, {capture,[1], list}]) of
    {match, IpList} ->
      lists:map(fun([IP]) -> IP end, lists:usort(IpList));
    _ -> []
  end -- ["127.0.0.1"].

%% check if IPs belong to service subnets
filter_IPs_by_subnets(IPList, Subnets) ->
  lists:filter(fun(IP) -> erlutil:is_in_subnet(IP, Subnets) end, IPList).

%--------------------------------------------------------------------
reboot_phones(SvcDefList, SvcIP, DnsResolvedIPs) ->
  ?DEBUG("REBOOT PHONES request"),
  RebootPhone =
    fun
      (#{?SVC_DEF_IP := SvcIp, ?SVC_TYPE_NAME := ?PHONE}) when SvcIP == SvcIp->
        sip_sniff_server:reboot(DnsResolvedIPs),
        ?DEBUG("REBOOT PHONES:: ~p", [DnsResolvedIPs]),
        true;
      (_) -> false
    end,
  lists:any(RebootPhone, SvcDefList).

%--------------------------------------------------------------------
