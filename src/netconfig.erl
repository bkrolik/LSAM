%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @author [Your Name]
%%% @copyright 2018-2020 - Portfolio Project (originally developed as commercial work)
%%% 
%%% All Rights Reserved - For demonstration and portfolio purposes only
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc
%%% Core network configuration module for the nveLSAM application.
%%%
%%% This gen_server handles the main network configuration logic including:
%%% - Reading configuration from JSON files (/mnt/config/current/scm/lsam.json)
%%% - Querying system network interfaces and their IP addresses
%%% - Setting up routing tables and policies from templates
%%% - Configuring iptables firewall rules
%%% - Starting and managing WAN monitoring (pinger) processes
%%% - Responding to DHCP events for dynamic interface configuration
%%%
%%% The module coordinates between system state, configuration files, and
%%% active network settings to maintain proper SD-WAN routing and security.
%%%
%%% @end
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 01-Oct-2018  Initial version
%%% 10-Oct-2018  Changed the way of processing data from DHCP events.
%%% 28-Jan-2019  Enhanced parsing of the routing and iptables templates.
%%%              Added Safe Mode option that turn off applying routing and iptables
%%% 06-Feb-2019  Added call to plumber gen-server
%%% 19-Feb-2019  Removed support of old LSM config files. Enhancements in data serialisation for patterns
%%% 02-Mar-2019  Implemented reload mechanism. Enhanced error handling and data validation.
%%% 11-Mar-2019  Removed data structures that were associated with obsolete LSM config.
%%% 18-Jul-2019  Fixed an issue when an interface has no IPs
%%% 15-Oct-2019  Fixed an issue of failure to get an interface address when it was switched from DHCP to static addressing
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(netconfig).

-behaviour(gen_server).

-include("log.hrl").
-include("lsam.hrl").

%% API
-export([
  start_link/0,
  reload/1
]).

%% gen_server callbacks
-export([
  init/1,
  handle_call/3,
  handle_cast/2,
  handle_info/2,
  terminate/2,
  code_change/3
]).

-define(SERVER, ?MODULE).

-type state() :: #{
  ?SAFE_MODE := true | false,
  ?IP_WAIT_PERIOD := pos_integer(),
  ?IP_WAIT_INTERVAL := timeout(),
  dhcp() := #{interface() := inet:ipv4_address() | ?RELEASED} | #{},
  ?CONFIG => map()
}.

%%%===================================================================
%%% API
%%%===================================================================

-spec(start_link() ->
  {ok, Pid :: pid()} | ignore | {error, Reason :: term()}).
start_link() ->
  gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%%--------------------------------------------------------------------
-spec reload(Request :: evnt_mgr:reload_req()) -> ok.

%% release or expire event from DHCP client
reload(#{?REASON := Reason, ?NAME := IF} = Request)
  when Reason == "RELEASE" ; Reason == "EXPIRE" ->
  ?INFO("LSAM GOT REQUEST TO BE RELOADED:: ~p", [Request]),
  mES:reset(),
  gen_server:cast(?SERVER, {netconfig_reset_config, #{?DHCP => #{IF => ?RELEASED}}});

%% new default gateway event from DHCP client
reload(#{?NAME := IF, ?GATEWAY := GwIP} = Request) ->
  ?INFO("LSAM GOT REQUEST TO BE RELOADED:: ~p", [Request]),
  mES:reset(),
  gen_server:cast(?SERVER, {netconfig_reset_config, #{?DHCP => #{IF => GwIP}}});

reload(Request) ->
  ?INFO("LSAM GOT REQUEST TO BE RELOADED:: ~p", [Request]),
  mES:reset(),
  gen_server:cast(?SERVER, {netconfig_reset_config, #{}}).

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

-spec(init(Args :: term()) ->
  {ok, State :: state()} | {ok, State :: state(), timeout() | hibernate} |
  {stop, Reason :: term()} | ignore).
init([]) ->
  process_flag(trap_exit, true),
  ?INFO("NETCONFIG IS STARTED"),
  Interval = application:get_env(?APP, ?IP_WAIT_INTERVAL, 1000),  % the interval in which the process waits for IP configuration on one of WAN
  Period = application:get_env(?APP, ?IP_WAIT_PERIOD, 15),  % how many time the process tries to get an IP for a WAN interface
  SafeMode = application:get_env(?APP, ?SAFE_MODE, false),  % used for debugging. No routing neither iptables are updated if the value is true
  gen_server:cast(?SERVER, netconfig_set_config), % send the event to itself to continue init process that is relatively time consuming
  State = #{
    ?DHCP => #{},
    ?NET_PATT => #{},
    ?SAFE_MODE => SafeMode,
    ?IP_WAIT_PERIOD => Period,      % number of attempts of getting interface IP addr
    ?IP_WAIT_INTERVAL => Interval   % interval in msec during which interface IP addr is expected
  },
  {ok, State}.

%%--------------------------------------------------------------------
-spec(handle_call(Request :: term(), From :: {pid(), Tag :: term()},
    State :: state()) ->
  {reply, Reply :: term(), NewState :: state()} |
  {reply, Reply :: term(), NewState :: state(), timeout() | hibernate} |
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), Reply :: term(), NewState :: state()} |
  {stop, Reason :: term(), NewState :: state()}).

handle_call(Request, From, State) ->
  ?WARNING("GOT UNEXPECTED REQUEST:: ~p, FROM:: ~p", [Request, From]),
  {reply, ok, State}.

%%--------------------------------------------------------------------
-spec(handle_cast(Request :: term(), State :: state()) ->
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), NewState :: state()}).

%% Called by init/1 to continue initialization
handle_cast(netconfig_set_config, State) ->
  evnt_mgr:netconfig_started(),
  NewState = try_set_config(State),
  {noreply, NewState};

%% The event sent by restart/reload to reset process state
handle_cast({netconfig_reset_config, Map}, #{?DHCP := DhcpData} = State) ->
  Interval = maps:get(?IP_WAIT_INTERVAL, State, 1000),
  Period = maps:get(?IP_WAIT_PERIOD, State, 15),
  SafeMode = maps:get(?SAFE_MODE, State, false),
  UpdDhcpData = maps:get(?DHCP, Map, #{}),
  UpdState = #{
    ?DHCP => maps:merge(DhcpData, UpdDhcpData), % update DHCP state data (e.g. interface IP address, gateway IP address)
    ?NET_PATT => #{},
    ?SAFE_MODE => SafeMode,
    ?IP_WAIT_PERIOD => Period,     % number of attempts of getting interface IP addr
    ?IP_WAIT_INTERVAL => Interval  % interval in msec during which interface IP addr is expected
  },
  NewState = try_set_config(UpdState),
  {noreply, NewState};

handle_cast(Request, State) ->
  ?WARNING("GOT UNEXPECTED REQUEST:: ~p, State:: ~p", [Request, State]),
  {noreply, State}.

%%--------------------------------------------------------------------
-spec(handle_info(Info :: timeout() | term(), State :: state()) ->
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), NewState :: state()}).
handle_info(Info, State) ->
  ?WARNING("GOT UNEXPECTED EVENT:: ~p", [Info]),
  {noreply, State}.

%%--------------------------------------------------------------------
-spec(terminate(Reason :: (normal | shutdown | {shutdown, term()} | term()),
    State :: state()) -> term()).
terminate(Reason, State) ->
  ?INFO("netconfig server is terminated with reason:: ~p; state:: ~p ", [Reason, State]),
  ok.

%%--------------------------------------------------------------------
-spec(code_change(OldVsn :: term() | {down, term()}, State :: state(),
    Extra :: term()) ->
  {ok, NewState :: state()} | {error, Reason :: term()}).
code_change(_OldVsn, State, _Extra) ->
  {ok, State}.

%%%===================================================================
%%% Internal functions
%%%===================================================================
-spec(try_set_config(State :: state()) -> state()).
try_set_config(State) ->
  try get_config(State) of
    {ok, CfgState} -> CfgState;
    {error, _Reason} -> State
  catch
    _:Reason ->
      ?CRITICAL("LSAM WAS NOT ABLE TO SETUP THE CONFIG:: ~p", [Reason]),
      evnt_mgr:send_response(?CONFIG_ERROR),
      State
  end.

-spec(get_config(State :: state()) -> {ok, state()} | {error, term()}).
get_config(State) ->
  ?DEBUG("netconfig state:: ~p", [State]),
  {ok, StateCfg} = lsam_config(State),
  ?DEBUG("LSAM config:: ~p", [StateCfg]),
  {ok, UpdStateCfg} = get_IfIP_GwIP(StateCfg),  % update config options with interface IP and its gateway IP addresses
  ?DEBUG("Updated config:: ~p", [UpdStateCfg]),
  NewState = build_net_patterns(UpdStateCfg),  % build [Pattern ,Value] list of the network config that is used to build routing and iptables rules
  ok = set_routing(NewState),
  ok =
    case catch set_iptables(NewState) of
      ok -> ok;
      Reason ->
        ?CRITICAL("LSAM CANNOT CONFIGURE IPTABLES:: ~p", [Reason]),
        evnt_mgr:send_response(?IPTABLES_ERROR),
        {error, Reason}
    end,
  evnt_mgr:send_response(?ACK), % if the restart/reload was triggered by SCM2 request then evnt_mgr reports this ACK back to SCM2
  #{?NET_PATT := NetPatterns} = NewState,
  mES:start(NetPatterns),
  start_pingers(NewState),
  {ok, NewState}.

%%--------------------------------------------------------------------
-spec(start_pingers(state()) -> ok).
start_pingers(State) ->
  lists:foreach(fun pinger_sup:start_pinger/1, set_pinger_spec(State)).

%%--------------------------------------------------------------------
%% Set pinger process spec options
-spec(set_pinger_spec(state()) -> list()).
set_pinger_spec(#{?CONFIG := #{?INTERFACES := Ifaces, ?PING_IP := PingIP, ?INTERVAL := Interval,
                  ?PING_FAILURE_TO_GO_DOWN := PangsToGoDown, ?PING_SUCCESS_TO_GO_UP := PongsToGoUp}}) ->
  % now we do not need LAN parameters and interfaces without IP addr
  % add ping options for every configures public interface
  SbyIntvl = application:get_env(?APP, ?SBY_PING_INTERVAL, 600*1000),
  NewOpts = [
    Public#{?PING_IP => binary_to_list(PingIP), ?PING_SUCCESS_TO_GO_UP => PongsToGoUp,
            ?PING_FAILURE_TO_GO_DOWN => PangsToGoDown, ?INTERVAL => Interval, ?SBY_PING_INTERVAL => SbyIntvl}
    || #{?TYPE := ?PUBLIC, ?IFADDR1 := IP} = Public <- Ifaces, IP =/= undefined
  ],
  set_active_standby(NewOpts).

%%--------------------------------------------------------------------
%% Set link with lowers weight as active and set service value as a peer's name postfix
%% Returns pinger gen_statem specification list
%% NOTE: The functions works only for 2 public interfaces
-spec(set_active_standby(list()) -> list()).
set_active_standby(Opts) ->
  case Opts of
    [#{?WEIGHT := W1, ?NAME := N1} = Opt1, #{?WEIGHT := W2, ?NAME := N2} = Opt2] when W1 =< W2 ->
      [Opt1#{?IS_PRIMARY => true, ?PEER => N2}, Opt2#{?IS_PRIMARY => false, ?PEER => N1}];

    [#{?NAME := N1} = Opt1, #{?NAME := N2} = Opt2] ->
      [Opt1#{?IS_PRIMARY => false, ?PEER => N2}, Opt2#{?IS_PRIMARY => true, ?PEER => N1}];

    [Opt1] -> [Opt1#{?IS_PRIMARY => true, ?PEER => undefined}];
    [] -> []
  end.

%%--------------------------------------------------------------------
%% The function is used to read template files like iptables.tpl and routing.tpl
%% It returns a list of strings
%% Read a text file split it by lines omitting commented lines (beginning with "#" or "%"), and apply function F to each line
read_file(FileName) ->
  {ok, IO} = file:open(FileName, [read]),
  fun
    Loop(eof, Acc) -> file:close(IO), lists:reverse(Acc);
    Loop({error, _Error}, Acc) -> file:close(IO), lists:reverse(Acc);
    Loop({ok, [Hd|_]}, Acc) when <<Hd>>==<<"#">> ; <<Hd>>==<<"%">> ; <<Hd>>==<<"\n">> -> Loop(file:read_line(IO), Acc);
    Loop({ok, Line}, Acc) -> Loop(file:read_line(IO), [Line | Acc])
  end(file:read_line(IO), []).

%%--------------------------------------------------------------------
%% Get LSAM configuration and network interfaces config from JSON files. The examples of the files are at ../notes/
%% The interfaces config file is created by NCM app (Network Configuration Manager) specially for LSAM
-spec lsam_config(State :: state()) -> {ok, state()} | no_return().
lsam_config(State) ->
  LsamCfgFile = application:get_env(?APP, ?LSAM_CFG_FILENAME, "/mnt/config/current/scm/lsam.json"),
  IfaceCfgFile = application:get_env(?APP, ?INTERFACES_CFG_FILENAME, "/mnt/config/current/scm/lsam-interfaces.json"),
  {ok, BinaryLsamJsonData} = file:read_file(LsamCfgFile),
  {ok, Config, _} = jsone:try_decode(BinaryLsamJsonData),
  {ok, BinaryLsamIfaceJsonData} = file:read_file(IfaceCfgFile),
  {ok, IfaceConfig, _} = jsone:try_decode(BinaryLsamIfaceJsonData),
  %% merge interfaces network config data from "lsam-interfaces.json" with the data from "lsam.json"
  Ifaces = maps:get(?INTERFACES, Config),
  UpdIfaces = [
    maps:update(?NAME, binary_to_list(Name), maps:merge(IfacesElem, IfaceConfigElem))
    ||
      #{?NAME := Name} = IfacesElem <- Ifaces,
      #{?NAME := Name2} = IfaceConfigElem <- IfaceConfig,
      Name == Name2
  ],
  %% sort the list by interfaces name
  NameSortedIfaces = lists:sort(fun(#{?NAME := Name}, #{?NAME := Name2})-> Name =< Name2 end, UpdIfaces),
  {ok, State#{?CONFIG => Config#{?INTERFACES := NameSortedIfaces}}}.

%%--------------------------------------------------------------------
%% Object names from the JSON config are used as markers/patterns in iptables template file.
%% These markers are replaced with appropriate IPs from BBM config to generate updated iptables file.
%% iptables-restore tool is used to apply this updated iptables file to kernel netfilter

%% Some patterns that are used in iptables template file (see iptables.tpl file for more details).
%%<BBMS_ADDRESS1>              : eTunnel gateway IP
%%<BBMS_ADDRESS2>              : eTunnel gateway IP
%%<HOSTED_PBX_ADDRESS>         : PBX IP
%%<IF0> <IP0> <SUBNET0> <NETMASK0>   : lan0
%%<IF1> <IP1> <SUBNET1> <NETMASK1>   : wan1
%%<IF2> <IP2> <SUBNET2> <NETMASK2>   : wan2
%%<SPECIAL_K_ADDRESS>          : customerer firewall IP
-spec(set_iptables(State :: state()) -> ok | {error, term()}).
set_iptables(#{?CONFIG := #{<<"bbm">> := #{<<"common">> := Bbm}} = Cfg, ?SAFE_MODE := SafeMode, ?NET_PATT := NetPatterns}) ->
  PrivPath = code:priv_dir(?APP),
  BBMsPatterns = maps:to_list(Bbm),
  Firewall = firewall:build_firewall_rules(Cfg),
  Patterns = BBMsPatterns ++ Firewall ++ NetPatterns,
  IptabTpl = lists:flatten(read_file(filename:join([PrivPath, ?IPTABLES_TEMPLATE]))),  % read iptables template file
  IptabTplUpd = parse_template(IptabTpl, Patterns),

  PathToIptables = filename:join([PrivPath, ?IPTABLES_UPDATED]),
  ok = file:write_file(PathToIptables, IptabTplUpd),
  case os:cmd([?IPTABLES_RESTORE, " -t ", PathToIptables]) of
    [] ->
      Result = not SafeMode andalso os:cmd([?IPTABLES_RESTORE, " ", PathToIptables]),
      ?INFO("iptables apply result:: ~p", [Result]),
      os:cmd(?CONNTRACK_FLUSH), ok;
    Reason -> {error, Reason}
  end;

set_iptables(_State) ->
  {error, iptables_error}.

%%--------------------------------------------------------------------
%% Patterns are parameter names from BBM section of LSAM JSON config, convert them into UPPERCASE
%%patterns_to_uppercase([]) -> [];
%%
%%patterns_to_uppercase([{Pattern} | Tail]) ->    % the Pattern has no Value
%%  [{string:uppercase(binary_to_list(Pattern))}] ++ patterns_to_uppercase(Tail);
%%
%%patterns_to_uppercase([{Pattern, IP} | Tail]) when is_binary(IP) ->
%%  [{string:uppercase(binary_to_list(Pattern)), binary_to_list(IP)}] ++ patterns_to_uppercase(Tail);
%%
%%patterns_to_uppercase([{Pattern, IP} | Tail]) ->
%%  [{string:uppercase(binary_to_list(Pattern)), IP}] ++ patterns_to_uppercase(Tail).

%%--------------------------------------------------------------------
%% Parse Template data for patterns and replace them with values from PatternValue.
parse_template(UpdTemplate, []) -> UpdTemplate;

parse_template(Template, [{_Pattern} | Tail]) ->  % the Pattern has no value
  parse_template(Template, Tail);
parse_template(Template, [{Pattern, Value} | Tail]) ->
  UpdTemplate = string:replace(Template, Pattern, Value, all),
  parse_template(UpdTemplate, Tail).


%%parse_template(Template, PatternValue) ->
%%  parse_template(Template, PatternValue, []).
%%
%%parse_template([], _PatternValue, Acc) -> lists:reverse(Acc);
%%
%%parse_template([Hd | Tail], PatternValue, Acc) ->
%%  parse_template(Tail, PatternValue, [parse_line(Hd, PatternValue) | Acc]).

%%%%--------------------------------------------------------------------
%%%% Parse string for patterns and replace them with appropriate values from a list of PatternValue
%%-spec parse_line(LineTpl, PatternValue) -> LineUpd when
%%  LineTpl :: string(),
%%  PatternValue :: list({Pattern::string(), Value::string()} | [term()]),
%%  LineUpd :: string().
%%parse_line(Line, []) -> Line;
%%
%%parse_line(Line, [[_Pattern] | Tail]) ->  % if the Pattern has not got a Value then continue parsing
%%  parse_line(Line, Tail);
%%
%%parse_line(Line, [[Pattern, Value] | Tail]) ->
%%  NewLine = lists:concat(string:replace(Line, Pattern, Value, all)),
%%  parse_line(NewLine, Tail).

%%--------------------------------------------------------------------
%% Read routing template file (../priv/routing.tpl) and replace patterns with the configured values.
%% e.g. the pattern "IF0" is replaced with "lan0" value, "IP0" with "10.10.0.1"
set_routing(#{?SAFE_MODE := SafeMode, ?NET_PATT := NetPatterns}) ->
  PrivPath = code:priv_dir(?APP),
  RoutingTpl = lists:flatten(read_file(filename:join([PrivPath, ?ROUTING_TEMPLATE]))),
  RoutingUpd = parse_template(RoutingTpl, NetPatterns),
  ok = file:write_file(filename:join([PrivPath, ?ROUTING_UPDATED]), RoutingUpd),
  Result = not SafeMode andalso os:cmd(["sh ", filename:join([PrivPath, ?ROUTING_UPDATED])]),
  ?INFO("routing is set:: ~p", [Result]),
  ok.

%%--------------------------------------------------------------------
%% It gets network parameters and returns patterns list.
%% It actually converts binary data that was read from JSON config files into string data.
build_net_patterns(#{?CONFIG := #{?INTERFACES := Ifaces} = Cfg} = State) ->
  {PattList, ConnMarks} = build_net_patterns(Ifaces, 1, {[], #{}}),
  State#{?NET_PATT := PattList, ?CONFIG := Cfg#{?CONN_MARK => ConnMarks}}.

build_net_patterns([], _, Acc) ->
  ?DEBUG("build_net_patterns:: ~p", [Acc]),
  Acc;

%% the case when a public WAN interface doesn't have an IP address
build_net_patterns([#{?TYPE := ?PUBLIC, ?NAME := IF, ?IFADDR1 := undefined} | Tail],
                   Index, {PattList, ConnMarks}) ->
  ?WARNING("interface:: ~p does not have IP address, routing cannot be set for it", [IF]),
%% TODO: re-work the below 2 lines when optional/mandatory lines of the templates will be implemented
  N = integer_to_list(Index),
  Acc = {
    [{["IF",N], IF}, {["MARK",N], N} | PattList],
    ConnMarks#{list_to_binary(IF) => N} % set connection tracking mark# for the appropriate interface
  },
  build_net_patterns(Tail, Index+1, Acc);  % use only interface name and mark# to fill in iptables template, to avoid error during iptables-restore

build_net_patterns([#{?TYPE := ?PUBLIC, ?NAME := IF, ?IFADDR1 := IP1, ?IFADDR2 := IP2list, ?NETMASK := {NetMask, CIDR},
                      ?GATEWAY := Gateway, ?WEIGHT := Weight} | Tail], Index, {PattList, ConnMarks}) ->
  N = integer_to_list(Index),
  {GwIP, W} =
    case Gateway of
      undefined ->
        ?WARNING("interface:: ~p does not have gateway IP address, local traffic routing is limited for it", [IF]),
        {"GW"++N, "WEIGHT"++N};  % set value for the pattern equals to the pattern itself. So the pattern will be left as is during parsing of the template file
      GW -> {GW, integer_to_list(Weight)}
    end,
  {NM1, NM2, NM3, NM4} = NetMask,
  {ok, {IP_1, IP_2, IP_3, IP_4}} = inet:parse_address(IP1),
  SubNet = inet:ntoa({IP_1 band NM1, IP_2 band NM2, IP_3 band NM3, IP_4 band NM4}),
  GetIPsNetMaskConntrack =
    fun(IP2, {PattLst, ConnMrks, K}) ->  % netmask is the same for all IPs of the interface
        KK = integer_to_list(K),
        {[{["IP",N,".",KK], IP2} | PattLst], ConnMrks#{list_to_binary(IP2) => N}, K+1}  % e.g. the format of the second IP id like "IP1.2"
    end,
  {NewPattList, NewConnMarks,_} = lists:foldl(GetIPsNetMaskConntrack, {[], #{}, 1}, IP2list),
  Acc =
    {
      lists:append([
        PattList,
        NewPattList,
        [{["IP",N], IP1}],
        [{["IF",N], IF}],
        [{["GW",N], GwIP}],
        [{["WEIGHT",N], W}],
        [{["SUBNET",N], SubNet}],
        [{["NETMASK",N], CIDR}],
        [{["MARK",N], N}]
      ]),
      maps:merge(ConnMarks#{list_to_binary(IF) => N, list_to_binary(IP1) => N}, NewConnMarks) % set connection tracking mark# for the appropriate interface
    },
  build_net_patterns(Tail, Index + 1, Acc);

%% the case when private LAN interface doesn't have an IP address
build_net_patterns([#{?TYPE := ?PRIVATE, ?NAME := IF, ?IFADDR1 := undefined} | _Tail], _Index, _Acc) ->
  ?CRITICAL("INTERFACE:: ~p DOES NOT HAVE IP ADDRESS. LSAM IS RESTARTING", [IF]),
  exit("*** LAN interface does not have IP address ***");

build_net_patterns([#{?TYPE := ?PRIVATE, ?NAME := IF, ?IFADDR1 := IP, ?NETMASK := {NetMask, CIDR}} | Tail],
                   _Index, {PattList, ConnMarks}) ->
  {NM1, NM2, NM3, NM4} = NetMask,
  {ok, {IP1, IP2, IP3, IP4}} = inet:parse_address(IP),
  SubNet = inet:ntoa({IP1 band NM1, IP2 band NM2, IP3 band NM3, IP4 band NM4}),
  Acc = {
    lists:append([
      PattList,
      [{"IF0", IF}],
      [{"IP0", IP}],
      [{"SUBNET0", SubNet}],
      [{"NETMASK0", CIDR}],
      [{"MARK0", "0"}]
    ]),
    ConnMarks#{list_to_binary(IF) => "0", list_to_binary(IP) => "0"}},  % but we don't use mark# for private interface
  build_net_patterns(Tail, _Index, Acc).

%%--------------------------------------------------------------------
%% Get interface IP and its gateway IP addresses
-spec(get_IfIP_GwIP(state()) -> state()).
get_IfIP_GwIP(#{?CONFIG := #{?INTERFACES := Ifaces}} = State) ->
  get_IfIP_GwIP(Ifaces, [], State).

get_IfIP_GwIP([], Acc, #{?CONFIG := Cfg} = State) ->
  {ok, State#{?CONFIG := Cfg#{?INTERFACES := lists:reverse(Acc)}}};

get_IfIP_GwIP([#{?TYPE := ?PUBLIC, ?MODE := ?STATIC, ?NAME := IF, ?GATEWAY := GwIP} = Hd | Tail], Acc, State)
  when is_binary(GwIP) ->  % static interface
  IfIPs = get_IfIP(IF, State#{?DHCP => #{IF => undefined}}),
  Ifaces = [maps:merge(Hd#{?GATEWAY => binary_to_list(GwIP)}, IfIPs) | Acc],
  get_IfIP_GwIP(Tail, Ifaces, State);

get_IfIP_GwIP([#{?TYPE := ?PUBLIC, ?NAME := IF} = Hd | Tail], Acc, State) ->
  IfIPs = get_IfIP(IF, State),
  GwIP =
    case IfIPs of
      #{?IFADDR1 := undefined} -> #{?GATEWAY => undefined};
      _ -> get_GwIP(IF, State)
    end,
  Ifaces = [maps:merge(Hd, maps:merge(IfIPs, GwIP)) | Acc],
  get_IfIP_GwIP(Tail, Ifaces, State);

get_IfIP_GwIP([#{?TYPE := ?PRIVATE, ?NAME := IF} = Hd | Tail], Acc, State) ->  % static LAN interface
  IfIPs = get_IfIP(IF, State),
  get_IfIP_GwIP(Tail, [maps:merge(Hd, IfIPs) | Acc], State).

%%--------------------------------------------------------------------
%% Get a list of IPs of the interface, netmask and CIDR in IP_WAIT_PERIOD number of attempts and IP_WAIT_TIMEOUT between the attempts
%%-spec get_IfIP(IF :: interface(), State :: state()) ->
%%  #{?IFADDR1 => inet:ipv4_address(), ?IFADDR2 => [inet:ipv4_address()], ?NETMASK => {inet:ipv4_address(), pos_integer()}}.
get_IfIP(IF, #{?DHCP := GwIP_from_DHCP} = State) ->
  get_IfIP(IF, 1, {?DHCP, maps:get(IF, GwIP_from_DHCP, undefined)}, State).

-spec get_IfIP(IF, N, Result, State) -> inet:ipv4_address() | undefined when
  IF :: interface(),
  N :: pos_integer(),
  Result :: {dhcp(), ?RELEASED | undefined | inet:ipv4_address()} |
            {ok,[{addr, inet:ipv4_address()}]} |
            {ok,[]} |
            false,
  State :: state().
get_IfIP(IF, 1, {?DHCP, ?RELEASED}, _State) ->   % The interface lease was released by DHCP
  ?WARNING("interface:: ~p does not have IP address, it could be released by DHCP", [IF]),
  #{?IFADDR1 => undefined, ?IFADDR2 => undefined, ?NETMASK => {undefined, undefined}};  % ?NETMASK => {NetMask, CIDR}

get_IfIP(IF, _, {ok,[{addr, IP1}]}, _State) ->
  {ok, [{netmask, NetMask}]} = inet:ifget(IF, [netmask]),
  CIDR = integer_to_list(erlutil:subnet_mask_to_one_number_notation(NetMask)),  % e.g. {255,255,255,240} -> 28
  {ok, IP2lst} = inet:getifaddrs(),  % get the list of IPs for all interfaces
  IP2list = proplists:get_value(IF, IP2lst), % get all IPs of the interface
  Get_AllSecondaryIPv4 =
    fun
      ({addr,{_,_,_,_} = IP2}, Acc) when IP2 =/= IP1 -> [inet:ntoa(IP2) | Acc]; % get only IPv4 addresses
      (_,Acc) -> Acc
    end,
  #{?IFADDR1 => inet:ntoa(IP1),
    ?IFADDR2 => lists:foldl(Get_AllSecondaryIPv4, [], IP2list),
    ?NETMASK => {NetMask, CIDR}};

get_IfIP(IF, Period, _, #{?IP_WAIT_PERIOD := Period}) ->    % it is reached max wait period
  ?WARNING("interface:: ~p does not have IP address", [IF]),
  #{?IFADDR1 => undefined, ?IFADDR2 => undefined, ?NETMASK => {undefined, undefined}};  % ?NETMASK => {NetMask, CIDR}

get_IfIP(IF, 1, _, State) ->   % At 1st attempt do not apply sleep-timeout
  get_IfIP(IF, 2, inet:ifget(IF, [addr]), State); % check if the interface got IP

get_IfIP(IF, N, _, #{?IP_WAIT_INTERVAL := Interval} = State) ->
  timer:sleep(Interval),
  get_IfIP(IF, N+1, inet:ifget(IF, [addr]), State). % check if the interface got IP

%%--------------------------------------------------------------------
%% Get gateway IP in IP_WAIT_PERIOD number of attempts and in IP_WAIT_TIMEOUT between the attempts
%%-spec get_GwIP(IF :: interface(), State :: state()) -> #{?GATEWAY => inet:ipv4_address() | undefined}.
get_GwIP(IF, #{?DHCP := GwIP_from_DHCP} = State) ->
  get_GwIP(IF, 0, {?DHCP, maps:get(IF, GwIP_from_DHCP, undefined)}, State).  % if LSAM was restarted by DHCP event and new gateway IP is stored in ETS (see lsam_sup:restart/1)

-spec get_GwIP(IF, N, Result, State) -> inet:ipv4_address() | undefined when
  IF :: interface(),
  N :: pos_integer(),
  Result :: {dhcp(), ?RELEASED | undefined | inet:ipv4_address()} |
            {ok,[{addr, inet:ipv4_address()}]} |
            {ok,[]} |
            false,
  State :: state().
get_GwIP(IF, _, {?DHCP, ?RELEASED}, _State) ->   % The interface lease was released by DHCP
  ?WARNING("interface:: ~p cannot get its gateway IP address, it coulde be released by DHCP", [IF]),
  #{?GATEWAY => undefined};

get_GwIP(IF, 0, {?DHCP, undefined}, State) ->
  Res = erlutil:get_gateway(IF),
  ?DEBUG("get_gateway result:: ~p", [Res]),
  get_GwIP(IF, 1, Res, State);

get_GwIP(_IF, _, {?DHCP, IP}, _State) ->
  #{?GATEWAY => IP};  % got IP from DHCP BOUND event

get_GwIP(_IF, _, {ok, IP}, _State) ->
  #{?GATEWAY => inet:ntoa(IP)};  % got IP from "ip neigh" Linux command line tool

get_GwIP(IF, Period, _, #{?IP_WAIT_PERIOD := Period}) ->
  ?WARNING("interface:: ~p cannot get its gateway IP address", [IF]),
  #{?GATEWAY => undefined};

get_GwIP(IF, N, _, #{?IP_WAIT_INTERVAL := Interval} = State) ->
  timer:sleep(Interval),
  Res = erlutil:get_gateway(IF),
  ?DEBUG("get_gateway result:: ~p", [Res]),
  get_GwIP(IF, N+1, Res, State).

%%get_GwIP(IF) -> get_GwIP(IF, application:get_env(?APP, ?DHCP)).  % if LSAM was restarted by DHCP BOUND or RELEASE event then new gateway IP is in the app environment (see lsam_sup:restart/1)
%%
%%get_GwIP(IF, {ok, {IF, undefined}}) ->   % The interface config was released by DHCP
%%  ?WARNING("interface:: ~p cannot get its gateway IP address, it coulde be released by DHCP", [IF]),
%%  undefined;
%%get_GwIP(IF, {ok, {IF, IP}}) -> IP;      % got IP from application env, DHCP BOUND event
%%
%%get_GwIP(IF, {IF, {ok, IP}}) -> inet:ntoa(IP);  % got IP from "ip neigh" Linux command line tool
%%
%%get_GwIP(IF, {IF, _}) ->
%%  ?WARNING("interface:: ~p cannot get its gateway IP address", [IF]),
%%  undefined;
%%
%%get_GwIP(IF, _) ->
%%  timer:sleep(?IP_WAIT_TIMEOUT),
%%  Res1 = os:cmd("ip neighbor show dev "++IF),
%%  Res2 = Res1 =/= [] andalso inet:parse_address(hd(string:tokens(Res1, " "))),  % the right part of 'andalso' will be evaluated if Res1 =/= []
%%  get_GwIP(IF, {IF, Res2}).

%%%%--------------------------------------------------------------------
%%%% Get interface IP and its gateway IP
%%get_IfIP_GwIP(IF, "default") ->   % dynamic interface IP
%%  case inet:ifget(IF, [addr]) of
%%    {ok,[{addr, IfIP}]} ->  % interface has an IP
%%      case os:cmd("ip neighbor show dev "++IF) of
%%        [] -> {undefined, undefined}; % cannot get gateway IP
%%        Result ->   % we get some data about gateway
%%          GwIP =
%%          case inet:parse_address(GwIP) of  % check if GwIP is an IP address
%%            {ok,_} ->  {inet:ntoa(IfIP), GwIP};
%%            _ -> {undefined, undefined}
%%          end
%%      end;
%%    _ -> {undefined, undefined}
%%  end;
%%
%%get_IfIP_GwIP(IF, Gateway) ->   % static interface IP or gateway IP pushed from DHCP BOUND event
%%  case inet:ifget(IF, [addr]) of
%%    {ok,[{addr,IfIP}]} -> {inet:ntoa(IfIP), Gateway};
%%    _ -> {undefined, undefined}
%%  end.



%%get_IPs(IF, "default") ->   % dynamic IP
%%  Port = erlang:open_port({spawn, "dhclient -v " ++ IF}, [exit_status, stderr_to_stdout]),
%%  fun Loop(IPs) ->
%%    receive
%%      {Port, {data, Data}} -> Loop(parse_for_ip(Data, IPs));
%%      {Port, {exit_status, _}} -> IPs
%%    after 10000 ->
%%      IPs
%%    end
%%  end({undefined, undefined});

%%%% Looking for IF IP and gateway IP in dhclient output (e.g. "DHCPACK of 166.252.168.35 from 166.252.168.36")
%%parse_for_ip(Line, IPs) ->
%%  case re:run(Line, "DHCPACK of (\\d+.\\d+.\\d+.\\d+) from (\\d+.\\d+.\\d+.\\d+)", [{capture, [1,2], list}]) of
%%    {match,[IfIP,GwIP]} ->
%%      ?DEBUG("DHCP client got IP:: ~p from ~p", [IfIP, GwIP]),
%%      {IfIP, GwIP};
%%    _ -> IPs
%%  end.
