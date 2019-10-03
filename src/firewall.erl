%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright nexVortex, Inc. 2018-2019
%%%
%%%  The copyright notice above does not evidence any
%%%  actual or intended publication of such source code.
%%%  The code contains nexVortex Confidential Restricted Information.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc The API to build firewall rule patterns that is used in netconfig
%%%   module to update iptables
%%% @end
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 13-Oct-2018  Initial version
%%% 09-Jan-2019  Changed based on the new firewall JSON config
%%% 25-Jan-2019  Changed behavior when the firewall is off. It does ssh filtering,
%%%                ping stealth, and nVortex forwarding rules.
%%% 07-Feb-2019  Added processing for "add-on" object of the firewall config
%%% 19-Feb-2019  Enhancements in patterns building
%%% 21-Feb-2019  Fixed an issue of the firewall is off and/or the rules list is empty
%%% 04-Feb-2019  Optimized rules generation with io-lists
%%% 29-Mar-2019  Refactored firewall forward action for port forwarding feature
%%% 18-Jul-2019  Fixed an issue when an interface has no IPs
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(firewall).

-include("lsam.hrl").
-include_lib("erlutil/include/log.hrl").

%% API
-export([build_firewall_rules/1, test/0]).

%%--------------------------------------------------------------------
%% Here it reads json firewall config and builds a list that is the list of [Pattern, Rules]
%% Rules are actual iptables rules that are built based on the firewall config.
%% Pattern is one of the patterns in iptables template file. It is a placeholder in the template file
%%  where the rules have to be inserted.
build_firewall_rules(#{<<"firewall">> := FwCfg, ?CONN_MARK := Marks, ?INTERFACES := Ifaces}) ->
  IP1list = [IP1 || #{?IFADDR1 := IP1, ?TYPE := ?PUBLIC} <- Ifaces, IP1 =/= undefined],
  IP2list = [IP2 || #{?IFADDR2 := IP2lst, ?TYPE := ?PUBLIC} <- Ifaces, IP2lst =/= undefined, IP2 <- IP2lst],
  ?DEBUG("firewall config:: ~p,\n conn_marks:: ~p", [FwCfg, Marks]),
  case maps:get(?RULES, FwCfg, []) of
    null -> build_patterns_rules(FwCfg#{?RULES => [], ?CONN_MARK => Marks, ?IP2_BLOCK => IP2list});
    _Rules -> build_patterns_rules(FwCfg#{?CONN_MARK => Marks, ?ICMP_TO_IP1 => IP1list, ?IP2_BLOCK => IP2list})
  end.

%%--------------------------------------------------------------------
%% If the firewall is disabled than do not apply neither customer rules nor allow/block rules
build_patterns_rules(#{?FIREWALL_IS_ON := false, ?RULES := Rules} = FwCfg) ->
  ?WARNING("THE FIREWALL IS SWITCHED OFF"),
  % leave only nVortex forwarding rules in the rules object
  NewRules =
    fun
      WipeOut([]) -> [];
      WipeOut([#{?TYPE := ?NVORTEX, ?ACTION := ?FORWARD} = Hd | Tail]) ->
        [Hd | WipeOut(Tail)];
      WipeOut([_Hd | Tail]) -> WipeOut(Tail)
    end(Rules),
  build_patterns_rules(FwCfg#{?FIREWALL_IS_ON := true, ?RULES := NewRules});

build_patterns_rules(#{?CONN_MARK := Marks} = FwCfg) ->
  ?DEBUG("building firewall rules from the config:: ~p", [FwCfg]),
  FwObjList = [
    ?SSH,
    ?RULES,
    ?IP2_BLOCK,
    ?RAW_RULES,
    ?PING_STEALTH,
    ?ICMP_TO_IP1
  ],
  F = fun(FwObjElem, FwPattList) ->
        build_rules(FwObjElem, maps:get(FwObjElem, FwCfg, null), FwPattList, Marks)
      end,
  NewFwPattList = lists:foldl(F, ?FIREWALL_PATTERNS, FwObjList),
  sort_rules(maps:to_list(NewFwPattList)).

%%--------------------------------------------------------------------
%% Get a list of rules for each pattern and sort rules in the list by the order number.
%%   Then leave out Order from tuples of {Patter, {Order, Rules}} to get {Pattern, Rules}
sort_rules(FwPattList) ->
  Map =
    fun
      ({_Pattern, ""} = AsIs) -> AsIs;
      ({?SSH_PATT, _} = AsIs) -> AsIs;
      ({?IP2_BLOCK_PATT, _} = AsIs) -> AsIs;
      ({?PING_STEALTH_PATT, _} = AsIs) -> AsIs;
      ({Pattern, RulesList}) ->
        Sort = fun
                 ({OrderA, _}, {OrderB, _}) when OrderA =< OrderB -> true;
                 (_, _) -> false
               end,
        SortedRulesList = lists:sort(Sort, RulesList),
        {Pattern, [Rule || {_Order, Rule} <- SortedRulesList]}
    end,
  lists:map(Map, FwPattList).

%%--------------------------------------------------------------------
build_rules(?ICMP_TO_IP1, IPlist, FwPattList,_) when IPlist == [] orelse IPlist == null ->
  FwPattList;

%% Do not forward ICMP requests over primary IPs in case of port forwarding for the whole interface
build_rules(?ICMP_TO_IP1, IPlist, #{?PRE_NAT_NVORTEX_PATT := RulesList} = FwPattList,_) when is_list(IPlist)->
  Rules =
    fun
      Loop([],_) -> [];
      Loop([IP | Tail], Order) ->
        [{Order, ["-A ", ?PRE_NAT_NVORTEX, " -d ", IP, " -p icmp -j ACCEPT\n"]} | Loop(Tail, Order+1)]
    end(IPlist, 1),
  FwPattList#{?PRE_NAT_NVORTEX_PATT := Rules ++ RulesList};

build_rules(?IP2_BLOCK, IPlist, FwPattList,_) when IPlist == [] orelse IPlist == null ->
  ?DEBUG("none secondary IPs to be blocked"),
  FwPattList;

%% nVE must not to reply on ICMP requests over secondary IPs, drop the requests
build_rules(?IP2_BLOCK, IPlist, FwPattList,_) when is_list(IPlist)->
  ?INFO("blocked secondary IPs:: ~p", [IPlist]),
  Rules =
    fun
      Loop([]) -> [];
      Loop([IP | Tail]) ->
        ["-A INPUT -d ", IP, " -j REJECT --reject-with icmp-net-prohibited\n" | Loop(Tail)]
    end(IPlist),
  FwPattList#{?IP2_BLOCK_PATT := Rules};

build_rules(?SSH, true, FwPattList,_) ->
  ?WARNING("SSH IS ALLOWED"),
  Rules = ["-A INPUT -p tcp --dport ssh --tcp-flags FIN,SYN,RST,ACK SYN -m limit --limit 1/sec --limit-burst 10 -j ACCEPT\n",
           "-A INPUT -p tcp --dport ssh --tcp-flags FIN,SYN,RST,ACK SYN -j DROPFLOOD\n"],
  FwPattList#{?SSH_PATT := Rules};

build_rules(?SSH, false, FwPattList,_) ->
  ?WARNING("SSH IS BLOCKED OVER WANs"),
  FwPattList;

build_rules(?SSH, [], FwPattList,_) ->
  ?WARNING("SSH IS BLOCKED OVER WANs"),
  FwPattList;

build_rules(?SSH, null, FwPattList,_) ->
  ?WARNING("SSH IS BLOCKED OVER WANs"),
  FwPattList;

build_rules(?SSH, IPlist, FwPattList,_) when is_list(IPlist)->
  ?WARNING("SSH IS ALLOWED for:: ~p", [IPlist]),
  Rules =
    fun
      Loop([]) -> [];
      Loop([Ip | Tail]) ->
        ["-A INPUT -s ", Ip, " -p tcp --dport ssh --tcp-flags FIN,SYN,RST,ACK SYN -m limit --limit 1/sec --limit-burst 10 -j ACCEPT\n",
          "-A INPUT -s ", Ip, " -p tcp --dport ssh --tcp-flags FIN,SYN,RST,ACK SYN -j DROPFLOOD\n" |
          Loop(Tail)]
    end(IPlist),
  FwPattList#{?SSH_PATT := Rules};

build_rules(?PING_STEALTH, true, FwPattList,_) ->
  ?WARNING("PING STEALTH IS SWITCHED ON"),
  FwPattList;

build_rules(?PING_STEALTH, false, FwPattList,_) ->
  ?WARNING("PING STEALTH IS SWITCHED OFF OVER WANs"),
  Rules = ["-A INPUT -i wan+ -p icmp --icmp-type echo-request -m limit --limit 1/sec -j ACCEPT\n",
           "-A INPUT -i wan+ -p icmp --icmp-type echo-request -j DROPFLOOD\n"],
  FwPattList#{?PING_STEALTH_PATT := Rules};

build_rules(?PING_STEALTH, [], FwPattList,_) ->
  ?WARNING("PING STEALTH IS SWITCHED ON"),
  FwPattList;

build_rules(?PING_STEALTH, null, FwPattList,_) ->
  ?WARNING("PING STEALTH IS SWITCHED ON"),
  FwPattList;

build_rules(?PING_STEALTH, IPlist, FwPattList,_) when is_list(IPlist) ->
  ?WARNING("PING STEALTH IS SWITCHED OFF for:: ~p", [IPlist]),
  Rules =
    fun
      Loop([]) -> [];
      Loop([Ip | Tail]) ->
        ["-A INPUT -s ", Ip, " -p icmp --icmp-type echo-request -m limit --limit 1/sec -j ACCEPT\n",
          "-A INPUT -s ", Ip, " -p icmp --icmp-type echo-request -j DROPFLOOD\n" |
          Loop(Tail)]
    end(IPlist),
  FwPattList#{?PING_STEALTH_PATT := Rules};

build_rules(FwObjElem, [], FwPattList,_) ->
  ?WARNING("THERE IS NO FIREWALL RULE CONFIGURATION OF:: ~p", [FwObjElem]),
  FwPattList;

build_rules(?RULES, RulesConfigList, FwPattList, Marks) ->
%%  lists:foldl(fun select_rule/2, {FwPattList, Marks}, RulesConfigList),
  fun
    Loop([], Acc) -> Acc;
    Loop([Hd|Tail], PattList) -> Loop(Tail, select_rule(Hd, PattList, Marks))
  end(RulesConfigList, FwPattList);

%%build_rules(?RAW_RULES, RawRulesList, FwPattList) ->
%%  lists:foldl(fun add_raw_rule/2, FwPattList, RawRulesList);

build_rules(FwObjElem, RulesList, FwPattList,_) ->
  ?WARNING("unknown firewall rule configuration:: ~p, ~p", [FwObjElem, RulesList]),
  FwPattList.

%%--------------------------------------------------------------------
select_rule(#{?ACTION := ?FORWARD, ?TYPE := ?CUSTOMER} = RuleConfig,
            #{?PRE_NAT_CUSTOMER_PATT := RulesList} = FwPattList, Marks) ->
  ?DEBUG("Port forwarding rule:: ~p\nConnMark:: ~p", [RuleConfig, Marks]),
  NatTableData = #{ % all related to nat table of PRE_NAT_customer/PREROUTING chain
    ruleConfig => RuleConfig,
    ruleList => RulesList,
    patternName => ?PRE_NAT_CUSTOMER_PATT,
    tableName => ?PRE_NAT_CUSTOMER
  },
  UpdFwPattList = build_rule(NatTableData, FwPattList, null),
  MangleTableData = #{
    ruleConfig => RuleConfig#{?ACTION := ?CONN_MARK, ?FWD_ADDR => null, ?FWD_PORT => null},
    ruleList => maps:get(?PRE_MANGLE_CUSTOMER_PATT, FwPattList),
    patternName => ?PRE_MANGLE_CUSTOMER_PATT,
    tableName => ?PRE_MANGLE_CUSTOMER
  },
  ConnMark =
    case maps:get(?IN_IFACE, RuleConfig, null) of
      null ->
        IP = maps:get(?DST_ADDR, RuleConfig, null),
        maps:get(IP, Marks, "1");
      IF -> maps:get(IF, Marks, "1")
    end,
  build_rule(MangleTableData, UpdFwPattList, ConnMark);

select_rule(#{?ACTION := ?FORWARD, ?TYPE := ?NVORTEX} = RuleConfig,
            #{?PRE_NAT_NVORTEX_PATT := RulesList} = FwPattList, Marks) ->
  NatTableData = #{ % all related to nat table of PRE_NAT_nVortex/PREROUTING chain
    ruleConfig => RuleConfig,
    ruleList => RulesList,
    patternName => ?PRE_NAT_NVORTEX_PATT,
    tableName => ?PRE_NAT_NVORTEX
  },
  UpdFwPattList = build_rule(NatTableData, FwPattList, null),
  MangleTableData = #{
    ruleConfig => RuleConfig#{?ACTION := ?CONN_MARK, ?FWD_ADDR => null, ?FWD_PORT => null},
    ruleList => maps:get(?PRE_MANGLE_NVORTEX_PATT, FwPattList),
    patternName => ?PRE_MANGLE_NVORTEX_PATT,
    tableName => ?PRE_MANGLE_NVORTEX
  },
  ConnMark =
    case maps:get(?IN_IFACE, RuleConfig, null) of
      null ->
        IP = maps:get(?DST_ADDR, RuleConfig, null),
        maps:get(IP, Marks, "1");
      IF -> maps:get(IF, Marks, "1")
    end,
  build_rule(MangleTableData, UpdFwPattList, ConnMark);

select_rule(#{?TYPE := ?CUSTOMER} = RuleConfig,
            #{?FWD_FLTR_CUSTOMER_PATT := RulesList} = FwPattList,_) ->
  FilterTableData = #{  % all related to filter table of FWD_FLTR_customer/FORWARD chain
    ruleConfig => RuleConfig,
    ruleList => RulesList,
    patternName => ?FWD_FLTR_CUSTOMER_PATT,
    tableName => ?FWD_FLTR_CUSTOMER
  },
  build_rule(FilterTableData, FwPattList, null);

select_rule(#{?TYPE := ?NVORTEX} = RuleConfig,
            #{?FWD_FLTR_NVORTEX_PATT := RulesList} = FwPattList,_) ->
  FilterTableData = #{  % all related to filter table of FWD_FLTR_nVortex/FORWARD chain
    ruleConfig => RuleConfig,
    ruleList => RulesList,
    patternName => ?FWD_FLTR_NVORTEX_PATT,
    tableName => ?FWD_FLTR_NVORTEX
  },
  build_rule(FilterTableData, FwPattList, null).

%%--------------------------------------------------------------------
%% #{"FWD_FLTR_custom" => "-A FWD_FLTR_custom -d 192.168.1.3 -p udp --sport 123 -j ACCEPT\n"}
build_rule(#{ruleConfig := #{?ORDER := Order} = RuleConfig, ruleList := RulesList,
             patternName := PattName, tableName := TableName}, FwPattList, ConnMark) ->
  RuleParamList = [   % the list order is IMPORTANT!!!
    ?IN_IFACE,
    ?OUT_IFACE,
    ?SRC_ADDR,
    ?DST_ADDR,
    ?PROTOCOL,
    ?SRC_PORT,
    ?DST_PORT,
    ?ADD_ON,
    ?FWD_ADDR,
    ?FWD_PORT,
    ?ACTION
  ],
  BlankRule = "",
  Build_rule =
    fun(RuleParam, RuleAcc) ->
      RuleAcc ++ parse_rule_config(RuleParam, maps:get(RuleParam, RuleConfig, null))
    end,
  NewRule =
    case lists:foldl(Build_rule, BlankRule, RuleParamList) of
      "" -> "";
      Rule ->
        case ConnMark of
          null -> {Order, ["-A ", TableName, Rule, "\n"]};  % Order value will be used above to sort the rules by order number
          ConnMrk -> {Order, ["-A ", TableName, Rule, ConnMrk, "\n"]}  % it's connection tracking rule for port forwarding feature
        end
    end,
  FwPattList#{PattName := [NewRule | RulesList]}.

%%--------------------------------------------------------------------
%% -d 192.168.1.3 -p udp --sport 123 -j ACCEPT
parse_rule_config(_, "") -> "";

parse_rule_config(_, null) -> "";

parse_rule_config(_, false) -> "";

parse_rule_config(?IN_IFACE, InIf) -> [" -i ", InIf];

parse_rule_config(?OUT_IFACE, OutIf) -> [" -o ", OutIf];

parse_rule_config(?SRC_ADDR, SrcAddr) -> [" -s ", SrcAddr];

parse_rule_config(?DST_ADDR, DestAddr) -> [" -d ", DestAddr];

parse_rule_config(?PROTOCOL, Protocol) -> [" -p ", Protocol];

parse_rule_config(?SRC_PORT, [Port1, Port2]) -> [" --sport ", Port1, ":", Port2];

parse_rule_config(?SRC_PORT, Port) -> [" --sport ", Port];

parse_rule_config(?DST_PORT, [Port1, Port2]) -> [" --dport ", Port1, ":", Port2];

parse_rule_config(?DST_PORT, Port) -> [" --dport ", Port];

parse_rule_config(?ADD_ON, Addon) -> [" ", Addon];

parse_rule_config(?FWD_ADDR, DnatAddr) -> [" -j DNAT --to-destination ", DnatAddr];

parse_rule_config(?FWD_PORT, [Port1, Port2]) -> [":", Port1, "-", Port2];

parse_rule_config(?FWD_PORT, Port) -> [":", Port];

parse_rule_config(?ACTION, <<"allow">>) -> " -j ACCEPT";

parse_rule_config(?ACTION, <<"block">>) -> " -j DROP";

parse_rule_config(?ACTION, ?CONN_MARK) -> " -j MARK --set-mark ";

parse_rule_config(_, _) -> "".

%%--------------------------------------------------------------------
test() ->
  FwCfgJson = "{
    \"rules\": [
      {
        \"type\": \"nVortex\",
        \"order\": 1,
        \"action\": \"allow\",
        \"sAddr\": \"1.1.1.1\",
        \"sPort\": \"1111\",
        \"dAddr\": \"1.1.1.2\",
        \"dPort\": \"1112\",
        \"fwdAddr\": null,
        \"fwdPort\": null,
        \"outIface\": \"eth11\",
        \"inIface\": \"eth12\",
        \"protocol\": \"tcp\"
      },
      {
        \"type\": \"nVortex\",
        \"order\": 2,
        \"action\": \"block\",
        \"sAddr\": \"2.2.2.1\",
        \"sPort\": \"2221\",
        \"dAddr\": \"1.1.1.2\",
        \"dPort\": \"2222\",
        \"fwdAddr\": null,
        \"fwdPort\": null,
        \"outIface\": \"eth21\",
        \"inIface\": \"eth22\",
        \"protocol\": \"tcp\"
      },
      {
        \"type\": \"nVortex\",
        \"order\": 3,
        \"action\": \"block\",
        \"sAddr\": \"3.3.3.1\",
        \"sPort\": \"3331\",
        \"dAddr\": \"3.3.3.2\",
        \"dPort\": \"3332\",
        \"fwdAddr\": null,
        \"fwdPort\": null,
        \"outIface\": \"eth31\",
        \"inIface\": \"eth32\",
        \"protocol\": \"udp\"
      },
      {
        \"type\": \"customer\",
        \"order\": 1,
        \"action\": \"allow\",
        \"sAddr\": \"1.1.1.1\",
        \"sPort\": \"1111\",
        \"dAddr\": \"1.1.1.2\",
        \"dPort\": \"1112\",
        \"fwdAddr\": null,
        \"fwdPort\": null,
        \"outIface\": \"eth11\",
        \"inIface\": \"eth12\",
        \"protocol\": \"tcp\"
      },
      {
        \"type\": \"customer\",
        \"order\": 2,
        \"action\": \"block\",
        \"sAddr\": \"2.2.2.1\",
        \"sPort\": \"2221\",
        \"dAddr\": \"1.1.1.2\",
        \"dPort\": \"2222\",
        \"fwdAddr\": null,
        \"fwdPort\": null,
        \"outIface\": \"eth21\",
        \"inIface\": \"eth22\",
        \"protocol\": \"tcp\"
      },
      {
        \"type\": \"customer\",
        \"order\": 3,
        \"action\": \"block\",
        \"sAddr\": \"3.3.3.1\",
        \"sPort\": \"3331\",
        \"dAddr\": \"3.3.3.2\",
        \"dPort\": \"3332\",
        \"fwdAddr\": null,
        \"fwdPort\": null,
        \"outIface\": \"eth31\",
        \"inIface\": \"eth32\",
        \"protocol\": \"udp\"
      },
      {
        \"type\": \"nVortex\",
        \"order\": 1,
        \"action\": \"forward\",
        \"sAddr\": null,
        \"sPort\": null,
        \"dAddr\": \"1.1.1.1\",
        \"dPort\": \"1112\",
        \"fwdAddr\": \"1.1.1.1\",
        \"fwdPort\": [\"1111\",\"1112\"],
        \"outIface\": \"eth11\",
        \"inIface\": \"eth12\",
        \"protocol\": \"tcp\"
      },
      {
        \"type\": \"nVortex\",
        \"order\": 2,
        \"action\": \"forward\",
        \"dPort\": [\"2221\",\"2222\"],
        \"fwdAddr\": \"2.2.2.2\",
        \"fwdPort\": null,
        \"inIface\": \"eth22\",
        \"protocol\": \"tcp\"
      },
      {
        \"type\": \"customer\",
        \"order\": 1,
        \"action\": \"forward\",
        \"sAddr\": null,
        \"sPort\": null,
        \"dAddr\": null,
        \"dPort\": \"80\",
        \"fwdAddr\": \"1.1.1.1\",
        \"fwdPort\": \"8080\",
        \"outIface\": null,
        \"inIface\": \"eth32\",
        \"protocol\": \"udp\"
      }
    ],
  \"rawRules\": [
	{
	  \"type\": \"customer\",
	  \"order\": 2,
	  \"rule\": \"<Plane_text_rule_in_iptables-save/iptables-restore_format>\"
	}
  ],
    \"pingStealth\": false,
    \"firewallIsOn\": true
  }",

  Fw = build_patterns_rules(jsone:decode(list_to_binary(FwCfgJson))),
  io:format("~p", [Fw]),
  file:write_file("fw.txt", Fw).