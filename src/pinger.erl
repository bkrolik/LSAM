%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright nexVortex, Inc. 2019
%%%
%%%  The copyright notice above does not evidence any
%%%  actual or intended publication of such source code.
%%%  The code contains nexVortex Confidential Restricted Information.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc Link state manager FSM
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 09-Jul-2018  Initial version
%%% 14-Aug-2018  Fixed an issue when link is up and it has no IP address.
%%%              Added LTE timer interval
%%% 21-Aug-2018  Removed periodical check if interface IP
%%% 06-Sep-2018  Some cosmetic issues were fixed
%%% 12-Oct-2018  When the pinger goes down and it has no peer, it should not delete default route
%%% 15-Oct-2018  Added configurable ping echo wait timeout
%%% 30-Oct-2018  GO UP and GO DOWN ping thresholds are now configurable
%%% 13-Jan-2019  Fix-on-fix of the issue from 12-Oct-2018
%%% 11-Mar-2019  Changes associated with getting rid of obsolete LSM config.
%%% 10-Oct-2019  Removed deleting default routing in case of switchover
%%% 15-Oct-2019  Added SCM2 notification via ZeroMQ about switchover events
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(pinger).
-author("rmikhailov").

-behaviour(gen_statem).

-include_lib("erlutil/include/log.hrl").
-include("lsam.hrl").

%% API
-export([start_link/1]).

%% gen_statem callbacks
-export([
%% API
  init/1,
  do_ping/4,
%  format_status/2,
%% States
  up/3,
  down/3,
  unknown/3,
  standby/3,
  recovering/3,
  set_timer/3,
%% OTP handlers
%  handle_event/4,
  terminate/3,
  code_change/4,
  callback_mode/0
]).

-define(SERVER, ?MODULE).

-define(HANDLE_COMMON,
  ?FUNCTION_NAME(T, C, D) -> handle_common(T, C, ?FUNCTION_NAME, D)).

%% pinger inter-processes events
-define(PEER_DOWN, peer_went_down).
-define(PEER_UP, peer_went_up).

%% LoopData map keys
-define(SOCKET, socket).
-define(TREF, tref).
-define(PONGS_IN_ROW, pongs_in_row).
-define(PANGS_IN_ROW, pangs_in_row).
-define(COND_TRIGGER, cond_trigger).

%%%===================================================================
%%% API
%%%===================================================================

%%--------------------------------------------------------------------
%% @doc
%% Creates a gen_statem process which calls Module:init/1 to
%% initialize. To ensure a synchronized start-up procedure, this
%% function does not return until Module:init/1 has returned.
%%
%% @spec start_link() -> {ok, Pid} | ignore | {error, Error}
%% @end
%%--------------------------------------------------------------------
start_link(#{?NAME := Name} = Options) ->
  gen_statem:start_link({local, proc_name:pv(?MODULE, list_to_binary(Name))}, ?MODULE, [Options], []).

%%%===================================================================
%%% gen_statem callbacks
%%%===================================================================

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Whenever a gen_statem is started using gen_statem:start/[3,4] or
%% gen_statem:start_link/[3,4], this function is called by the new
%% process to initialize.
%%
%% @spec init(Args) -> {CallbackMode, StateName, State} |
%%                     {CallbackMode, StateName, State, Actions} |
%%                     ignore |
%%                     {stop, StopReason}
%% @end
%%--------------------------------------------------------------------
init([]) ->
  {stop, "*** There is no pinger configuration ***"};

init([#{?NAME := Interface, ?PEER := Peer, ?WEIGHT := W} = Options]) ->
  process_flag(trap_exit, true),
  ?INFO("Pinger:: ~p is started with options:: ~p", [Interface, Options]),
  File = [?IPTAB_TRIGGER_PREFIX, Interface, ?IPTAB_TRIGGER_SUFIX],
  PeerName = proc_name:pv(?MODULE, list_to_binary(Peer)),
  LoopData = Options#{
    ?WEIGHT := integer_to_list(W),
    ?PEER := PeerName,     % peer pinger process name to send up/down events
    ?PEER_DOWN => undefined,
    ?PONGS_IN_ROW => 0,    % number of consecutive returned pings
    ?PANGS_IN_ROW => 0,    % number of lost pings in row
    ?COND_TRIGGER => File,  % file name of iptables condition match add-on trigger
    ?ECHO_WAIT_INTERVAL => application:get_env(?APP, ?ECHO_WAIT_INTERVAL, ?ECHO_WAIT_MS)
  },
  gen_statem:cast(proc_name:pv(?MODULE, list_to_binary(Interface)), set_timer),
  {ok, set_timer, LoopData}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% This function is called by a gen_statem when it needs to find out
%% the callback mode of the callback module.
%%
%% @spec callback_mode() -> atom().
%% @end
%%--------------------------------------------------------------------
callback_mode() ->
  [state_functions, state_enter].
%handle_event_function.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Called (1) whenever sys:get_status/1,2 is called by gen_statem or
%% (2) when gen_statem terminates abnormally.
%% This callback is optional.
%%
%% @spec format_status(Opt, [PDict, StateName, State]) -> term()
%% @end
%%--------------------------------------------------------------------
%%format_status(_Opt, [_PDict, _StateName, _Data]) ->
%%  Status = some_term,
%%  Status.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% There should be one instance of this function for each possible
%% state name.  If callback_mode is statefunctions, one of these
%% functions is called when gen_statem receives and event from
%% call/2, cast/2, or as a normal process message.
%%
%% @spec state_name(Event, From, State) ->
%%                   {next_state, NextStateName, NextState} |
%%                   {next_state, NextStateName, NextState, Actions} |
%%                   stop |
%%                   {stop, Reason :: term()} |
%%                   {stop, Reason :: term(), NewData :: data()} |
%%                   {stop_and_reply, Reason, Replies} |
%%                   {stop_and_reply, Reason, Replies, NewState} |
%%                   {keep_state, NewData :: data()} |
%%                   {keep_state, NewState, Actions} |
%%                   keep_state_and_data |
%%                   {keep_state_and_data, Actions}
%% @end
%%--------------------------------------------------------------------

%%% UNKNOWN - initial state
%% set ping timer for the primary interface pinger
set_timer(enter, _OldState, LoopData) ->
  {next_state, set_timer, LoopData};

set_timer(cast, set_timer, #{?IS_PRIMARY := true, ?NAME := Interface, ?IFADDR1 := IP, ?INTERVAL := Interval} = LoopData) ->
  {ok, IfIP} = inet:parse_address(IP),
  ahpp_consumer:subscribe(self(), [?INTERFACE_STATE_REQ]),
  case gen_icmp:open([], [{ip, IfIP}]) of
    {ok, Socket} ->
      ?INFO("Pinger:: ~p opened socket:: ~p, IP:: ~p, interval:: ~p", [Interface, Socket, IP, Interval]),
      {ok, TRef} = timer:send_interval(Interval, do_ping),
      {next_state, unknown, LoopData#{?SOCKET => Socket, ?TREF => TRef}};
    Reason ->
      ?ERROR("Interface:: ~p can not open gen_icmp socker, reason:: ~p", [Interface, Reason]),
      {stop, "*** ICMP socket was not opened ***"}
  end;

%% set timer for the secondary interface pinger
set_timer(cast, set_timer, #{?IS_PRIMARY := false, ?SBY_PING_INTERVAL := 0} = LoopData) ->
  ahpp_consumer:subscribe(self(), [?INTERFACE_STATE_REQ]),
  {next_state, standby, LoopData#{?SOCKET => undefined, ?TREF => undefined}};

set_timer(cast, set_timer, #{?IS_PRIMARY := false, ?SBY_PING_INTERVAL := SbyIntvl, ?NAME := Interface, ?IFADDR1 := IP} = LoopData) ->
  {ok, IfIP} = inet:parse_address(IP),
  ahpp_consumer:subscribe(self(), [?INTERFACE_STATE_REQ]),
  case gen_icmp:open([], [{ip, IfIP}]) of
    {ok, Socket} ->
      ?INFO("Standby pinger:: ~p opened socket:: ~p, IP:: ~p, interval:: ~p", [Interface, Socket, IP, SbyIntvl]),
      {ok, TRef} = timer:send_interval(SbyIntvl, do_ping),
      {next_state, standby, LoopData#{?SOCKET => Socket, ?TREF => TRef}};
    Reason ->
      ?ERROR("Interface:: ~p can not open gen_icmp socker, reason:: ~p", [Interface, Reason]),
      {stop, "*** ICMP socket was not opened ***"}
  end;

set_timer(EventType, Event, #{?NAME := Interface} = _LoopData) ->
  ?DEBUG("Pinger:: ~p posponed event:: {~p, ~p}", [Interface, EventType, Event]),
  {keep_state_and_data, postpone}.

%%--------------------------------------------------------------------
%%% UNKNOWN - initial state for the primary pinger, and it's transitional state for
unknown(cast, pang, #{?NAME := IF} = LoopData) ->
  ?INFO("Pinger:: ~p got PANG and goes DOWN", [IF]),
  mark_link_down(LoopData),
  {next_state, down, LoopData};

unknown(cast, pong, #{?PEER := undefined, ?NAME := IF, ?IS_PRIMARY := IsPrimary} = LoopData) ->
  ?INFO("Pinger:: ~p got PONG and goes UP", [IF]),
  mark_link_up(LoopData),
  %% send switchover event only once at startup in case of single pinger
  send_switchover_to_scm2(IF, IsPrimary),
  {next_state, up, LoopData};

unknown(cast, pong, #{?NAME := IF} = LoopData) ->
  ?INFO("Pinger:: ~p got PONG and goes UP", [IF]),
  mark_link_up(LoopData),
  {next_state, up, LoopData};

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%%% STANDBY initial state for standby link (weight of this link is greater then peer's one)

standby(enter, _, LoopData) ->
  ?INFO("Enter standby state: do mark_link_down"),
  mark_link_down(LoopData),
  {next_state, standby, LoopData};

standby(cast, ?PEER_DOWN, #{?NAME := IF, ?INTERVAL := Interval, ?TREF := TRef} = LoopData) ->
  ?INFO("Standby pinger:: ~p got PEER_DOWN", [IF]),
  timer:cancel(TRef),  % cancel STANDBY_PING_INTERVAL timer
  {ok, NewTRef} = timer:send_interval(Interval, do_ping),
  {next_state, unknown, LoopData#{?TREF := NewTRef, ?PEER_DOWN := true}};

standby(cast, pang, #{?NAME := IF}) ->
  ?INFO("Standby pinger:: ~p got PANG", [IF]),
  keep_state_and_data;

standby(cast, pong, #{?NAME := IF}) ->
  ?DEBUG("Standby pinger:: ~p got PONG", [IF]),
  keep_state_and_data;

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%%% UP state

up(cast, pang,
    #{?PANGS_IN_ROW := PangsToGoDown, ?PING_FAILURE_TO_GO_DOWN := PangsToGoDown, ?NAME := IF} = LoopData) ->
  ?INFO("Pinger:: ~p got PANG and goes DOWN", [IF]),
  mark_link_down(LoopData),
  {next_state, down, LoopData#{?PANGS_IN_ROW := PangsToGoDown + 1, ?PONGS_IN_ROW := 0}};

up(cast, pang,
    #{?PANGS_IN_ROW := Pa} = LoopData) ->
  {keep_state, LoopData#{?PANGS_IN_ROW := Pa + 1}};

up(cast, pong,
    #{} = LoopData) ->
  {keep_state, LoopData#{?PANGS_IN_ROW := 0}};

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%%% DOWN state

down(cast, pong, #{?NAME := _Name} = LoopData) ->
  ?INFO("Pinger:: ~p got PONG and goes RECOVERING", [_Name]),
  {next_state, recovering, LoopData#{?PONGS_IN_ROW := 1, ?PANGS_IN_ROW := 0}};

down(cast, pang, _LoopData) ->
  keep_state_and_data;

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%%% RECOVERING state

recovering(cast, pong,
    #{?PONGS_IN_ROW := PongsToGoUp, ?PING_SUCCESS_TO_GO_UP := PongsToGoUp, ?NAME := IF} = LoopData) ->
  ?INFO("Pinger:: ~p goes UP", [IF]),
  mark_link_up(LoopData),
  {next_state, up, LoopData#{?PANGS_IN_ROW := 0, ?PONGS_IN_ROW := PongsToGoUp + 1}};

recovering(cast, pong,
    #{?PONGS_IN_ROW := P} = LoopData) ->
  {keep_state, LoopData#{?PANGS_IN_ROW := 0, ?PONGS_IN_ROW := P + 1}};

recovering(cast, pang,
    #{?PANGS_IN_ROW := PangsToGoDown, ?PING_FAILURE_TO_GO_DOWN := PangsToGoDown, ?NAME := IF} = LoopData) ->
  ?INFO("Pinger:: ~p goes DOWN", [IF]),
  mark_link_down(LoopData),
  {next_state, down, LoopData#{?PANGS_IN_ROW := PangsToGoDown + 1, ?PONGS_IN_ROW := 0}};

recovering(cast, pang,
    #{?PONGS_IN_ROW := PongsToGoUp, ?PING_SUCCESS_TO_GO_UP := PongsToGoUp, ?PANGS_IN_ROW := P, ?NAME := IF} = LoopData) ->
  ?INFO("Pinger:: ~p goes UP", [IF]),
  mark_link_up(LoopData),
  {next_state, up, LoopData#{?PANGS_IN_ROW := P + 1, ?PONGS_IN_ROW := 0}};

recovering(cast, pang,
    #{?PANGS_IN_ROW := Pa, ?PONGS_IN_ROW := Po} = LoopData) ->
  {keep_state, LoopData#{?PANGS_IN_ROW := Pa + 1, ?PONGS_IN_ROW := Po + 1}};

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%% ?HANDLE_COMMON substitution calls this function (all state event)
-spec handle_common(atom()|{atom(), term()}, term(), atom(), #{}) ->
  keep_state_and_data | {keep_state, #{}} | {next_state, atom, #{}}.

handle_common(enter, _, StateName, LoopData) ->
  {next_state, StateName, LoopData};

handle_common(info, do_ping,
    _StateName, #{?PING_IP := Ip, ?SOCKET := Socket, ?ECHO_WAIT_INTERVAL := Intvl} = _LoopData) ->
  do_ping(self(), Socket, Ip, Intvl),
  keep_state_and_data;

handle_common(cast, ?PEER_UP, StateName,
    #{?IS_PRIMARY := false, ?SBY_PING_INTERVAL := 0, ?TREF := TRef, ?NAME := _Name} = LoopData)
  when StateName =/= standby andalso StateName =/= unknown ->
  ?INFO("Standby pinger:: ~p being in state:: ~p got PEER_UP and goes STANDBY state", [_Name, StateName]),
%%  mark_link_down(LoopData),
  timer:cancel(TRef),  % cancel default interval timer
  {next_state, standby, LoopData#{?TREF := undefined, ?PEER_DOWN := false}};

handle_common(cast, ?PEER_UP, StateName,
    #{?IS_PRIMARY := false, ?TREF := TRef, ?NAME := _Name, ?SBY_PING_INTERVAL := SbyIntvl} = LoopData)
  when StateName =/= standby andalso StateName =/= unknown ->
  ?INFO("Standby pinger:: ~p being in state:: ~p got PEER_UP and goes STANDBY state", [_Name, StateName]),
%%  mark_link_down(LoopData),
  timer:cancel(TRef),  % cancel default interval timer
  {ok, NewTRef} = timer:send_interval(SbyIntvl, do_ping),
  {next_state, standby, LoopData#{?TREF := NewTRef, ?PEER_DOWN := false}};

%% Suppress unappropriated link state events.
%%  e.g. ACTIVE link being in DOWN state or STANDBY link being in STANDBY state
%%  does not care if its peer link goes UP
handle_common(cast, ?PEER_UP, StateName, #{?NAME :=Interface} = LoopData) ->
  ?DEBUG("No-action event:PEER_UP for pinger:: ~p in state:'~p'", [Interface, StateName]),
  {keep_state, LoopData#{?PEER_DOWN := false}};

handle_common(cast, ?PEER_DOWN, StateName, #{?NAME := Interface} = LoopData) ->
  ?DEBUG("No-action event:PEER_DOWN for pinger:: ~p in state:'~p'", [Interface, StateName]),
  {keep_state, LoopData#{?PEER_DOWN := true}};

handle_common(info, {icmp, Pid, IP,_,_}, StateName, #{?NAME := Interface} = _LoopData) ->
  ?DEBUG("Unexpected ICMP event for pinger:: ~p in state:'~p' from:: ~p IP:: ~p",
    [Interface, StateName, Pid, IP]),
  keep_state_and_data;

handle_common(info, {received, ?INTERFACE_STATE_REQ, _Priority, JsonBinData} = Event, up,
    #{?IS_PRIMARY := true, ?NAME := IF} = _LoopData) ->
  ?INFO("SCM2 request:: ~p in state:: up", [Event]),
  respond_iface_state_to_scm2(IF, true, JsonBinData),
  keep_state_and_data;

handle_common(info, {received, ?INTERFACE_STATE_REQ, _Priority, JsonBinData} = Event, up,
    #{?NAME := IF} = _LoopData) ->
  ?INFO("SCM2 request:: ~p in state:: up", [Event]),
  respond_iface_state_to_scm2(IF, false, JsonBinData),
  keep_state_and_data;

handle_common(info, {received, ?INTERFACE_STATE_REQ, _Priority, JsonBinData} = Event, down,
    #{?PEER := undefined} = _LoopData) ->
  ?INFO("SCM2 request:: ~p in state:: down", [Event]),
  respond_iface_state_to_scm2(null, false, JsonBinData),
  keep_state_and_data;

handle_common(info, {received, ?INTERFACE_STATE_REQ, _Priority, JsonBinData} = Event, down,
    #{?PEER_DOWN := true} = _LoopData) ->
  ?INFO("SCM2 request:: ~p in state:: down", [Event]),
  respond_iface_state_to_scm2(null, false, JsonBinData),
  keep_state_and_data;

handle_common(EventType, Event, StateName, #{?NAME := Interface} = _LoopData) ->
  ?WARNING("UNEXPECTED EVENT for pinger:: ~p in state:'~p'::{~p, ~p}",
    [Interface, StateName, EventType, Event]),
  keep_state_and_data.

%%%%--------------------------------------------------------------------
%%%% @private
%%%% @doc
%%%%
%%%% If callback_mode is handle_event_function, then whenever a
%%%% gen_statem receives an event from call/2, cast/2, or as a normal
%%%% process message, this function is called.
%%%%
%%%% @spec handle_event(Event, StateName, Data) ->
%%%%                   {next_state, NextStateName, NextState} |
%%%%                   {next_state, NextStateName, NextState, Actions} |
%%%%                   {stop, Reason, NewState} |
%%%%         stop |
%%%%                   {stop, Reason :: term()} |
%%%%                   {stop, Reason :: term(), NewData :: data()} |
%%%%                   {stop_and_reply, Reason, Replies} |
%%%%                   {stop_and_reply, Reason, Replies, NewState} |
%%%%                   {keep_state, NewData :: data()} |
%%%%                   {keep_state, NewState, Actions} |
%%%%                   keep_state_and_data |
%%%%                   {keep_state_and_data, Actions}
%%%% @end
%%%%--------------------------------------------------------------------
%%handle_event(_EventType, _EventContent, _StateName, Data) ->
%%  NextStateName = the_next_state_name,
%%  {next_state, NextStateName, Data}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% This function is called by a gen_statem when it is about to
%% terminate. It should be the opposite of Module:init/1 and do any
%% necessary cleaning up. When it returns, the gen_statem terminates with
%% Reason. The return value is ignored.
%%
%% @spec terminate(Reason, StateName, Data) -> void()
%% @end
%%--------------------------------------------------------------------
terminate(_Reason, _StateName, #{?NAME := IF, ?TREF := undefined, ?SOCKET := undefined} = _LoopData) ->
  ?INFO("Pinger:: ~p is stoped. LSAM will be restarted.", [IF]),
  ahpp_consumer:unsubscribe(self()),
%%  lsam_sup:restart(),
  ok;

terminate(Reason, StateName, #{?NAME := IF, ?TREF := TRef, ?SOCKET := undefined} = _LoopData) ->
  ?INFO("Pinger:: ~p is terminated in state:: ~p with reason:: ~p", [IF, StateName, Reason]),
  timer:cancel(TRef),
  ahpp_consumer:unsubscribe(self()),
%%  mark_link_down(LoopData),
  ok;

terminate(Reason, StateName, #{?NAME := IF, ?TREF := TRef, ?SOCKET := Socket} = _LoopData) ->
  ?INFO("Pinger:: ~p is terminated in state:: ~p with reason:: ~p", [IF, StateName, Reason]),
  timer:cancel(TRef),
  gen_icmp:close(Socket),
  ahpp_consumer:unsubscribe(self()),
%%  mark_link_down(LoopData),
  ok.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Convert process state when code is changed
%%
%% @spec code_change(OldVsn, StateName, Data, Extra) ->
%%                   {ok, StateName, NewState}
%% @end
%%--------------------------------------------------------------------
code_change(_OldVsn, StateName, Data, _Extra) ->
  {ok, StateName, Data}.

%%%===================================================================
%%% Internal functions
%%%===================================================================

-spec do_ping(PingerPid :: pid(), Socket :: pid(), Ip :: string(), Timeout :: pos_integer()) -> ok.

do_ping(PingerPid, undefined, _Ip, _Timeout) ->   % the interface has no IP address
  gen_statem:cast(PingerPid, pang);

do_ping(PingerPid, Socket, Ip, Timeout) ->
  gen_statem:cast(PingerPid, ping(Socket, Ip, Timeout)).

%%--------------------------------------------------------------------

-spec ping(pid(), string(), pos_integer()) -> pong | pang.

ping(Socket, Ip, Timeout) ->
%  ?DEBUG("Ping socket:: ~p, address:: ~p", [Socket, Addr]),
  case gen_icmp:ping(Socket, [Ip], [{timeout, Timeout}]) of
    [{ok, _, _, _, _, _}] -> pong;
    [{error, _, _, _, _, _, _}] -> pang;
    [{error, _, _, _}] -> pang
  end.

%%--------------------------------------------------------------------
mark_link_up(#{?PEER := undefined, ?COND_TRIGGER := FileName, ?NAME := IF}) ->
%%  , ?GATEWAY := GwIP, ?WEIGHT := Weight}) ->
%%  route_up(IF, GwIP, Weight),
  file:write_file(FileName, "1"),
  send_status_to_scm2(IF, <<"up">>);

mark_link_up(#{?PEER := Peer, ?COND_TRIGGER := FileName, ?NAME := IF, ?IS_PRIMARY := IsPrimary}) ->
%%, ?GATEWAY := GwIP, ?WEIGHT := Weight}) ->
  gen_statem:cast(Peer, ?PEER_UP),
%%  route_up(IF, GwIP, Weight),
  file:write_file(FileName, "1"),
  os:cmd(?CONNTRACK_FLUSH),
  send_switchover_to_scm2(IF, IsPrimary),
  send_status_to_scm2(IF, <<"up">>).

%%--------------------------------------------------------------------
%% Do not delete default route if the pinger has no peer
mark_link_down(#{?PEER := undefined, ?NAME := IF}) ->
  send_status_to_scm2(IF, <<"down">>);

mark_link_down(#{?PEER := Peer, ?COND_TRIGGER := FileName, ?NAME := IF}) ->
%%, ?GATEWAY := GwIP}) ->
  gen_statem:cast(Peer, ?PEER_DOWN),
  file:write_file(FileName, "0"),
  send_status_to_scm2(IF, <<"down">>).
%%  route_down(GwIP).

%%--------------------------------------------------------------------
send_status_to_scm2(IF, Status) ->
  ahpp_producer:send(
    ?INTERFACES_STATUS_EVENT,
    jsone:encode([{<<"name">>, list_to_binary(IF)}, {<<"status">>, Status}])
  ).

send_switchover_to_scm2(IF, IsPrimary) ->
  ahpp_producer:send(
    ?SWITCHOVER_EVENT,
    jsone:encode([{<<"name">>, list_to_binary(IF)}, {<<"primary">>, IsPrimary}])
  ).

respond_iface_state_to_scm2(IF, IsPrimary, JsonBinData) when is_list(IF) ->
  respond_iface_state_to_scm2(list_to_binary(IF), IsPrimary, JsonBinData);
respond_iface_state_to_scm2(IF, IsPrimary, JsonBinData) ->
  #{<<"correlation">> := Correlation} = jsone:decode(JsonBinData),
  ahpp_producer:send(
    ?INTERFACES_STATE_RESP,
    jsone:encode([
      {<<"name">>, IF},
      {<<"primary">>, IsPrimary},
      {<<"correlation">>, Correlation}
    ])
  ).

%%route_up(_, undefined, _) -> ok;
%%route_up(IF, GwIP, Weight) ->
%%%%  os:cmd("ip route add default scope global via "++GwIP++" dev "++IF++" metric "++Weight).
%%  os:cmd(["ip route add default scope global via ", GwIP, " dev ", IF, " metric ", Weight, ";",  ?CONNTRACK_FLUSH]).
%%%%  os:cmd("ip route add default scope global via "++GwIP++" dev "++IF).
%%
%%route_down(undefined) -> ok;
%%route_down(GwIP) ->
%%  os:cmd(["ip route del default via ", GwIP]).
%%%%  os:cmd("ip route del default via "++GwIP++";" ++ ?CONNTRACK_FLUSH).

%%--------------------------------------------------------------------
