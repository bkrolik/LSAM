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
%%% @doc This is an erlang port to a named pipe. There are 2 pipe opened- "in" and "out".
%%%       The network hook scripts use the in pipe to communicate to LSAM about network
%%%       events (DHCP, IF-UP).
%%%       LSAM also gets "reload" request from SCM2 via ZeroMQ to reload its config, and
%%%       it replies back with a result of applying the new config by netconfig server.
%%% @end
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 18-Sep-2019  Initial version
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(evnt_mgr).

-behaviour(gen_statem).

-include("log.hrl").
-include("lsam.hrl").

%% API
-export([
  start_link/0,
  send_response/1,
  netconfig_started/0
]).

%% gen_statem callbacks
-export([
  init/1,
  terminate/3,
  code_change/4,
  callback_mode/0,
  % state names:
  ready/3,
  busy/3
]).

-define(SERVER, ?MODULE).

-define(HANDLE_COMMON,
  ?FUNCTION_NAME(T, C, D) -> handle_common(T, C, ?FUNCTION_NAME, D)).

%%-type reload_req() :: #{
%%      ?REASON => string(),
%%      name() => interface(),
%%      gateway() => ip_address()
%%}.


%%%===================================================================
%%% API
%%%===================================================================
-spec send_response(Response) -> ok when
  Response :: string() | undefined.
send_response(Response) ->
  gen_statem:cast(?SERVER, {evnt_mgr_response, Response}).

%%--------------------------------------------------------------------
netconfig_started() ->
  gen_statem:cast(?SERVER, netconfig_started).

%%--------------------------------------------------------------------
%% @doc
%% Creates a gen_statem process which calls Module:init/1 to
%% initialize. To ensure a synchronized start-up procedure, this
%% function does not return until Module:init/1 has returned.
%%
%% @spec start_link() -> {ok, Pid} | ignore | {error, Error}
%% @end
%%--------------------------------------------------------------------
start_link() ->
  gen_statem:start_link({local, ?SERVER}, ?MODULE, [], []).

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
  process_flag(trap_exit, true),
  ?INFO("EVNT_MGR IS STARTED"),
  PipeOutName = application:get_env(?APP, pipe_out_name, ?PIPE_OUT_NAME),
  PipeInName = application:get_env(?APP, pipe_in_name, ?PIPE_IN_NAME),
  FifoOut = open_pipe(PipeOutName, undefined),
  FifoIn = open_pipe(PipeInName, undefined),
  ahpp_consumer:subscribe(self(), [?NETCONFIG_RELOAD, ?SVC_DEF_RELOAD]),
  State = #{
    ?RESPONSE_TYPE => undefined,
    ?REVISION_ID => undefined,
    ?PIPE_IN => PipeInName,
    ?FIFO_OUT => FifoOut,
    ?FIFO_IN => FifoIn
  },
  {ok, busy, State}.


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
  state_functions.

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
%%                   {stop, Reason, NewState} |
%%    				 stop |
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

ready(cast, {pipe_event, ["DHCP", Reason, Interface, GatewayIP]}, State) ->
  ?DEBUG("pipe_event, State:: ~p", [State]),
  Request = #{
    ?REASON => Reason,
    ?NAME => Interface,
    ?GATEWAY => GatewayIP
  },
  lsam_sup:reload(Request),
  {next_state, busy, State};

ready(cast, {pipe_event, ["DHCP", Reason, Interface]}, State) ->
  ?DEBUG("pipe_event, State:: ~p", [State]),
  Request = #{
    ?REASON => Reason,
    ?NAME => Interface
  },
  lsam_sup:reload(Request),
  {next_state, busy, State};

ready(cast, {pipe_event, ["IF-UP", Interface]}, State) ->
  ?DEBUG("pipe_event, State:: ~p", [State]),
  Request = #{?NAME => Interface},
  lsam_sup:reload(Request),
  {next_state, busy, State};

ready(cast, {pipe_event, ["RESTART", RevisionId]}, State) ->
  ?DEBUG("scm_event, State:: ~p", [State]),
  lsam_sup:reload(reload),
  {next_state, busy, State#{?REVISION_ID := RevisionId}};

ready(cast, {pipe_event, ["RELOAD", RevisionId]}, State) ->
  ?DEBUG("scm_event, State:: ~p", [State]),
  lsam_sup:reload(reload),
  {next_state, busy, State#{?REVISION_ID := RevisionId}};

%%-------------------------------
%%
ready(info, {FifoIn, {data, Data}}, #{?FIFO_IN := FifoIn} = State) ->
  ?INFO("pipe-in data:: ~p in state: evnt_mgr_ready", [Data]),
  gen_statem:cast(?SERVER, {pipe_event, string:lexemes(Data, [$\s,$\n])}),
  {keep_state, State#{?REVISION_ID := undefined, ?RESPONSE_TYPE := pipe}};

ready(info, {received, ?NETCONFIG_RELOAD, _Priority, JsonBinData} = Event, State) ->
  ?INFO("SCM2 request:: ~p in state:: ready", [Event]),
  JsonData = jsone:decode(JsonBinData),
  RevisionId = maps:get(?REVISION_ID, JsonData),
  lsam_sup:reload(reload),
  {next_state, busy, State#{?REVISION_ID := RevisionId, ?RESPONSE_TYPE := ?NETCONFIG_STATUS}};

ready(info, {received, ?SVC_DEF_RELOAD, _Priority, JsonBinData} = Event, State) ->
  ?INFO("SCM2 request:: ~p in state:: ready", [Event]),
  JsonData = jsone:decode(JsonBinData),
  RevisionId = maps:get(?REVISION_ID, JsonData),
  mES:reload(),
  {next_state, busy, State#{?REVISION_ID := RevisionId, ?RESPONSE_TYPE := ?SVC_DEF_STATUS}};

?HANDLE_COMMON.

%%-------------------------------
busy(cast, netconfig_started, #{?REVISION_ID := undefined} = State) ->
  ?DEBUG("scm_event, State:: ~p", [State]),
  {ok, RevisionId} = file:read_file(?REVISION_FILE),
  {next_state, busy, State#{?REVISION_ID := RevisionId, ?RESPONSE_TYPE := ?NETCONFIG_STATUS}};

busy(info, Event, State) ->
  ?DEBUG("Posponed event:: ~p; State:: ~p", [Event, State]),
  {keep_state_and_data, postpone};

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%% HANDLE_COMMON substitution calls this function (all state event)
-spec handle_common(atom()|{atom(), term()}, term(), atom(), #{}) ->
  keep_state_and_data | {keep_state, #{}} | {next_state, atom, #{}}.

handle_common(cast, {evnt_mgr_response,_} = Res, StateName, #{?REVISION_ID := undefined} = State) ->
  ?DEBUG("Got response:: ~p in state:: ~p that has no corresponding request ID", [Res, StateName]),
  {next_state, ready, State};

handle_common(cast, {evnt_mgr_response, Res}, StateName,
    #{?RESPONSE_TYPE := pipe, ?REVISION_ID := Rev, ?FIFO_OUT :=FifoOut} = State) ->
  ?INFO("Got response:: ~p in state:: ~p request ID:: ~p", [Res, StateName, Rev]),
  reply(FifoOut, Res, Rev),
  {next_state, ready, State#{?REVISION_ID := undefined, ?RESPONSE_TYPE := undefined}};

handle_common(cast, {evnt_mgr_response, Result}, StateName,
    #{?REVISION_ID := Rev, ?RESPONSE_TYPE := ResType} = State) ->
  ?INFO("Got response:: ~p in state:: ~p request ID:: ~p", [Result, StateName, Rev]),
  ahpp_producer:send(
    ResType,
    jsone:encode([{?STATUS, list_to_binary(Result)}, {?REVISION_ID, Rev}])),
  {next_state, ready, State#{?REVISION_ID := undefined, ?RESPONSE_TYPE := undefined}};

handle_common(EventType, Event, StateName, _State) ->
  ?WARNING("Unexpected event:: {~p, ~p} in state:'~p'", [EventType, Event, StateName]),
  keep_state_and_data.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% This function is called by a gen_statem when it is about to
%% terminate. It should be the opposite of Module:init/1 and do any
%% necessary cleaning up. When it returns, the gen_statem terminates with
%% Reason. The return value is ignored.
%%
%% @spec terminate(Reason, StateName, State) -> void()
%% @end
%%--------------------------------------------------------------------
terminate(_Reason, _StateName, #{?FIFO_IN := FifoIn, ?FIFO_OUT := FifoOut}) ->
  ahpp_consumer:unsubscribe(self()),
  fifo_close(FifoIn),
  fifo_close(FifoOut),
  ok.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Convert process state when code is changed
%%
%% @spec code_change(OldVsn, StateName, State, Extra) ->
%%                   {ok, StateName, NewState}
%% @end
%%--------------------------------------------------------------------
code_change(_OldVsn, StateName, State, _Extra) ->
  {ok, StateName, State}.

%%%===================================================================
%%% Internal functions
%%%===================================================================
-spec fifo_close(port()) -> ok.

fifo_close(Fifo) ->
  try erlang:port_close(Fifo) of
    _ -> ok
  catch
    _:_ -> ok
  end.

%%--------------------------------------------------------------------
-spec open_pipe(PipeName, Fifo) -> port() when
      PipeName :: string(),
      Fifo :: port() | undefined.

open_pipe(PipeName, Fifo) ->
  case filelib:wildcard(PipeName) of  % check if the pipe exists
    [] ->
      os:cmd(["mkfifo ", PipeName]),
      open_port(PipeName, [eof]);
    _ ->
      case filelib:is_regular(PipeName) of % check if the file is a regular file
        true  ->    % it is not a pipe
          file:delete(PipeName),
          open_pipe(PipeName, Fifo);
        false ->
          case Fifo of
            undefined -> open_port(PipeName, [eof]);
            _         -> Fifo
          end
      end
  end.

%%--------------------------------------------------------------------
-spec reply(Fifo, Response, RevisionId) -> ok when
      Fifo :: port(),
      Response :: string(),
      RevisionId :: string() | undefined.

reply(_,_,undefined = _RevisionId) -> ok;

reply(undefined = _Fifo,_,_) ->
  ?WARNING("CANNOT REPLY: THERE IS NO pipe-out"), ok;

reply(Fifo, Response, RevisionId) ->
  port_command(Fifo, list_to_binary([Response, " ", RevisionId, "\n"])), ok.

%%--------------------------------------------------------------------


