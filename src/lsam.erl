%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright nexVortex, Inc. 2019
%%%
%%%  The copyright notice above does not evidence any
%%%  actual or intended publication of such source code.
%%%  The code contains nexVortex Confidential Restricted Information.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc This is an erlang port to a named pipe. There are 2 pipe opened- "in" and "out".
%%%       The network hook scripts use the in pipe to communicate to LSAM about network
%%%       events (DHCP, IF-UP).
%%%       LSAM also gets request "IPTABLES-RELOAD" from SCM2 to reload its config, and
%%%       it replies back over the out pipe.
%%% @end
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 29-Jan-2019  Initial version
%%% 11-Feb-2019  Added "out" pipe to respond back on SCM2 events
%%% 02-Feb-2019  Enhanced reply back to out pipe
%%% 11-Mar-2019  Changes associated with getting rid of obsolete LSM config.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(lsam).

-behaviour(gen_statem).

-include_lib("erlutil/include/log.hrl").
-include("lsam.hrl").

%% API
-export([
  start_link/0,
  reply/1
]).

%% gen_statem callbacks
-export([
  init/1,
  terminate/3,
  code_change/4,
  callback_mode/0,
  % state names:
  plumber_set/3,
  plumber_ready/3,
  plumber_in_progress/3
]).

-define(SERVER, ?MODULE).

-define(HANDLE_COMMON,
  ?FUNCTION_NAME(T, C, D) -> handle_common(T, C, ?FUNCTION_NAME, D)).

-type state() :: #{
?PIPE_IN => string(),  % pipe-in file name
?PIPE_OUT => string(), % pipe-out file name
?FIFO_IN => port(),    % port ref to the named pipe
?FIFO_OUT => port()    % port ref to the named pipe
}.

%%%===================================================================
%%% API
%%%===================================================================
-spec(reply(Msg) -> ok when
  Msg :: ?ACK | ?CONFIG_ERROR | ?IPTABLES_ERROR | undefined).
reply(Msg) ->
  gen_server:cast(?SERVER, {plumber_reply, Msg}).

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
  ?INFO("plumber is started"),
  PipeInName = application:get_env(?APP, pipe_in_name, ?PIPE_IN_NAME),
  PipeOutName = application:get_env(?APP, pipe_out_name, ?PIPE_OUT_NAME),
  gen_server:cast(?SERVER, plumber_open_pipe),
  State = #{
    ?PIPE_IN => PipeInName,
    ?PIPE_OUT => PipeOutName,
    ?FIFO_IN => undefined,
    ?FIFO_OUT => undefined,
    ?REQ_ID => undefined
  },
  {ok, plumber_set, State}.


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
plumber_set(cast, plumber_open_pipe,
    #{?PIPE_IN := PipeInName, ?FIFO_IN := FifoIn,
      ?PIPE_OUT := PipeOutName, ?FIFO_OUT := FifoOut} = State) ->
  ?DEBUG("plumber state:: ~p", [State]),
  NewFifoIn = open_pipe(PipeInName, FifoIn),
  NewFifoOut = open_pipe(PipeOutName, FifoOut),
  {next_state, plumber_ready, State#{?FIFO_IN := NewFifoIn, ?FIFO_OUT := NewFifoOut}};

?HANDLE_COMMON.

%%-------------------------------
plumber_ready(cast, {plumber_request, ["DHCP", Reason, Interface, GatewayIP]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
    ?TAG => ?DHCP,
    ?REASON => Reason,
    ?NAME => Interface,
    ?GATEWAY => GatewayIP},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := undefined}};

plumber_ready(cast, {plumber_request, ["DHCP", Reason, Interface]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
    ?TAG => ?DHCP,
    ?REASON => Reason,
    ?NAME => Interface},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := undefined}};

plumber_ready(cast, {plumber_request, ["IF-UP", Interface]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
    ?TAG => ?IF_UP,
    ?NAME => Interface},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := undefined}};

plumber_ready(cast, {plumber_request, ["IPTABLES-RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
    ?TAG => ?RELOAD,
    ?REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := ReqId}};

plumber_ready(cast, {plumber_request, ["CONFIG-RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
    ?TAG => ?RELOAD,
    ?REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := ReqId}};

plumber_ready(cast, {plumber_request, ["RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
    ?TAG => ?RELOAD,
    ?REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := ReqId}};

?HANDLE_COMMON.

%%-------------------------------
plumber_in_progress(cast, {plumber_request, ["RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_request, State:: ~p", [State]),
  Request = #{
  ?TAG => ?RELOAD,
  ?REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {next_state, plumber_in_progress, State#{?REQ_ID := ReqId}};

?HANDLE_COMMON.

%%--------------------------------------------------------------------

%% HANDLE_COMMON substitution calls this function (all state event)
-spec handle_common(atom()|{atom(), term()}, term(), atom(), #{}) ->
  keep_state_and_data | {keep_state, #{}} | {next_state, atom, #{}}.

handle_common(info, {FifoIn, {data, Data}}, _StateName, #{?FIFO_IN := FifoIn} = _State) ->
  ?INFO("pipe-in data:: ~p in state: plumber_ready", [Data]),
  gen_statem:cast(?SERVER, {plumber_request, string:lexemes(Data, [$\s,$\n])}),
  keep_state_and_data;

handle_common(EventType, Event, StateName, #{?NAME := Interface} = _State) ->
  ?WARNING("Unexpected event:{~p, ~p} for pinger:: ~p in state:'~p'",
    [EventType, Event, Interface, StateName]),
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
-spec(fifo_close(port()) -> ok).
fifo_close(Fifo) ->
  try erlang:port_close(Fifo) of
    _ -> ok
  catch
    _:_ -> ok
  end.

%%--------------------------------------------------------------------
-spec(open_pipe(PipeName, Fifo) -> port() when
  PipeName :: string(),
  Fifo :: port() | undefined).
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

