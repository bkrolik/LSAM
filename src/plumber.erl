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

-module(plumber).
-author("rmikhailov").

-behaviour(gen_server).

-include_lib("erlutil/include/log.hrl").
-include("lsam.hrl").

%% API
-export([
  start_link/0,
  reply/1
]).

%% gen_server callbacks
-export([init/1,
  handle_call/3,
  handle_cast/2,
  handle_info/2,
  terminate/2,
  code_change/3]).

-export_type([reply_msg/0, reload_req/0]).

-define(SERVER, ?MODULE).

-type state() :: #{
  ?PIPE_IN => string(),  % pipe-in file name
  ?PIPE_OUT => string(), % pipe-out file name
  ?FIFO_IN => port(),    % port ref to the named pipe
  ?FIFO_OUT => port()    % port ref to the named pipe
}.

-type reply_msg() :: #{
  ?RESPONSE => ?ACK | ?CONFIG_ERROR | ?IPTABLES_ERROR | undefined,
  ?RELOAD_REQ_ID => string()
}.
-type reload_req() :: #{
  ?TAG := dhcp() | ?IF_UP | ?RELOAD,
  ?REASON => string(),
  name() => interface(),
  gateway() => ip_address(),
  ?RELOAD_REQ_ID => string() | undefined
}.

%%%===================================================================
%%% API
%%%===================================================================

%%--------------------------------------------------------------------
%% @doc
%% Starts the server
%%
%% @end
%%--------------------------------------------------------------------
-spec(start_link() ->
  {ok, Pid :: pid()} | ignore | {error, Reason :: term()}).
start_link() ->
  gen_server:start_link({local, ?SERVER}, ?MODULE, [], []).

%%--------------------------------------------------------------------
-spec(reply(Msg) -> ok when
  Msg :: #{
    ?RESPONSE => ?ACK | ?CONFIG_ERROR | ?IPTABLES_ERROR | undefined,
    ?RELOAD_REQ_ID => string()
  }).
reply(Msg) ->
  gen_server:cast(?SERVER, {plumber_reply, Msg}).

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
-spec(init(Args :: term()) ->
  {ok, State :: state()} | {ok, State :: state(), timeout() | hibernate} |
  {stop, Reason :: term()} | ignore).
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
    ?FIFO_OUT => undefined
  },
  {ok, State}.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Handling call messages
%%
%% @end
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
%% @private
%% @doc
%% Handling cast messages
%%
%% @end
%%--------------------------------------------------------------------
-spec(handle_cast(Request :: term(), State :: state()) ->
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), NewState :: state()}).
handle_cast(plumber_open_pipe,
    #{?PIPE_IN := PipeInName, ?FIFO_IN := FifoIn,
      ?PIPE_OUT := PipeOutName, ?FIFO_OUT := FifoOut} = State) ->
  ?DEBUG("plumber state:: ~p", [State]),
  NewFifoIn = open_pipe(PipeInName, FifoIn),
  NewFifoOut = open_pipe(PipeOutName, FifoOut),
  {noreply, State#{?FIFO_IN := NewFifoIn, ?FIFO_OUT := NewFifoOut}};

%%-------------------------------
handle_cast({plumber_reply, Msg}, #{?FIFO_OUT := FifoOut} = State) ->
  ?DEBUG("plumber_reply:: ~p, State:: ~p", [Msg, State]),
  reply(Msg, FifoOut),
  {noreply, State};

%%-------------------------------
handle_cast({plumber_action, ["DHCP", Reason, Interface, GatewayIP]}, State) ->
  ?DEBUG("plumber_action, State:: ~p", [State]),
  Request = #{
    ?TAG => ?DHCP,
    ?REASON => Reason,
    ?NAME => Interface,
    ?GATEWAY => GatewayIP},
  lsam_sup:reload(Request),
  {noreply, State};

handle_cast({plumber_action, ["DHCP", Reason, Interface]}, State) ->
  ?DEBUG("plumber_action, State:: ~p", [State]),
  Request = #{
    ?TAG => ?DHCP,
    ?REASON => Reason,
    ?NAME => Interface},
  lsam_sup:reload(Request),
  {noreply, State};

handle_cast({plumber_action, ["IF-UP", Interface]}, State) ->
  ?DEBUG("plumber_action, State:: ~p", [State]),
  Request = #{
    ?TAG => ?IF_UP,
    ?NAME => Interface},
  lsam_sup:reload(Request),
  {noreply, State};

handle_cast({plumber_action, ["IPTABLES-RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_action, State:: ~p", [State]),
  Request = #{
    ?TAG => ?RELOAD,
    ?RELOAD_REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {noreply, State};

handle_cast({plumber_action, ["CONFIG-RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_action, State:: ~p", [State]),
  Request = #{
    ?TAG => ?RELOAD,
    ?RELOAD_REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {noreply, State};

handle_cast({plumber_action, ["RELOAD", ReqId]}, State) ->
  ?DEBUG("plumber_action, State:: ~p", [State]),
  Request = #{
    ?TAG => ?RELOAD,
    ?RELOAD_REQ_ID => ReqId},
  lsam_sup:reload(Request),
  {noreply, State};

handle_cast(Request, State) ->
  ?WARNING("GOT UNEXPECTED REQUEST:: ~p, State:: ~p", [Request, State]),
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
-spec(handle_info(Info :: timeout() | term(), State :: state()) ->
  {noreply, NewState :: state()} |
  {noreply, NewState :: state(), timeout() | hibernate} |
  {stop, Reason :: term(), NewState :: state()}).
handle_info({FifoIn, {data, Data}}, #{?FIFO_IN := FifoIn} = State) ->
  ?INFO("pipe-in data:: ~p", [Data]),
  gen_server:cast(?SERVER, {plumber_action, string:lexemes(Data, [$\s,$\n])}),
  {noreply, State};

handle_info(Info, State) ->
  ?WARNING("GOT UNEXPECTED EVENT:: ~p", [Info]),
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
-spec(terminate(Reason :: (normal | shutdown | {shutdown, term()} | term()),
    State :: state()) -> term()).
terminate(_Reason, #{?FIFO_IN := FifoIn, ?FIFO_OUT := FifoOut}) ->
  fifo_close(FifoIn),
  fifo_close(FifoOut),
  ok.

%%--------------------------------------------------------------------
%% @private
%% @doc
%% Convert process state when code is changed
%%
%% @spec code_change(OldVsn, State, Extra) -> {ok, NewState}
%% @end
%%--------------------------------------------------------------------
-spec(code_change(OldVsn :: term() | {down, term()}, State :: state(),
    Extra :: term()) ->
  {ok, NewState :: state()} | {error, Reason :: term()}).
code_change(_OldVsn, State, _Extra) ->
  {ok, State}.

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
-spec(reply(Msg :: reply_msg(), Fifo :: port()) -> true).
reply(#{?RELOAD_REQ_ID := undefined},_) -> true;

reply(_, undefined) ->
?WARNING("CANNOT REPLY: THERE IS NO pipe-out"), true;

reply(#{?RESPONSE := Response, ?RELOAD_REQ_ID := RequestId}, Fifo) ->
  port_command(Fifo, list_to_binary([Response, " ", RequestId, "\n"])).

%%--------------------------------------------------------------------
