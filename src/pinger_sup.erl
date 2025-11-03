%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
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
%%% @doc WAN Interface Health Monitor Supervisor
%%%
%%% This supervisor manages pinger processes that monitor WAN interface health
%%% via ICMP ping. Uses simple_one_for_one strategy to dynamically create
%%% pinger processes for each configured WAN interface.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 19-Jul-2018  Initial version
%%% 27-Aug-2018  Added routing rules propagation
%%% 03-Sep-2018  Changed procedure of getting gateway IP
%%% 12-Sep-2018  Reworked/refactored procedures for getting configuration,
%%%              setting iptables and routing
%%% 01-Oct-2018  Reworked procedures of getting interface IP and its gateway IP
%%% 05-Oct-2018  Network configuration is moved out of pinger_sup:init() into netconfig gen_server
%%% 11-Mar-2019  Changes associated with getting rid of obsolete LSM config.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(pinger_sup).
-author("rmikhailov").

-behaviour(supervisor).

-include("log.hrl").
-include("lsam.hrl").

%% API
-export([
  start_link/0
  ,start_pinger/1
  ]).

%% Supervisor callbacks
-export([init/1]).

-define(SERVER, ?MODULE).

%%-define(CHILD_SPEC(Module, Args),
%%  {proc_name:pv(Module, Service), {Module, start_link, [Args]}, Restart, Shutdown, Type, [Module]}).

%%%===================================================================
%%% API functions
%%%===================================================================

-spec(start_link() ->
  {ok, Pid :: pid()} | ignore | {error, Reason :: term()}).
start_link() ->
  supervisor:start_link({local, ?SERVER}, ?MODULE, []).

%%--------------------------------------------------------------------

start_pinger(#{?NAME := Name} = Opts) ->
  Result = supervisor:start_child(?SERVER, [Opts]),
  ?INFO("pinger_sup started pinger:: ~p with result:: ~p", [Name, Result]),
  Result.

%%%===================================================================
%%% Supervisor callbacks
%%%===================================================================

-spec(init(Args :: term()) ->
  {ok, {SupFlags :: {RestartStrategy :: supervisor:strategy(),
    MaxR :: non_neg_integer(), MaxT :: non_neg_integer()},
    [ChildSpec :: supervisor:child_spec()]
  }} |
  ignore |
  {error, Reason :: term()}).

init([]) ->
  ?INFO("pinger_sup is started"),
  RestartStrategy = simple_one_for_one,
  MaxRestarts = 10,
  MaxRestartTime = 30,

  SupFlags = #{strategy => RestartStrategy, intensity => MaxRestarts, period => MaxRestartTime},

  Restart = permanent,
  Shutdown = 2000,
  Type = worker,

  PingerSpec = [
    #{id => pinger,
      start => {pinger, start_link, []},
      restart => Restart,
      shutdown => Shutdown,
      type => Type,
      modules => [pinger]} ],
  {ok, {SupFlags, PingerSpec}}.

%%%===================================================================
%%% Internal functions
%%%===================================================================



%%--------------------------------------------------------------------

