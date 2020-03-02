%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright nexVortex, Inc. 2018-2020
%%%
%%%  The copyright notice above does not evidence any
%%%  actual or intended publication of such source code.
%%%  The code contains nexVortex Confidential Restricted Information.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc
%%% This is the main supervisor that starts all modules/processes.
%%% It also setups hooks on DHCP client events, and provides API to restart/reload
%%% the application. It starts pinger_sup supervisor.
%%% @end
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date         Change
%%% -----------  ----------------------------
%%% 19-Jul-2018  Initial version
%%% 21-Aug-2018  Added a hook on dhclient events (e.g. IP addr is changed)
%%% 06-Sep-2018  Added a hook on if-up event
%%% 12-Sep-2018  Restart now can get gateway IP from DHCP hook
%%% 18-Sep-2018  apply_network_hooks/0 is extended with a stub for original lsm binary
%%% 01-Oct-2018  Updated apply_network_hooks/0 - removed manipulations with lsm_stub
%%% 09-Oct-2018  Changed the way of processing data from DHCP events.
%%% 15-Oct-2018  Returned the IF-UP hook to fix an issue when SCM overrides LSAM network config
%%% 31-Oct-2018  Added intermediate lsam_worker_sup for a better restart strategy handling
%%% 22-Jan-2019  Changed shutdown timer from 2000 to infinity for the supervisor child
%%% 06-Feb-2019  Added plumber gen-server child that reads network events from the named pipe
%%% 02-Mar-2019  Removed lsam_worker_sup. Changed restart/reload strategy
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(lsam_sup).

-behaviour(supervisor).

-include_lib("erlutil/include/log.hrl").
-include("lsam.hrl").

%% API
-export([
  start_link/0,
  restart/0,
  reload/1
]).

%% Supervisor callbacks
-export([init/1]).

-define(SERVER, ?MODULE).

%% Paths for the hook scripts (located at ../priv/) on DHCP client and network events
-define(DHCP_HOOK_NAME, "dhcp_lsam").
-define(DHCP_HOOK_DIR, "/etc/dhcp/dhclient-exit-hooks.d/").
-define(IF_UP_HOOK_NAME, "if-up_lsam").
-define(IF_UP_HOOK_DIR, "/etc/network/if-up.d/").
%%-define(LSM_INITD_DIR, "/etc/init.d/").
%%-define(LSM_STUB_NAME, "lsm_stub").   % script in priv/ dir that replaces original lsm binary


%%====================================================================
%% API functions
%%====================================================================

start_link() ->
  supervisor:start_link({local, ?SERVER}, ?MODULE, []).

reload(Msg) ->
  restart_pinger(),
  netconfig:reload(Msg).

restart() ->
  ?INFO("LSAM got request to restart"),
  supervisor:terminate_child(?SERVER, evnt_mgr),
  supervisor:terminate_child(?SERVER, mES),
  supervisor:terminate_child(?SERVER, netconfig),
  supervisor:terminate_child(?SERVER, pinger_sup),
  supervisor:restart_child(?SERVER, pinger_sup),
  supervisor:restart_child(?SERVER, evnt_mgr),
  supervisor:restart_child(?SERVER, mES),
  supervisor:restart_child(?SERVER, netconfig).

%%====================================================================
%% Supervisor callbacks
%%====================================================================

-spec(init(Args :: term()) ->
  {ok, {SupFlags :: {RestartStrategy :: supervisor:strategy(),
    MaxR :: non_neg_integer(), MaxT :: non_neg_integer()},
    [ChildSpec :: supervisor:child_spec()]
  }} |
  ignore |
  {error, Reason :: term()}).

init([]) ->
  ?INFO("LSAM_SUP IS STARTED"),

%% Copy network and DHCP client hook scripts to from ../priv to the default hook script location
  apply_network_hooks(),

  RestartStrategy = one_for_all,
  MaxRestarts = 10,
  MaxRestartTime = 30,

  SupFlags = #{
    strategy => RestartStrategy,
    period => MaxRestartTime,
    intensity => MaxRestarts
  },

  Restart = permanent,
  Shutdown = 2000,

  ChildSpec =  [
    #{
      id => pinger_sup,
      start => {pinger_sup, start_link, []},
      restart => Restart,
      shutdown => infinity,
      type => supervisor,
      modules => [pinger_sup]
    },
    #{
      id => evnt_mgr,
      start => {evnt_mgr, start_link, []},
      restart => Restart,
      shutdown => Shutdown,
      type => worker,
      modules => [evnt_mgr]
    },
    #{
      id => mES,
      start => {mES, start_link, []},
      restart => Restart,
      shutdown => Shutdown,
      type => worker,
      modules => [mES]
    },
    #{
      id => netconfig,
      start => {netconfig, start_link, []},
      restart => Restart,
      shutdown => Shutdown,
      type => worker,
      modules => [netconfig]
    }
  ],

  {ok, {SupFlags, ChildSpec}}.

%%====================================================================
%% Internal functions
%%====================================================================

%% Create a symlinks on hook-scripts in ./priv/ to /etc/dhcp/dhclient-exit-hooks.d/ and /etc/network/if-up.d/
apply_network_hooks() ->
  {ok, AppName} = application:get_application(self()),
  PrivPath = code:priv_dir(AppName),
  file:delete([?DHCP_HOOK_DIR, "lsam"]),
  Result2 = file:make_symlink(filename:join([PrivPath, ?DHCP_HOOK_NAME]), [?DHCP_HOOK_DIR, "lsam"]),
  ?INFO("LSAM DHCP hook is applied:: ~p", [Result2]),
  IfUpHook = filename:join([PrivPath, ?IF_UP_HOOK_NAME]),
  ok = file:change_mode(IfUpHook, 8#00755),
  file:delete([?IF_UP_HOOK_DIR, "lsam"]),
  Result3 = file:make_symlink(IfUpHook, [?IF_UP_HOOK_DIR, "lsam"]),
  ?INFO("LSAM IF-UP hook is applied:: ~p", [Result3]).

%%--------------------------------------------------------------------
restart_pinger() ->
  supervisor:terminate_child(?SERVER, pinger_sup),
  supervisor:restart_child(?SERVER, pinger_sup).

%%--------------------------------------------------------------------
