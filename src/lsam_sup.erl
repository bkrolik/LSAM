%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc Main Application Supervisor
%%% 
%%% This is the top-level supervisor for the nveLSAM application. It manages the
%%% lifecycle of all child processes and implements a one_for_all restart strategy.
%%%
%%% Responsibilities:
%%% - Starts all core modules (netconfig, event manager, pinger supervisor, mES)
%%% - Installs DHCP client hooks for dynamic configuration updates
%%% - Installs network interface up/down event hooks
%%% - Provides API for application restart and reload operations
%%% - Implements supervisor behavior with appropriate restart strategies
%%%
%%% Child Processes:
%%% - pinger_sup: Supervisor for WAN interface health monitoring processes
%%% - evnt_mgr: Event manager for DHCP and management system communication
%%% - mES: Managed Enhanced Services configuration module
%%% - netconfig: Core network configuration and routing module
%%%
%%% @end
%%%
%%% Originally developed for commercial SD-WAN solution (2018-2020).
%%% Shared for portfolio and demonstration purposes only.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(lsam_sup).

-behaviour(supervisor).

-include("log.hrl").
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

%% Copy network and DHCP client hook scripts from ../priv to the default hook locations.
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

%% Create symlinks for the hook scripts located in ./priv/ into /etc/dhcp/dhclient-exit-hooks.d/ and /etc/network/if-up.d/.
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
