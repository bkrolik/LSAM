%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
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
%%% @doc LSAM Application Module
%%%
%%% OTP application behavior implementation for the nveLSAM (Network Virtual 
%%% Edge Link State and Aggregation Manager) application. This module handles
%%% application startup and shutdown in the Erlang/OTP supervision tree.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-module(lsam_app).

-behaviour(application).

%% Application callbacks
-export([start/2, stop/1]).

%%====================================================================
%% API
%%====================================================================

start(_StartType, _StartArgs) ->
    lsam_sup:start_link().

%%--------------------------------------------------------------------
stop(_State) ->
    ok.

%%====================================================================
%% Internal functions
%%====================================================================
