%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @copyright nexVortex, Inc. 2018
%%%
%%%  The copyright notice above does not evidence any
%%%  actual or intended publication of such source code.
%%%  The code contains nexVortex Confidential Restricted Information.
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%% @doc lager shortcuts definitions
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%
%%%
%%%       MODIFICATION HISTORY:
%%%
%%% Date        Engineer            Change
%%% ----------- -----------------   ----------------------------
%%% 09-Jul-2018 Ruslan Mikhailov    Initial version
%%%
%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%

-author("rmikhailov").

%%%===================================================================
%%% LOGGING
%%%===================================================================
-define(DEBUG(Fmt), lager:debug(Fmt)).
-define(DEBUG(Fmt, Args), lager:debug(Fmt, Args)).

-define(INFO(Fmt), lager:info(Fmt)).
-define(INFO(Fmt, Args), lager:info(Fmt, Args)).

-define(NOTICE(Fmt), lager:notice(Fmt)).
-define(NOTICE(Fmt, Args), lager:notice(Fmt, Args)).

-define(WARNING(Fmt), lager:warning(Fmt)).
-define(WARNING(Fmt, Args), lager:warning(Fmt, Args)).

-define(ERROR(Fmt), lager:error(Fmt)).
-define(ERROR(Fmt, Args), lager:error(Fmt, Args)).

-define(CRITICAL(Fmt), lager:critical(Fmt)).
-define(CRITICAL(Fmt, Args), lager:critical(Fmt, Args)).

-define(ALERT(Fmt), lager:alert(Fmt)).
-define(ALERT(Fmt, Args), lager:alert(Fmt, Args)).

-define(EMERGENCY(Fmt), lager:emergency(Fmt)).
-define(EMERGENCY(Fmt, Args), lager:emergency(Fmt, Args)).
%%%===================================================================
