%%%-------------------------------------------------------------------
%% @copyright 2017 nexVortex, Inc
%% @author Anatoly Rodionov <arodionov@nexvortex.com>
%%
%% @doc common helpers
%% @end
%%%-------------------------------------------------------------------

-module(utils).
-vsn(1.0).

%-----------------------------------------------------------------------------------------------
% -include("comp_options.hrl").

% -compile(?HIPE).
-compile({inline, [ip_incr_check_sum_16/3, swing_around_16/1]}).

%-----------------------------------------------------------------------------------------------
%% calculates bitwise complement value of 16 bits integer
-define(B_C_16(X), (X bxor 16#FFFF) band 16#FFFF).

%% calculates one's complement sum of 16 bit numbers
-define(ADD_C_16(X, Y), swing_around_16(X + Y)).

%-----------------------------------------------------------------------------------------------
%%-export([mk_interface_info/1, ip_to_string/1]).
-export([cmd/1, run_script/1, get_cpu_id/1]).
-export([arping/2, neighbors/0, is_lte/1, is_lte/2, find_lte/0]). 
-export([mk_ipv4/1, ipv4_to_int/1, ipv4_to_string/1, ipv4_address_to_string/1, iplst_to_int/1, int_to_ipv4/1]).
-export([get_interface_address/1, get_address_interface/1
%%    , mk_socket_info/1, mk_socket_info/2, mk_socket_info_name/1
]).
-export([start_raw_socket/2, mac_to_hex/1, mac_to_integer/1, mac_to_int/1]).
-export([fformat/1, fformat/2]).
-export([timestamp_to/0, timestamp_to/1, timestamp_to/2]).
-export([to_string/1, mk_lst/2]).
-export([repeat/2, repeat/3, find_index/2]).
-export([ip_incr_check_sum_32/3, ip_incr_check_sum_ipv4/3]).
-export([registered_name/1]).
-export([xcrypto/2, procrust/2, unzip/1]).
-export([is_same_list/2, send_foreach/2]).
-export([heart_get_cmd/0, heart_clear_cmd/0]).
-export([n_of_ones/1, subnet_mask_to_one_number_notation/1]).

%-----------------------------------------------------------------------------------------------

%%-include("common.hrl").

%-----------------------------------------------------------------------------------------------

%%-spec mk_interface_info(string()) -> interface_info() | false.
%%% @doc Create interface info which includes interface name, ip address and mac address
%%% @param Interface interface name
%%% @returns #interface_info or <i>false</i>.
%%mk_interface_info(Interface) ->
%%    % lager:debug("~p:mk_interface_info Interface=~p", [?MODULE, Interface]),
%%    {ok, [{addr, Addr}, {hwaddr, HwAddr}]} = inet:ifget(Interface, [addr, hwaddr]),
%%    #interface_info{
%%        interface = Interface,
%%        ip  = ip_to_string(Addr),
%%        eip = Addr,
%%        mac = list_to_binary(HwAddr)
%%        }.

%%%-----------------------------------------------------------------------------------------------
%%-spec ip_to_string(tuple()) -> string().
%%% @doc Converts ip address to string; format: "A.B.C.D".
%%% @param Addr ip address in Erlang internal format
%%% @returns ip address as string
%%ip_to_string(Addr) ->
%%    binary_to_list(iolist_to_binary(io_lib:format("~p.~p.~p.~p", tuple_to_list(Addr)))).

%-----------------------------------------------------------------------------------------------
-spec cmd(string()) -> [string()].
% @doc Executes os:cmd and splits result into list of strings.
% @param Cmd shell command
% @returns list of shell outputs
cmd(Cmd) ->  string:tokens(os:cmd(Cmd),"\n").

%-----------------------------------------------------------------------------------------------
-spec run_script(string()) -> ok.
% @doc Executes utils:cmd and on debug lager level logs results with <i>{@module}: run_scrip ></i> prefix.
% @param Cmd shell command
run_script(Cmd) ->
    lager:info("~p:run_scrip Cmd=~p" ,[?MODULE, Cmd]),
    lists:foreach(fun(L) -> lager:debug("~p:run_scrip > ~p", [?MODULE, L]) end, utils:cmd(Cmd)).

%-----------------------------------------------------------------------------------------------
-spec arping(string(), string()) -> binary().
% @doc Executes arping to find neighbor mac address. Depends on arping version. This may be a problem.
% @param Interface interface name
% @param Ip ipv4 address of possible neighbor
% @returns neighbor mac address
% @TODO replace by calling ip utility
arping(Interface, Ip) ->
    R = lists:nth(5, string:tokens(lists:nth(2, utils:cmd("arping -c 1 -I " ++ Interface ++ " " ++ Ip)), " ")),
    list_to_binary([list_to_integer(X,16) || X <-string:tokens(string:substr(R, 2, length(R) - 2), ":")]).

%-----------------------------------------------------------------------------------------------
-define(ETH_P_IP, 16#0800).
-spec start_raw_socket(in | out, string()) -> tuple().
% @doc Starts raw socket. Uses module <i>packet</i>  from
% <a href="https://github.com/msantos/procket"><tt>procket</tt></a>.
% @param Direction direction; may be <i>in</i> or <i>out</i>.
% @param Dev interface name
% @returns tuple  {Socket, IfIndex, Port}
start_raw_socket(Direction, Dev) ->
    {ok, Socket} = packet:socket(?ETH_P_IP),
    IfIndex = packet:ifindex(Socket, Dev),
    ok = packet:bind(Socket, IfIndex),
    Port = open_port({fd, Socket, Socket}, [stream, binary, Direction]),
    lager:debug("~p:start_raw_socket ~p Dev=~p, Socket=~p, IfIndex=~p, Port = ~p", [?MODULE, Direction, Dev, Socket, IfIndex, Port]),
    {Socket, IfIndex, Port}.

%-----------------------------------------------------------------------------------------------
-spec mac_to_hex(binary()) -> string().
% @doc Converts mac address to string with colon separated hexadecimal numbers; for example "02:42:0A:72:A8:FD".
% @param Mac mac address as binary
% @returns mac address as a string
mac_to_hex(Mac) when is_binary(Mac) ->
    lists:flatten(string:join([ io_lib:format("~.16B", [N]) || <<N>> <= Mac ], ":")).

%-----------------------------------------------------------------------------------------------
-spec mac_to_integer(binary()) -> non_neg_integer().
% @doc Converts mac address to integer.
% @param Mac mac address as binary
% @returns mac address as an integer number
mac_to_integer(Mac)  when is_binary(Mac)  ->
    mac_to_integer(lists:reverse(binary:bin_to_list(Mac)),1);

mac_to_integer(Mac)  when is_list(Mac)  ->
    mac_to_integer(lists:reverse(Mac),1).

-spec mac_to_integer([non_neg_integer()], non_neg_integer()) -> non_neg_integer().

mac_to_integer([], _Base) -> 0;
mac_to_integer([N | Cdr], Base)   ->
    N*Base + mac_to_integer(Cdr, 16 * Base).

%-----------------------------------------------------------------------------------------------
-spec mk_ipv4(term()) -> inet:ipv4() | false. 
% @doc Converts different representation of ipv4 address to inet:ipv4().
% @param Ip ipv4 address in one of the following formats:
% <ul>
%   <li>binary</li>   
%   <li>integer number</li>   
%   <li>list</li>   
%   <li>inet:ipv4()</li>   
% </ul>
% @returns inet:ipv4() or <i>false</i>
mk_ipv4(Ip) when is_binary(Ip)  -> mk_ipv4(binary_to_list(Ip));
mk_ipv4(Ip) when is_integer(Ip) -> int_to_ipv4(Ip);
mk_ipv4(Ip) when is_list(Ip)    ->
    {ok, Ipv4} = inet:parse_ipv4_address(Ip),
    Ipv4;
mk_ipv4(Ip) when is_tuple(Ip)   -> Ip;
mk_ipv4(_Ip) -> false.

%-----------------------------------------------------------------------------------------------
-spec to_string(term()) -> string() | false. 
% @doc Converts binaries, atoms and lists to strings.
% @param Arg can be in one of the following formats:
% <ul>
%   <li>binary</li>   
%   <li>atom</li>   
%   <li>list</li>   
%   <li>false</li>   
% </ul>
% @returns string or false (when Arg is <i>false</i>) 
to_string(false)                   -> false;
to_string(Arg) when is_binary(Arg) -> binary_to_list(Arg);
to_string(Arg) when is_atom(Arg)   -> atom_to_list(Arg);
to_string(Arg) when is_list(Arg)   -> Arg.

%-----------------------------------------------------------------------------------------------
-spec ipv4_to_int(inet:ipv4()) -> non_neg_integer().
% @doc Converts inet:ipv4() to integer. 
% @param X1 inet:ipv4 address
% @returns integer number
ipv4_to_int({A, B, C, D}) ->  D + ((C + ((B + (A bsl 8)) bsl 8)) bsl 8).

% ipv4_to_int({A, B, C, D}) ->  D + 256*(C + 256*(B + 256*A)).

%-----------------------------------------------------------------------------------------------
-spec iplst_to_int([non_neg_integer()]) -> non_neg_integer().
% @doc Converts lists representation of ipv4 address to integer. 
% @param IPv4 ipv4 address as list of numbers
% @returns integer number
iplst_to_int(IPv4)-> iplst_to_int(IPv4, 0).

-spec iplst_to_int([non_neg_integer()], non_neg_integer()) -> non_neg_integer().

iplst_to_int([], Res)->
    Res;
iplst_to_int([X | Cdr], Res)->
    iplst_to_int(Cdr, X + 256*Res).

%-----------------------------------------------------------------------------------------------
-spec int_to_ipv4(non_neg_integer()) -> inet:ipv4().
% @doc Converts integer to inet:ipv4() format. 
% @param N integer representation of ipv4 address
% @returns address inet:ipv4  
int_to_ipv4(N) ->
    {(N div 16777216) rem 256, (N div 65536) rem 256, (N div 256) rem 256, N rem 256}. 

%-----------------------------------------------------------------------------------------------
-spec ipv4_to_string(inet:ipv4()) -> string() | {error, einval}.
% @doc Converts inet:ipv4() to string. Calls inet:ntoa/1.  
% @param Address inet:ipv4 address
% @returns string or {error, einval}
ipv4_to_string(Address) -> inet:ntoa(Address).

%-----------------------------------------------------------------------------------------------
-spec ipv4_address_to_string({inet:ipv4()} | {inet:ipv4(), non_neg_integer()} ) -> string().
% @doc Converts ipv4 address or tuple {ipv4_address, port} to string.
% Examples of possible returned strings:
% <ul>
%   <li>"0.0.0.0"</li>
%   <li>"1.1.1.1"</li>
%   <li>"1.1.1.1:5060"</li>
% </ul>
% @param X1 ipv4 address or tuple {ipv4_address, port}
% @return string
ipv4_address_to_string(false)           -> "0.0.0.0";
ipv4_address_to_string({Address})       -> ipv4_to_string(Address);
ipv4_address_to_string({Address, 0})    -> ipv4_to_string(Address);
ipv4_address_to_string({Address, Port}) -> ipv4_to_string(Address) ++ ":" ++ integer_to_list(Port).

%-----------------------------------------------------------------------------------------------
-spec get_interface_address(string()) -> inet:ip4_addresses() | false.
% @doc Returns ipv4 address of interface.
% Some heuristic used to get ipv4 address (not ipv6 address)
% @param Interface interface name
% @returns inet:ip4_addresses or false
get_interface_address(Interface) ->
    {ok, Ilst} = inet:getifaddrs(),
    case lists:keyfind(Interface, 1, Ilst) of
        false ->
            false;
        {Interface, Lst} ->
            case lists:keyfind(addr, 1, Lst) of
                {addr, Addr={_,_,_,_}} -> Addr;    % only ipv4 address !!!! assumption - it comes first
                _ -> false
            end
    end.

%-----------------------------------------------------------------------------------------------
-spec get_address_interface(inet:ip4_addresses()) ->  string() | false.
% @doc Finds interface name of the given interface address.
% @param Addr interface address
% @returns interface name or <i>false</i>
get_address_interface(Addr) ->
    {ok, ILst} = inet:getifaddrs(),
    get_address_interface({addr, Addr}, ILst).

-spec get_address_interface(inet:ip4_addresses(), [tuple()]) ->  string() | false.

get_address_interface(_Addrt, []) -> false;

get_address_interface(Addrt, [{IName, Lst} | Cdr]) ->
    case lists:member(Addrt, Lst) of
        true  -> IName;
        false -> get_address_interface(Addrt, Cdr)
    end.

%%%-----------------------------------------------------------------------------------------------
%%-spec mk_socket_info(tuple()) -> socket_info().
%%% @doc Creates #socket_info record. Same as mk_socket_info/2
%%% with second argument equal to [].
%%mk_socket_info(X) -> mk_socket_info(X, []).
%%
%%-spec mk_socket_info(tuple(), [tuple()]) -> socket_info().
%%% @doc Creates #socket_info record. Also checks if interface is LTE.
%%% @param Alst is association list of tuples {key, value}
%%% @returns #socket_info record.
%%% Ip in {Interface, Ip, Port} may be of one of the forms:
%%% <ul>
%%%   <li>tuple {Interface, Ip, Port} where Port may be
%%%       <ul>
%%%          <li>binary</li>
%%%          <li>list</li>
%%%          <li>integer</li>
%%%       </ul>
%%%   </li>
%%%   <li>tuple {Interface, Port} where Interface may be
%%%       <ul>
%%%          <li>list</li>
%%%          <li>inet:ipv4</li>
%%%       </ul>
%%%   </li>
%%%   <li>inet:ipv4</li>
%%%   <li>Interface</li>
%%% </ul>
%%% Alst may have en entry starting with interface name (as string) as a key
%%% and another property list as value. mk_socket_info picks keys:
%%% <ul>
%%%   <li>is_lte - true or false; defines if interface is lte. If not defined than heuristic function is_lte is called</li>
%%%   <li>cost   - cost of the interface; default value 100 for LTE, 0 for others</li>
%%% </ul>
%%% Example af Alst: [{wlp4s0, [{is_lte, true}, {cost, 100}}]}]
%%mk_socket_info({Interface, Ip, Port}, Alst) when ((is_integer(Port) orelse Port == false) andalso is_list(Interface)) ->
%%    Info  = proplists:get_value(Interface, Alst, []),
%%    IsLte = proplists:get_value(is_lte, Info, is_lte(Interface)),
%%    DefaultCost = case IsLte of true -> ?DEFAULT_LTE_COST; _ -> ?DEFAULT_NON_LTE_COST end,
%%    Cost  = proplists:get_value(cost,   Info, DefaultCost),
%%    #socket_info{
%%        interface = Interface,
%%        ip        = Ip,
%%        port      = Port,
%%        is_lte    = IsLte,
%%        cost      = Cost,
%%        info      = Info
%%        };
%%
%%mk_socket_info({Interface, Ip, Port}, Alst) when is_binary(Port) ->
%%    mk_socket_info({Interface, Ip, binary_to_integer(Port)}, Alst);
%%
%%mk_socket_info({Interface, Ip, Port}, Alst) when is_list(Port) ->
%%    mk_socket_info({Interface, Ip, list_to_integer(Port)}, Alst);
%%
%%mk_socket_info({Interface, Port}, Alst) when is_list(Interface) ->
%%    mk_socket_info({Interface, get_interface_address(Interface), Port}, Alst);
%%
%%mk_socket_info({Ip, Port}, Alst) when is_tuple (Ip) ->
%%    mk_socket_info({get_address_interface(Ip), Ip, Port}, Alst);
%%
%%mk_socket_info(Interface, Alst) when is_list(Interface) ->
%%    mk_socket_info({Interface, 0}, Alst);
%%
%%mk_socket_info(Ip, Alst) when is_tuple (Ip) ->
%%    mk_socket_info({Ip, 0}, Alst).

%%%-----------------------------------------------------------------------------------------------
%%-spec mk_socket_info_name(socket_info()) -> string().
%%% @doc Generates socket info name. Currently is not used.
%%% @param SocketInfo #socket_info record
%%% @returns string
%%mk_socket_info_name(SocketInfo) ->
%%    Interface = SocketInfo#socket_info.interface,
%%    Ip = SocketInfo#socket_info.ip,
%%    Port = SocketInfo#socket_info.port,
%%    Interface ++ ":" ++utils:ipv4_to_string(Ip) ++ ":" ++ integer_to_list(Port).

%-----------------------------------------------------------------------------------------------
-spec fformat(number()) -> float().
% @doc Converts a number to floating point number with precision 2.
% @param X a number
% @returns number
fformat(X) ->
    fformat(X, 2).

-spec fformat(number(), integer()) -> float().
% @doc Converts a number to floating point number with prescribed precision.
% @param X a number
% @param NDecimals number of digits after decimal point
% @returns number
fformat(X, NDecimals) ->
    list_to_float(float_to_list(X + 0.0, [{decimals, NDecimals}, compact])).

%-----------------------------------------------------------------------------------------------
-spec timestamp_to() -> string().
% @doc Generate current time stamp in string format yyyymmddhhmmss.
% For example: "2018-07-03 18:59:10"
% @returns string
timestamp_to() -> timestamp_to(os:timestamp()).

-spec timestamp_to(os:timestamp()) -> string().
% @doc Generate time stamp in string format yyyymmddhhmmss.
% For example: 
% 
% utils:timestamp_to(os:timestamp()).
% 
% "2018-07-03 18:59:10"
% 
% @param TimeStamp  os:timestamp 
% @returns string
timestamp_to(TimeStamp) -> timestamp_to(yyyymmddhhmmss, TimeStamp).

-spec timestamp_to(hhmmss | yyyymmdd | yyyymmddhhmmss, os:timestamp()) -> string().
% @doc Converts time stamp in string format.
% For example:
% 
% utils:timestamp_to(yyyymmddhhmmss, os:timestamp()).
% 
% "2018-07-03 19:08:51"
% 
% utils:timestamp_to(yyyymmdd, os:timestamp()).      
% 
% "20180703"
% 
% utils:timestamp_to(hhmmss, os:timestamp()).        
% 
% "19:09:41"
% 
% @param X1 may be hhmmss, yyyymmdd or yyyymmddhhmmss 
% @param TimeStamp  os:timestamp 
% @returns string
timestamp_to(hhmmss, TimeStamp) ->
    {_, {Hour, Min, Sec}} = calendar:now_to_universal_time(TimeStamp),
    binary_to_list(iolist_to_binary(io_lib:format("~.2.0w:~.2.0w:~.2.0w", [Hour, Min, Sec])));

timestamp_to(yyyymmdd, TimeStamp) ->
    {{Year, Month, Day}, _} = calendar:now_to_universal_time(TimeStamp),
    binary_to_list(iolist_to_binary(io_lib:format("~.4.0w~.2.0w~.2.0w", [Year, Month, Day])));

timestamp_to(yyyymmddhhmmss, TimeStamp) ->
    {{Year, Month, Day}, {Hour, Min, Sec}} = calendar:now_to_universal_time(TimeStamp),
    binary_to_list(iolist_to_binary(io_lib:format("~.4.0w-~.2.0w-~.2.0w ~.2.0w:~.2.0w:~.2.0w", [Year, Month, Day, Hour, Min, Sec]))).

%-----------------------------------------------------------------------------------------------
-spec repeat(fun(), non_neg_integer()) -> ok.
% @doc Repeats function Fun execution N times
% @param Fun function do be executed
% @param N number of times
repeat(Fun, N) when N > 0 -> Fun(), repeat(Fun, N-1);
repeat(_, _) -> ok.

%-----------------------------------------------------------------------------------------------
-spec repeat(fun(), non_neg_integer(), non_neg_integer()) -> ok.
% @doc Repeats function Fun execution N times with delay
% @param Fun function do be executed
% @param N number of times
% @param Delay delay in milliseconds
repeat(Fun, N, Delay) when N > 0 -> Fun(), receive after Delay -> repeat(Fun, N-1, Delay) end;
repeat(_, _, _) -> ok.

%-----------------------------------------------------------------------------------------------
% %% @doc Calculates bitwise complement value of 16 bits integer
% -spec b_c_16(non_neg_integer()) -> non_neg_integer().

% b_c_16(X) ->  ?B_C_16(X).

%-----------------------------------------------------------------------------------------------
% %% @doc Calculates one's complement sum of 16 bit numbers
% -spec add_c_16(non_neg_integer(), non_neg_integer()) -> non_neg_integer().

% add_c_16(X, Y) ->  ?ADD_C_16(X, Y).

%-----------------------------------------------------------------------------------------------
-spec swing_around_16(non_neg_integer()) -> non_neg_integer().
% @doc Moves overflow bit around.
% @param A integer number
% @returns integer number
swing_around_16(A) ->
    C = A band 16#FFFF,
    D = (A bsr 16) band 16#FFFF,
    case D > 0 of
        true  -> C + 1; % overflow
        false -> C
    end.

%-----------------------------------------------------------------------------------------------
% Tests:
% 2#0011001010111111 = utils:add_c_16(2#1000011001011110, 2#1010110001100000).
% 2#1010001111101001 = utils:add_c_16(2#0011001010111111, 2#0111000100101010).

%-----------------------------------------------------------------------------------------------
-spec ip_incr_check_sum_16(non_neg_integer(), non_neg_integer(), non_neg_integer()) -> non_neg_integer().
% @doc Incrementally calculates new check sum.
% 
% See <a href="https://tools.ietf.org/html/rfc1624"> RFC 1624. Incremental Internet Checksum</a>
% 
%  HC' = ~(C + (-m) + m')    --    [Eqn. 3]
%
%               = ~(~HC + ~m + m')
% 
% See also 
% <a href="http://mathforum.org/library/drmath/view/54379.html">Compute 16-bit One's Complement Sum</a>
ip_incr_check_sum_16(OldCheckSum, Old, New) ->
    ?B_C_16(?ADD_C_16(?B_C_16(OldCheckSum), ?ADD_C_16(?B_C_16(Old), New))).
%-----------------------------------------------------------------------------------------------
% Tests:
% 0 = utils:ip_incr_check_sum_16(16#DD2F, 16#5555, 16#3285).

%-----------------------------------------------------------------------------------------------
-spec ip_incr_check_sum_32(non_neg_integer(), non_neg_integer(), non_neg_integer()) -> non_neg_integer().
% @doc Incrementally calculates new check sum.
% Same as ip_incr_check_sum_16 but Old and new are 32 bits numbers.
% 
% See <a href="https://tools.ietf.org/html/rfc1624"> RFC 1624. Incremental Internet Checksum</a>
% 
%  HC' = ~(C + (-m) + m')    --    [Eqn. 3]
%
%               = ~(~HC + ~m + m')
% 
% See also 
% <a href="http://mathforum.org/library/drmath/view/54379.html">Compute 16-bit One's Complement Sum</a>
% @param OldCheckSum old check sum
% @param Old old value which was used in OldCheckSum calculation
% @param New new value which substitutes old value
% @returns new check sum
ip_incr_check_sum_32(OldCheckSum, Old, New) ->
    OldLow  = Old band 16#FFFF,
    NewLow  = New band 16#FFFF,
    OldHigh = (Old bsr 16) band 16#FFFF,
    NewHigh = (New bsr 16) band 16#FFFF,
    ip_incr_check_sum_16(ip_incr_check_sum_16(OldCheckSum, OldLow, NewLow), OldHigh, NewHigh).

%-----------------------------------------------------------------------------------------------
-spec ip_incr_check_sum_ipv4(non_neg_integer(), inet:ipv4(), inet:ipv4()) -> non_neg_integer().
% @doc Incrementally calculates new check sum when only ip address is changed.
% @param OldCheckSum old check sum
% @param X1 old ip address
% @param X2 new ip address
% @returns new check sum
ip_incr_check_sum_ipv4(OldCheckSum, {A_old, B_old, C_old, D_old}, {A_new, B_new, C_new, D_new}) ->
    OldLow  = D_old + (C_old bsl 8),
    NewLow  = D_new + (C_new bsl 8),
    OldHigh = B_old + (A_old bsl 8),
    NewHigh = B_new + (A_new bsl 8),
    ip_incr_check_sum_16(ip_incr_check_sum_16(OldCheckSum, OldLow, NewLow), OldHigh, NewHigh).

%-----------------------------------------------------------------------------------------------
% utils:timestamp_to(yyyymmdd, os:timestamp()).
% utils:timestamp_to(yyyymmddhhmmss, os:timestamp()).

% utils:mk_interface_info("enp0s25").
% utils:arping("enp0s25", "1.8.232.16").

%-----------------------------------------------------------------------------------------------
-spec find_index(term(), [term()]) -> non_neg_integer().
% @doc Finds position of element in list; if not found returns 0; indexes started from 1.
% @param X element to be searched
% @param Lst list of elements
% @returns index (positive number) or 0 if element is not found
find_index(X, Lst) -> find_index(X, Lst, 1). 

find_index(_X, [], _)          -> 0; 
find_index(X, [X  | _Tail], N) -> N; 
find_index(X, [_X | Tail], N)  -> find_index(X, Tail, N + 1). 

%-----------------------------------------------------------------------------------------------
-spec get_cpu_id(atom()) -> string().
% @doc Calculates CPU ID of a box. Running now only on epygi boxes.
% @returns CPU Id as hexadecimal string of 32 characters or string of 32 zeros "00000000000000000000000000000000". 
get_cpu_id(client) ->
    case utils:cmd("cat /proc/cpuinfo | grep Serial | cut -d' ' -f2") of
        % [CpuId] -> list_to_integer(CpuId, 16);
        [CpuId] -> CpuId ++ mk_lst(32 - length(CpuId),"0");
        _       -> mk_lst(32, "\0")
    end;
get_cpu_id(_) ->  mk_lst(32, "\0").

%-----------------------------------------------------------------------------------------------
-spec mk_lst(non_neg_integer(), string()) ->  string().
% @doc Makes list fill with a string. 
% @param Length required length
% @param Str string to be filled
% @returns string of required length
mk_lst(_Length, [])  ->  [];
mk_lst(Length, Str)  ->  mk_lst(Length, Str, []).

%-----------------------------------------------------------------------------------------------
-spec mk_lst(non_neg_integer(), string(), string()) ->  string().

mk_lst(Length, Str, Res) ->
    case (length(Res) >= Length) of
        true  -> lists:sublist(Res, Length);
        false -> mk_lst(Length, Str, Str ++ Res)
    end.

%-----------------------------------------------------------------------------------------------
-spec registered_name(pid()) -> false | atom().
% @doc Returns registered name of the process by its pid. 
% If there is no registered with this pid returns false.
% @param Pid process pid
% @returns registered name of the process or <i>false</i>  
registered_name(Pid) -> 
    case process_info(Pid) of
        undefined   -> undefined;
        ProcessInfo ->  proplists:get_value(registered_name, ProcessInfo)
end.

%-----------------------------------------------------------------------------------------------
-spec procrust(binary(), integer()) -> binary().
% @doc Fits binary B to the length N 
% @param B initial binary
% @param N required length
% @returns binary of required length
procrust(B, N) ->  procrust(B, N, byte_size(B)).

%-----------------------------------------------------------------------------------------------
-spec procrust(binary(), non_neg_integer(), non_neg_integer()) -> binary().

procrust(B, N, N) -> B;
procrust(B, N, M) when N < M ->  binary:part(B, 0, N);
procrust(B, N, M) ->  binary:part(list_to_binary(lists:duplicate((N div M) + 1, B)), 0, N).

%-----------------------------------------------------------------------------------------------
-spec xcrypto(binary(), binary()) -> binary().
% @doc Encrypts binary message. 
% Calls <a href="http://erlang.org/doc/man/crypto.html#exor-2">crypto:exor/2</a> for encryption.
% @param Msg binary message
% @param Pwd binary key
% @returns encrypted message
xcrypto(Msg, Pwd) -> crypto:exor(Msg, procrust(Pwd, byte_size(Msg), byte_size(Pwd))).

%-----------------------------------------------------------------------------------------------

% <<"qwertyuiopasdfghjkl">> = utils:xcrypto(utils:xcrypto(<<"qwertyuiopasdfghjkl">>, <<"9435502a0c0e400000c4000000000000">>), <<"9435502a0c0e400000c4000000000000">>).
% <<"qwertyuiopasdfghjklqwertyuiopasdfghjklqwertyuiopasdfghjklqwertyuiopasdfghjkl">> = utils:xcrypto(utils:xcrypto(<<"qwertyuiopasdfghjklqwertyuiopasdfghjklqwertyuiopasdfghjklqwertyuiopasdfghjkl">>, <<"9435502a0c0e400000c4000000000000">>), <<"9435502a0c0e400000c4000000000000">>).

%-----------------------------------------------------------------------------------------------
-spec unzip(binary() | false) -> binary() | false.
% @doc Save version of zlib:unzip/1; catches possible exceptions.
% Calls <a href="http://erlang.org/doc/man/zlib.html#unzip-1">zlib:unzip/1</a>.
% @param Zip zipped binary or <i>false</i>
% @returns unzipped binary or <i>false</i> 
unzip(false) -> false;
unzip(Zip) ->
    try zlib:unzip(Zip) of
        Unziped ->  Unziped
    catch
        _X : _Y -> 
            % lager:info("~p:unzip: exception: ~p", [?MODULE, {_X, _Y}]),
            false
    end. 

%-----------------------------------------------------------------------------------------------
-spec is_same_list([any()], [any()]) -> boolean().
% @doc Compares two list as sets.
% @returns true if lists have the same length and contains same elements but may be in different order.
is_same_list([],[]) -> true;
is_same_list([], _) -> false;
is_same_list(_, []) -> false;
is_same_list([X | Tail], B) -> 
    case lists:member(X, B) of
        true  -> is_same_list(Tail, lists:delete(X,B));
        false -> false
    end.
% true = utils:is_same_list([],[]).
% true = utils:is_same_list([a, c, b],[b, c, a]).
% false = utils:is_same_list([a, b],[b, c, a]).
% false = utils:is_same_list([a, b],[c, a]).

%-----------------------------------------------------------------------------------------------
-spec heart_get_cmd() -> string() | false.
% @doc Save version of heart:get_cmd/0; catches possible exceptions. 
% Calls <a href="http://erlang.org/doc/man/heart.html#get_cmd-0">heart:get_cmd/0</a>.
% @returns heart command as string or <i>false</i> if heart is not used 
heart_get_cmd() ->
    try heart:get_cmd() of
        {ok, Cmd} ->  Cmd;
        _Error ->
            lager:error("~p:heart_get_cmd: heart error: ~p", [?MODULE, _Error]),
            false
    catch
        _X : _Y -> 
            lager:error("~p:heart_get_cmd: heart is not activated; exception: ~p", [?MODULE, {_X, _Y}]),
            false
    end. 

%-----------------------------------------------------------------------------------------------
-spec heart_clear_cmd() -> string() | false.
% @doc Save version of heart:clear_cmd/0; catches possible exceptions. 
% Calls <a href="http://erlang.org/doc/man/heart.html#clear_cmd-0">heart:get_cmd/0</a>.
% @returns heart command as string or <i>false</i> if heart is not used 
heart_clear_cmd() ->
    try heart:clear_cmd() of
        {ok, Cmd} ->  Cmd;
        _Error ->
            lager:error("~p:heart_clear_cmd: heart error: ~p", [?MODULE, _Error]),
            false
    catch
        _X : _Y -> 
            lager:error("~p:heart_clear_cmd: heart is not activated; exception: ~p", [?MODULE, {_X, _Y}]),
            false
    end. 

%-----------------------------------------------------------------------------------------------
-spec neighbors() -> [{inet:ipv4(),  integer()}].
% @doc Finds mac addresses of all neighbors of all interfaces.
% Calls Linux utility ip to find neighbors and then converts results into list of tuples.
% 
% For example: [{"wan1",2632832},{"wan2",53815},{"lan0",37220233}] 
% @returns mac addresses of neighbors as a list of tuples {Ipv4Address, IntegerNumber}.
% If no neighbor is found for Ipv4Address then its IntegerNumber = -1.
neighbors() ->  [neighbor(string:tokens(L, " ")) || L <- ?MODULE:cmd("ip neighbor")].

%-----------------------------------------------------------------------------------------------
-spec neighbor([string()]) -> {string(),  integer()}.

neighbor(Lst) when length(Lst) < 5 -> {lists:nth(3, Lst), -1}; 
neighbor(Lst) -> {lists:nth(3, Lst), mac_to_int(lists:nth(5, Lst))}. 

%-----------------------------------------------------------------------------------------------
% @doc Converts mac address in form "00:1A:DD:00:00:00" to integer number.
% For example:
% <ul>
% <li>2609152 = utils:mac_to_int("00:1A:DD:00:00:00")</li>
% <li>2678767 = utils:mac_to_int("00:1A:DD:FF:FF:FF")</li>
% </ul> 
% @param MAC mac address as a string
% @returns mac address as an integer number
-spec mac_to_int(string()) -> non_neg_integer().

mac_to_int(MAC) -> mac_to_integer([list_to_integer(L, 16) || L <- string:tokens(MAC, ":")]).

%-----------------------------------------------------------------------------------------------
-spec is_lte(inet:ipv4() | string()) -> boolean().
% @doc Makes heuristic test if interface belongs to LTE modem. Now we are looking only for modems from <b>PePWave Ltd</b>. 
% Its range: <i>00:1A:DD:00:00:00 - 00:1A:DD:FF:FF:FF</i>.
% Can be changed through defining known_lte_mac_ranges in sys.config.
% Default is [{"00:1A:DD:00:00:00", "00:1A:DD:FF:FF:FF"}].
% @param A interface name or ipv4 address
% @returns <i>true</i> if interface belongs to LTE modem else <i>false</i>
is_lte(A) ->
    Ranges = application:get_env(magic_box, known_lte_mac_ranges, [{"00:1A:DD:00:00:00", "00:1A:DD:FF:FF:FF"}]),
    R = [{mac_to_int(F), mac_to_int(T)} || {F, T} <- Ranges],
    is_lte(A, R). 

%-----------------------------------------------------------------------------------------------
-spec is_lte(inet:ipv4() | string(), [{non_neg_integer(), non_neg_integer()}]) -> boolean().
% @doc Checks if interface neighbor belongs to one of possible LTE modem ranges.
% @param A interface name or ipv4 address
% @param Ranges list of mac address ranges
% @returns <i>true</i> if interface is in one  of the range in Ranges
is_lte(A, Ranges) when is_tuple(A) -> is_lte(get_address_interface(A), Ranges); 
is_lte(A, Ranges) -> is_lte(A, neighbors(), Ranges). 

%-----------------------------------------------------------------------------------------------
% @doc Makes heuristic interface belongs to LTE modem. In general there can be more than one neighbor,
% so we test all of them. But with LTE there should be only one neighbor(?).
-spec is_lte(string(), [{string(),  integer()}], [{non_neg_integer(), non_neg_integer()}]) -> boolean().

is_lte(_A, [], _Ranges)              -> false;
is_lte(A,  [{A, -1} | Tail], Ranges) -> is_lte(A, Tail, Ranges);
is_lte(A,  [{A,  M} | Tail], Ranges) -> in_range(M, Ranges) orelse is_lte(A, Tail, Ranges);
is_lte(A,  [_ | Tail], Ranges)       -> is_lte(A, Tail, Ranges).

%-----------------------------------------------------------------------------------------------
% @doc Returns list of LTE interfaces.
-spec find_lte() -> [string()].

find_lte() -> 
    Ranges = application:get_env(magic_box, known_lte_mac_ranges, [{"00:1A:DD:00:00:00", "00:1A:DD:FF:FF:FF"}]),
    R = [{mac_to_int(F), mac_to_int(T)} || {F, T} <- Ranges],
    [I || {I, M} <- neighbors(), in_range(M, R)].

%-----------------------------------------------------------------------------------------------
-spec in_range(integer(), [{integer(), integer()}]) -> boolean().
% @doc Checks that M is within one of the ranges. In Ranges F must be less or equal to T.
in_range(_M, []) -> false;
in_range(M, [{F, T} | Tail]) -> (F =< M andalso M =< T) orelse in_range(M, Tail).

%-----------------------------------------------------------------------------------------------
-spec send_foreach([atom() | pid()], term()) -> ok.
% @doc Sends (using !) Msg for each process
% Process may be represented by its pid or registered name.
send_foreach([], _Msg) -> ok;
send_foreach([P | Tail], Msg) when is_pid(P) -> 
    P ! Msg,
    send_foreach(Tail, Msg);
send_foreach([P | Tail], Msg) when is_atom(P) -> 
    case whereis(P) of
        undefined -> ok;
        Pid       -> Pid ! Msg
    end,
    send_foreach(Tail, Msg).

%-----------------------------------------------------------------------------------------------
-spec n_of_ones(non_neg_integer()) -> non_neg_integer().
% @doc Count set bits in an integer of N
% @param N number
% @returns number of set bits of an integer N
n_of_ones(255) -> 8;
n_of_ones(N) -> n_of_ones(N, 0).
-spec n_of_ones(non_neg_integer(), non_neg_integer()) -> non_neg_integer().
n_of_ones(0, Res) -> Res;
n_of_ones(N, Res) -> n_of_ones(N bsr 1, (N band 1) + Res).
%-----------------------------------------------------------------------------------------------
-spec subnet_mask_to_one_number_notation(inet:ip4_address()) -> non_neg_integer().
subnet_mask_to_one_number_notation({A, B, C, D}) ->
    n_of_ones(A) + n_of_ones(B) +n_of_ones(C) + n_of_ones(D).
%  utils:subnet_mask_to_one_number_notation({255,255,255,240}) == 28.
%-----------------------------------------------------------------------------------------------
