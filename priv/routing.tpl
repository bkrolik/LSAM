###############################################################################
###
### @copyright nexVortex, Inc. 2019
###
###  The copyright notice above does not evidence any
###  actual or intended publication of such source code.
###  The code contains nexVortex Confidential Restricted Information.
###
###############################################################################
###
### @doc Network rules and routes template file related to IF1 interface
### The following patterns are used for LAN, WAN1 and WAN2 appropriately:
###  IF0 IP0 SUBNET0 NETMASK0              : lan0
###  IF1 IP1 SUBNET1 NETMASK1 GW1 WEIGHT1  : wan1
###  IF2 IP2 SUBNET2 NETMASK2 GW2 WEIGHT2  : wan2
###
###############################################################################
###
###       MODIFICATION HISTORY:
###
### Date         Change
### -----------  ----------------------------
### 29-Aug-2018  Initial version
### 29-Sep-2018  Removed rules for default routing. Now the pinger process applies them
### 11-Apr-2018  Uncommented default routing rules to set them up if the pinger has not went up
### 04-Oct-2019  Removed magic_box IN rule as deprecated
###
###############################################################################

ip route flush all
ip rule flush
ip rule add from all lookup main pref 32766
ip rule add from all lookup default pref 32767
ip route flush table 1
ip route flush table 2
ip route add  SUBNET0/NETMASK0 dev IF0 src IP0
ip route add  SUBNET1/NETMASK1 dev IF1 src IP1
ip route add  SUBNET2/NETMASK2 dev IF2 src IP2
ip route add default scope global via GW1 dev IF1 metric WEIGHT1
ip route add default scope global via GW2 dev IF2 metric WEIGHT2
ip route add default dev IF1 via GW1  table 1
ip route add SUBNET0/NETMASK0 dev IF0 src IP0 table 1
ip route add SUBNET1/NETMASK1 dev IF1 src IP1 table 1
ip route add SUBNET2/NETMASK2 dev IF2 src IP2 table 1
ip rule add from SUBNET1/NETMASK1 lookup 1
ip rule add fwmark 1 lookup 1
ip route add default dev IF2 via GW2 table 2
ip route add SUBNET0/NETMASK0 dev IF0 src IP0 table 2
ip route add SUBNET1/NETMASK1 dev IF1 src IP1 table 2
ip route add SUBNET2/NETMASK2 dev IF2 src IP2 table 2
ip rule add from SUBNET2/NETMASK2 lookup 2
ip rule add fwmark 2 lookup 2
