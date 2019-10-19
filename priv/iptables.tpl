###############################################################################
###
### @copyright nexVortex, Inc. 2018-2019
###
###  The copyright notice above does not evidence any
###  actual or intended publication of such source code.
###  The code contains nexVortex Confidential Restricted Information.
###
###############################################################################
###
### iptables template file
###
### The following keys/patterns from bbm.conf file are used as patterns
###  BBMs_address1                  : eTunnel gateway IP
###  BBMs_address2                  : eTunnel gateway IP
###  hosted_PBX_address             : PBX IP
###  IF0 IP0 SUBNET0 NETMASK0       : lan0
###  IF1 IP1 SUBNET1 NETMASK1 MARK1 : wan1
###  IF2 IP2 SUBNET2 NETMASK2 MARK2 : wan2
###  Special_K_address              : custer firewall IP
###  PRE_NAT_nV.pattern
###  PRE_NAT_cust.pattern
###  POST_NAT_nV.pattern
###  POST_NAT_cust.pattern
###  FWD_FLTR_nV.pattern
###  FWD_FLTR_cust.pattern
###  PRE_MANGLE_cust.pattern
###  SSH.pattern
###  IP2_BLOCK.pattern
###
###############################################################################
###
###       MODIFICATION HISTORY:
###
### Date         Change
### -----------  ----------------------------
### 09-Jul-2018  Initial version
### 29-Aug-2018  Added rules for ICMP pings
### 12-Sep-2018  Changed patterns format. SSH port number replaced by "ssh"
### 17-Sep-2018  Added port forwarding for ports in range 0:49151
###              Changed EMS/SCM and SNMP ports numbers
### 02-Oct-2018  CFWALL was replaced by Special_K_address
### 30-Oct-2018  Added SNAT for magic_box_in TUN interface
### 13-Nov-2018  The rules are divided into nVE persistent and cust rules
### 22-Jan-2019  Redesigned with new patterns and user tables
### 28-Jan-2019  Replaced rules for SSH and ICMP ECHO REQUEST with SSH.pattern and PING_STEALTH.pattern
### 08-Feb-2019  Removed forwarding rules for established connections to make firewall levels feature
### 13-Feb-2019  Fix on introduced issue: added forwarding rule for magic_box_out iface
### 01-Jun-2019  Mangle table extended with support of Port Forwarding firewall feature
### 07-Jun-2019  Added nVE SSH, SCM, DNS ports to nat PREROUTING to avoid forwarding them in case of wildcard port forwarding
###
###############################################################################

*raw
:PREROUTING ACCEPT
:OUTPUT ACCEPT
COMMIT
#------------------------------------------------------------------------------

*nat
:PREROUTING ACCEPT 
:INPUT ACCEPT
:OUTPUT ACCEPT
:POSTROUTING ACCEPT
:PRE_NAT_nV -
:PRE_NAT_cust -
:POST_NAT_nV -
:POST_NAT_cust -
:mES_TUN -
-A PREROUTING -j PRE_NAT_nV
-A PREROUTING -j PRE_NAT_cust
-A POSTROUTING -j mES_TUN
-A POSTROUTING -j POST_NAT_nV
-A POSTROUTING -j POST_NAT_cust

-A PRE_NAT_nV -s BBMs_address1 -j ACCEPT
-A PRE_NAT_nV -s BBMs_address2 -j ACCEPT
-A PRE_NAT_nV -p udp --sport 53 -j ACCEPT
-A PRE_NAT_nV -p udp --sport 123 -j ACCEPT
-A PRE_NAT_nV -p udp --dport 63961 -j ACCEPT
-A PRE_NAT_nV -p tcp --dport 63910 -j ACCEPT
-A PRE_NAT_nV -p tcp --dport ssh -j ACCEPT
PRE_NAT_nV.pattern
PRE_NAT_cust.pattern

#-A POST_NAT_nV -o magic_box_in -j SNAT --to-source Special_K_address
-A POST_NAT_nV -d hosted_PBX_address -o IF1 -p udp -j ACCEPT
-A POST_NAT_nV -d hosted_PBX_address -o IF2 -p udp -j ACCEPT
-A POST_NAT_nV -o IF1 -j MASQUERADE
-A POST_NAT_nV -o IF2 -j MASQUERADE
POST_NAT_nV.pattern
POST_NAT_cust.pattern
COMMIT
#------------------------------------------------------------------------------

*mangle
:PREROUTING ACCEPT
:INPUT ACCEPT
:FORWARD ACCEPT
:OUTPUT ACCEPT
:POSTROUTING ACCEPT
:PRE_MANGLE_nV -
:PRE_MANGLE_cust -
#:POST_MANGLE_nV -
#:POST_MANGLE_cust -
:OUT_MANGLE_nV -
:OUT_MANGLE_cust -
:DNS_TUN -
:mES_TUN -

-A PREROUTING -j CONNMARK --restore-mark
-A PREROUTING -m mark ! --mark 0 -j ACCEPT
-A PREROUTING -j DNS_TUN
-A PREROUTING -m mark ! --mark 0 -j CONNMARK --save-mark
-A PREROUTING -m mark ! --mark 0 -j ACCEPT
-A PREROUTING -j mES_TUN
-A PREROUTING -m mark ! --mark 0 -j CONNMARK --save-mark
-A PREROUTING -m mark ! --mark 0 -j ACCEPT
-A PREROUTING -j PRE_MANGLE_nV
-A PREROUTING -j PRE_MANGLE_cust
-A PREROUTING -m mark ! --mark 0 -j CONNMARK --save-mark
#-A POSTROUTING -j POST_MANGLE_nV
#-A POSTROUTING -j POST_MANGLE_cust
-A OUTPUT -j CONNMARK --restore-mark
-A OUTPUT -m mark ! --mark 0 -j ACCEPT
-A OUTPUT -j OUT_MANGLE_nV
-A OUTPUT -j OUT_MANGLE_cust
-A OUTPUT -m mark ! --mark 0 -j CONNMARK --save-mark

-A PRE_MANGLE_nV -i IF0 -m condition --condition "IF1_up" -j MARK --set-mark MARK1
-A PRE_MANGLE_nV -i IF0 -m condition --condition "IF2_up" -j MARK --set-mark MARK2

PRE_MANGLE_cust.pattern

-A OUT_MANGLE_nV ! -o IF0 -m condition --condition "IF1_up" -j MARK --set-mark MARK1
-A OUT_MANGLE_nV ! -o IF0 -m condition --condition "IF2_up" -j MARK --set-mark MARK2
-A OUT_MANGLE_nV -o IF1 -p icmp -j MARK --set-mark MARK1
-A OUT_MANGLE_nV -o IF2 -p icmp -j MARK --set-mark MARK2
COMMIT
#------------------------------------------------------------------------------

*filter
:INPUT DROP
:FORWARD DROP
:OUTPUT DROP
:DEBUG -
:DROPFLOOD -
:DROPGEN -
:DROPINVAL -
:DROPPERM -
:DROPSPOOF -
:REJECTPERM -
:FWD_FLTR_nV -
:FWD_FLTR_cust -
:BAD_TCP_PACKETS -
:mES_TUN -
-A INPUT -i lo -j ACCEPT
-A INPUT -d 127.0.0.0/8 -j DROPPERM
##-A INPUT -p tcp -j BAD_TCP_PACKETS
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p tcp --tcp-flags SYN,ACK ACK -j ACCEPT
-A INPUT -p udp --sport 53 -j ACCEPT
-A INPUT -p udp --sport 123 -j ACCEPT
-A INPUT -p tcp --dport 63910 -j ACCEPT
-A INPUT -p udp --dport 63961 -j ACCEPT
-A INPUT -s BBMs_address1 -j ACCEPT
-A INPUT -s BBMs_address2 -j ACCEPT
-A INPUT -s SUBNET0/NETMASK0 -i IF0 -p icmp --icmp-type echo-request -m limit --limit 1/sec -j ACCEPT
-A INPUT -s SUBNET0/NETMASK0 -i IF0 -p icmp --icmp-type echo-request -j DROPFLOOD
-A INPUT -s SUBNET0/NETMASK0 -i IF0 -p tcp --dport ssh --tcp-flags FIN,SYN,RST,ACK SYN -m limit --limit 1/sec --limit-burst 10 -j ACCEPT
-A INPUT -s SUBNET0/NETMASK0 -i IF0 -p tcp --dport ssh --tcp-flags FIN,SYN,RST,ACK SYN -j DROPFLOOD
-A INPUT -s SUBNET0/NETMASK0 -i IF0 -j ACCEPT
IP2_BLOCK.pattern
SSH.pattern
PING_STEALTH.pattern

-A FORWARD -j mES_TUN
-A FORWARD -j FWD_FLTR_nV
-A FORWARD -j FWD_FLTR_cust
##-A FWD_FLTR_nV -p tcp -j BAD_TCP_PACKETS
#-A FWD_FLTR_nV -m state --state RELATED,ESTABLISHED -j ACCEPT
#-A FWD_FLTR_nV -p tcp --tcp-flags SYN,ACK ACK -j ACCEPT
#-A FWD_FLTR_nV -p tcp --tcp-flags FIN,SYN,RST,ACK RST -j ACCEPT
-A FWD_FLTR_nV -s SUBNET0/NETMASK0 -i IF0 -j ACCEPT
#-A FWD_FLTR_nV -s SUBNET0/NETMASK0 -i IF0 -o IF2 -j ACCEPT
-A FWD_FLTR_nV -d SUBNET0/NETMASK0 -p udp --sport 53 -j ACCEPT
-A FWD_FLTR_nV -d SUBNET0/NETMASK0 -p udp --sport 123 -j ACCEPT
#-A FWD_FLTR_nV -d hosted_PBX_address -o magic_box_in -p udp -j ACCEPT
-A FWD_FLTR_nV -o in+ -j ACCEPT
-A FWD_FLTR_nV -i out+ -j ACCEPT
-A FWD_FLTR_nV -i dns+ -j ACCEPT
-A FWD_FLTR_nV -o dns+ -j ACCEPT
FWD_FLTR_nV.pattern
FWD_FLTR_cust.pattern

-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -d SUBNET0/NETMASK0 -o IF0 -j ACCEPT
-A OUTPUT -d 255.255.255.255/32 -o IF0 -j ACCEPT
-A OUTPUT -s SUBNET0/NETMASK0 -p udp -j ACCEPT
-A OUTPUT -o IF1 -j ACCEPT
-A OUTPUT -o IF2 -j ACCEPT
-A OUTPUT -j DROPSPOOF
#------------------------------------------------------------------------------

-A BAD_TCP_PACKETS  -p tcp --tcp-flags SYN,ACK SYN,ACK -m state --state NEW -j REJECT --reject-with tcp-reset
-A BAD_TCP_PACKETS -p tcp ! --syn -m state --state NEW -j LOG --log-prefix "NEW NOT SYN: "
-A BAD_TCP_PACKETS -p tcp ! --syn -m state --state NEW -j DROP
-A DEBUG -j LOG --log-prefix "DEBUG: " --log-level 3
-A DROPFLOOD -m limit --limit 1/min -j LOG --log-prefix "DROP-FLOOD: "
-A DROPFLOOD -j DROP
-A DROPGEN -m limit --limit 1/min -j LOG --log-prefix "GENERAL: "
-A DROPGEN -j DROP
-A DROPINVAL -m limit --limit 1/min -j LOG --log-prefix "INVALID: "
-A DROPINVAL -j DROP
-A DROPPERM -m limit --limit 1/min -j LOG --log-prefix "ACCESS-DENIED: "
-A DROPPERM -j DROP
-A DROPSPOOF -m limit --limit 1/min -j LOG --log-prefix "DROP-SPOOF: "
-A DROPSPOOF -j DROP
-A REJECTPERM -m limit --limit 1/min -j LOG --log-prefix "REJECTED: "
-A REJECTPERM -j REJECT --reject-with icmp-net-unreachable
COMMIT
