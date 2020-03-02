# nveLSAM
An Erlang application that runs on nVE box and sets up, configures and manipulates routing, TUN interfaces, packets
 forwarding and firewall.

## Overview
The application is a part of nexVortex SD-WAN project. It works together with aTunnel app under SDW-NVE umbrella
 application (Erlang).

nveLSAM handles routing, forwarding, firewalling and traffic shaping of LAN and WAN interfaces. It's also setup TUN
 interfaces to handle Enhanced Services traffic.
 
The application consists of the following modules:

* **lsam_sup** – the main supervisor that starts all below modules. It also setups hooks on DHCP client events,
 and provides API to restart/reload the application. It starts _pinger_sup_ supervisor.

* **evnt_mgr** – the event manager gets events from DHCP client and from _pinger_ module. It gets requests from SCM2,
 pushes them down to _netconfig_ module and sends replies back to SCM2.
 
* **netconfig** – this is the core of nveLSAM. It gets network configuration from the system itself and/or reads
 network configuration from _nVE_ config files (/mnt/config/current/scm/lsam.json). It setups routing rules and polices,
  setups the firewall (iptables), and starts _pinger_ process(es).
  
* **pinger** – the process checks the Internet availability over WAN interfaces. It pings a configured host (default is
 8.8.8.8) and changed default routing if the host is not reachable, and sends events to SCM2.
 
* **firewall** – API that is called from _netconfig_ to build iptables rules based on the firewall configuration section in _/mnt/config/current/scm/lsam.json_

* **mES** – the logic of this module provides functionality of Managed Enhanced Services. It setups TUN interfaces and
 appropriate routing based on the service definitions in _/mnt/config/current/scm/serviceDefinitions.json_

## Configuration

There are two places at which nveLSAM gets its configuration parameters:

1. _sys.config_ and _shell.config_ default files in _config_ folder. The configuration in _shell.config_ file is used
 for testing and debugging purposes when the application is started with `rebar3 shell` command.

2. _lsam.json_, _lsam_interfaces.json_, and _serviceDefinitions.json_ these files are located in nVE common
 configuration folder _/mnt/config/current/scm/_. These files are populated by SCM2 and NCM.

## Building Process

The application can be compiled and build with common _rebar3_ tool:

`$ rebar3 upgrade` – upgrade all dependencies 

`$ rebar3 compile` – compile the application

`$ rebar3 as prod tar` – build a release and zip it into a tarball file. This action does not make sense, since
 the application is part of _sdw_nve_ umbrella application and must be released as under _sdw_nve_.
