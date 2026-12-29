{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vibernetes;
  cniConfDir = "${cfg.dataDir}/cni/net.d";
  # What a bridge passes between pods of one node meets the rules of the service proxy
  # only like this.
  bridgesPassFilter = runsNode && cfg.disablePodNetwork && !cfg.disableServiceProxy;
  isIpv6 = lib.hasInfix ":";
  # nft reads these when the firewall starts, and one it refuses leaves the machine
  # without a firewall.
  isRange =
    range:
    range == "::/0"
    || (
      if isIpv6 range then
        (builtins.tryEval (builtins.deepSeq (lib.network.ipv6.fromString range) null)).success
      else
        let
          octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
        in
        builtins.match "(${octet}\\.){3}${octet}(/(3[0-2]|[12]?[0-9]))?" range != null
    );
  # One range, or one of each IP family; none leaves the binary's default.
  onePerFamily =
    ranges:
    lib.length ranges <= 1
    || (lib.length ranges == 2 && isIpv6 (lib.elemAt ranges 0) != isIpv6 (lib.elemAt ranges 1));
  flag = name: value: lib.optional (value != null) "--${name}=${toString value}";
  optionsFlag =
    name: options:
    lib.optional (options != { })
      "--${name}=${
        lib.concatStringsSep "," (lib.mapAttrsToList (option: value: "${option}=${value}") options)
      }";

  # Pods of other nodes arrive through the mesh interface, the node's own through
  # links that the agent puts into this interface group (POD_LINKS in v8s-node).
  meshInterface = "v8s-wg";
  podLinkGroup = "30264";
  notFromPods = ''iifname != "${meshInterface}" iifgroup != ${podLinkGroup}'';
  podHostPortList = lib.concatMapStringsSep "," toString cfg.podHostPorts;

  # Before address translation: a node port with endpoints is forwarded, and rules
  # for input never see it.
  sourcesTable = "vibernetes-sources";
  sourcesRules =
    let
      nodePorts = "${toString cfg.nodePortRange.from}-${toString cfg.nodePortRange.to}";
      tcp =
        lib.optionals (cfg.role == "server") [
          cfg.securePort
          cfg.clusterPort
        ]
        ++ lib.optionals runsNode [
          10250
          nodePorts
        ];
      udp =
        lib.optional (runsNode && !cfg.disablePodNetwork) cfg.wireguardPort
        ++ lib.optional runsNode nodePorts;
      rule =
        verdict: protocol: ports:
        lib.optional (ports != [ ])
          "${protocol} dport { ${lib.concatMapStringsSep ", " toString ports} } ${verdict}";
      accept = rule "accept";
      drop = rule "counter drop";
    in
    lib.concatLines (
      [
        "chain prerouting {"
        "type filter hook prerouting priority mangle; policy accept;"
        ''iifname { "lo", "${meshInterface}" } accept''
        "iifgroup ${podLinkGroup} accept"
        "fib daddr type != local accept"
        "ct state established,related accept"
      ]
      ++ map (range: "${if isIpv6 range then "ip6" else "ip"} saddr ${range} accept") cfg.openFirewallFrom
      ++ accept "tcp" cfg.publicNodePorts.tcp
      ++ accept "udp" cfg.publicNodePorts.udp
      ++ drop "tcp" tcp
      ++ drop "udp" udp
      ++ [ "}" ]
    );
  # The nftables backend replaces the table by itself; with the iptables backend this does.
  sourcesCommand =
    if cfg.openFirewallFrom == [ ] then
      "${lib.getExe pkgs.nftables} delete table inet ${sourcesTable} 2>/dev/null || true"
    else
      "${lib.getExe pkgs.nftables} -f ${pkgs.writeText sourcesTable ''
        table inet ${sourcesTable}
        delete table inet ${sourcesTable}
        table inet ${sourcesTable} {
        ${sourcesRules}}
      ''}";

  runsNode = cfg.role == "agent" || !cfg.disableAgent;

  # dist/vibernetes.service and dist/server-only.conf carry the same settings.
  hardening = {
    NoNewPrivileges = true;
    ProtectClock = true;
    ProtectHostname = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictRealtime = true;
    # Namespaces are containerd's work.
    RestrictNamespaces = true;
    SystemCallArchitectures = "native";
    # A refused call is an error the caller can name, not the end of the process.
    SystemCallErrorNumber = "EPERM";
    # Netlink is also how the C library learns which IP families there are.
    RestrictAddressFamilies = [
      "AF_UNIX"
      "AF_INET"
      "AF_INET6"
      "AF_NETLINK"
    ];
  }
  // (if runsNode then nodeHardening else serverHardening);

  # The node agent mounts pod volumes that containerd must see, so the unit
  # stays in the host mount namespace: no option that implies a private one
  # (ProtectSystem, ProtectHome, PrivateTmp, ReadWritePaths, ProtectKernelLogs,
  # ProtectKernelModules, ...). It sets the setgid bit on fsGroup volume
  # directories, so RestrictSUIDSGID is out as well.
  nodeHardening = {
    CapabilityBoundingSet = [
      "CAP_SYS_ADMIN" # mount and unmount volumes
      "CAP_NET_ADMIN" # links, routes, WireGuard, nftables, conntrack
      "CAP_NET_BIND_SERVICE" # a --secure-port below 1024, NFS mounts
      "CAP_CHOWN" # fsGroup, files of projected volumes
      "CAP_FOWNER" # modes of volume files that belong to a pod's user
      "CAP_FSETID" # setgid on directories of a group that is not root's
      "CAP_DAC_OVERRIDE" # volumes and logs that belong to pods
    ];
    SystemCallFilter = [
      "@system-service"
      "@mount"
    ];
  };

  # A server that is no node only listens, and writes its own directories.
  serverHardening = {
    CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
    SystemCallFilter = [
      "@system-service"
      "~@privileged @resources"
    ];
    ProtectSystem = "strict";
    ReadWritePaths = [
      cfg.dataDir
    ]
    ++ lib.optional (cfg.snapshots.directory != null) "-${cfg.snapshots.directory}";
    ProtectHome = true;
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectControlGroups = true;
    ProtectKernelLogs = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    ProtectProc = "invisible";
    RestrictSUIDSGID = true;
    RemoveIPC = true;
    # Whoever is root is obeyed on these sockets, with or without capabilities.
    InaccessiblePaths = [
      "-/run/containerd"
      "-/run/dbus"
      "-/run/systemd/private"
    ];
  };

  # NixOS's own units for addresses are ordered against no target.
  scriptedAddresses = lib.optionals (!config.networking.useNetworkd) (
    map (interface: "network-addresses-${interface.name}.service") (
      lib.attrValues config.networking.interfaces
    )
  );

  secretFiles = lib.filter (file: file != null) [
    cfg.tokenFile
    cfg.agentTokenFile
    cfg.serverCaFile
    cfg.joinTokenFile
    cfg.tokenWebhook.configFile
    cfg.audit.webhookConfigFile
    cfg.encryption.configFile
  ];
in
{
  imports = [
    ./images.nix
    ./node-flags.nix
    ./server-flags.nix
    (lib.mkRenamedOptionModule
      [ "services" "vibernetes" "extraArgs" ]
      [ "services" "vibernetes" "extraFlags" ]
    )
  ];

  options.services.vibernetes = {
    enable = lib.mkEnableOption "Vibernetes";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The vibernetes package to run.";
    };

    role = lib.mkOption {
      type = lib.types.enum [
        "server"
        "agent"
      ];
      default = "server";
      description = "`server` runs the control plane and a node agent; `agent` runs a worker node only.";
    };

    disableAgent = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Run the control plane only: this server is no node and runs no pods.
        The unit then has no rights on the machine beyond its own directories,
        and containerd is not set up. Files the options name must be readable
        for root by their mode.
      '';
    };

    slice = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Run the unit in a slice of its own, `vibernetes.slice`, beside that
          of the pods instead of inside system.slice, with the weights below.
          For machines on which pods and the control plane compete, such as a
          single board with one disk.
        '';
      };

      cpuWeight = lib.mkOption {
        type = lib.types.ints.between 1 10000;
        default = 500;
        description = ''
          Share of the CPU when it is contended. All pods together weigh about
          39 for each CPU of the machine, system.slice 100.
        '';
      };

      ioWeight = lib.mkOption {
        type = lib.types.ints.between 1 10000;
        default = 500;
        description = ''
          Share of the disk when it is contended; pods and system.slice weigh
          100. Has an effect only with the I/O scheduler bfq or with iocost.
        '';
      };

      memoryLow = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = if cfg.role == "server" then "300M" else "100M";
        defaultText = lib.literalExpression ''if config.services.vibernetes.role == "server" then "300M" else "100M"'';
        description = ''
          Memory of the unit the kernel takes back only when nothing else is
          left. Not a reservation: keep pods off it with kubeReserved.
        '';
      };
    };

    dataDir = lib.mkOption {
      type = lib.types.path;
      default = "/var/lib/vibernetes";
      description = "Directory holding all persistent state.";
    };

    nodeIp = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "192.168.1.10";
      description = ''
        Address of this machine in the cluster. Unset, the binary takes the
        address of the interface the default route leaves through. Never a
        loopback address. In a cluster of both IP families, one address of
        each, separated by a comma, the primary family first.
      '';
    };

    serverUrl = lib.mkOption {
      type = lib.types.nullOr (lib.types.either lib.types.str (lib.types.listOf lib.types.str));
      default = null;
      example = [
        "https://192.168.1.10:6443"
        "https://192.168.1.11:6443"
      ];
      description = ''
        URL of the API server an agent joins, or several, tried in this order.
        Required for role `agent`. Once joined, the agent learns the servers
        of the cluster by itself.
      '';
    };

    tokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      example = "/run/secrets/vibernetes-token";
      description = ''
        File holding a node token, `<id>.<secret>`. On a server, agents can join
        with this token for 24 hours from the first start that sees it. An agent
        needs it to join, and again when the cluster no longer takes its
        certificate; in between it starts without. An agent's file may carry
        the hash of the cluster's certificate authority after the token, as
        `vibernetes token create` prints it; otherwise set caCertHash.
        Keep it out of the Nix store.
      '';
    };

    agentTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      example = "/run/secrets/vibernetes-agent-token";
      description = ''
        File on a server holding standing tokens, as `vibernetes token generate`
        prints them, that agents can join with for as long as the file holds
        them. Each says which node it is for, `node=<name>`, or `node=*` for
        any. The same on every server; nobody but its owner may read it. For
        machines declared before the cluster exists: agents get the token as
        their tokenFile. A token that ends within hours is the safer choice
        where somebody is there to make one.
      '';
    };

    agentTokenExpires = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "2030-01-31T00:00:00Z";
      description = "When the tokens in agentTokenFile end. Unset, they do not.";
    };

    serverCaFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      example = "/run/secrets/vibernetes-server-ca";
      description = ''
        File holding certificate and key of the certificate authority a new
        cluster is to have, as `vibernetes certificate create-ca` makes it.
        Agents can then be given its hash before the first server has started.
        Without effect on a cluster that has an authority; a server that joins
        one with another authority refuses to.
      '';
    };

    caCertHash = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "sha384:…";
      description = ''
        Hash of the cluster's certificate authority an agent checks the server
        against, as `vibernetes token ca-hash` prints it. Not needed when the
        token file carries it.
      '';
    };

    advertiseAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Address clients are told to reach this server at. Defaults to the node address.";
    };

    tlsSans = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "k8s.example.org" ];
      description = "Further names and addresses in the serving certificate of the API server.";
    };

    clusterInit = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Start a control plane that further servers can join. Excludes `join`.
        A server with neither runs alone, or resumes the membership it has.
      '';
    };

    join = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "192.168.1.10:6444";
      description = ''
        Join the control plane that the server at this address, `<ip>:<clusterPort>`,
        is a member of. Needs joinTokenFile. Excludes `clusterInit`.
      '';
    };

    joinTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        File holding the token a server joins a control plane with, as
        `vibernetes member token` printed it on a member. Required with `join`.
        A token of `vibernetes member standing-token` is for hosts declared
        before the control plane exists: set the same file on every server,
        the one with `clusterInit` included.
      '';
    };

    clusterCidr = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "10.42.0.0/16"
        "fd00:42::/48"
      ];
      description = ''
        Address ranges of pods: one, or one of each IP family, the primary
        family first. The same on every server and agent. Empty, the binary's
        default 10.42.0.0/16 applies.
      '';
    };

    serviceCidr = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "10.43.0.0/16"
        "fd00:43::/112"
      ];
      description = ''
        Address ranges of Services on a server: one, or one of each IP family,
        the primary family first. Empty, the binary's default 10.43.0.0/16
        applies.
      '';
    };

    routerAdvertisementsOn = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "eth0" ];
      description = ''
        Uplink interfaces on which this host keeps accepting IPv6 router
        advertisements (accept_ra = 2). A node with an IPv6 pod range forwards
        IPv6, and a forwarding host otherwise ignores advertisements: one that
        learns its address or default route from them loses both when they
        expire. Name the uplink of such a host; leave it empty where IPv6 is
        configured statically. Named explicitly and never set for all
        interfaces, since a pod could then advertise routes to its node.
      '';
    };

    clusterDns = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Address of cluster DNS. Defaults to the tenth address of the Service
        range. The same on every node. `none` on a cluster without DNS, whose
        pods resolve as their node does; needs disableCoredns on servers.
      '';
    };

    clusterDomain = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "k8s.example.org";
      description = "DNS domain of the cluster, `cluster.local` by default. The same on every machine.";
    };

    systemReserved = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        cpu = "200m";
        memory = "500Mi";
      };
      description = ''
        What of the node is kept from pods for the system: `cpu`, `memory`,
        `ephemeral-storage` and `pid`.
      '';
    };

    kubeReserved = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        memory = "300Mi";
      };
      description = ''
        What of the node is kept from pods for the node's own services, in
        addition to systemReserved.
      '';
    };

    cpuManagerPolicy = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "none"
          "static"
        ]
      );
      default = null;
      description = ''
        With `static`, containers of Guaranteed pods that ask for whole CPUs
        get them for themselves. Needs reservedCpus.
      '';
    };

    cpuManagerPolicyOptions = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        full-pcpus-only = "true";
      };
      description = "Options of the static CPU manager policy, named as the kubelet names them.";
    };

    memoryManagerPolicy = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "None"
          "Static"
        ]
      );
      default = null;
      description = ''
        With `Static`, memory and huge pages of Guaranteed pods are set aside
        on NUMA nodes. Needs reservedMemory.
      '';
    };

    topologyManagerPolicy = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "none"
          "best-effort"
          "restricted"
          "single-numa-node"
        ]
      );
      default = null;
      description = "How far CPUs, memory and devices of a container must share NUMA nodes.";
    };

    topologyManagerPolicyOptions = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        prefer-closest-numa-nodes = "true";
      };
      description = "Options of the topology manager policy, named as the kubelet names them.";
    };

    topologyManagerScope = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "container"
          "pod"
        ]
      );
      default = null;
      description = "Whether NUMA nodes are chosen for each container or for the pod as a whole.";
    };

    reservedCpus = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "0-1";
      description = "CPUs of the system that no container gets for itself.";
    };

    reservedMemory = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "0:memory=100Mi" ];
      description = ''
        Memory and huge pages of a NUMA node that are the system's, each as
        `<node>:<type>=<quantity>[,<type>=<quantity>...]`. With the Static
        memory manager policy the memory must add up to what the node keeps
        from pods.
      '';
    };

    disablePodNetwork = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Leave the pod network to a CNI plugin that installs itself: containerd
        reads /etc/cni/net.d and looks for plugins in /opt/cni/bin as well.
        Needs disableNetworkPolicy. The same on every machine.
      '';
    };

    disableNetworkPolicy = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enforce no NetworkPolicy. The same on every machine.";
    };

    disableServiceProxy = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Program no Services. The same on every machine.";
    };

    disableCoredns = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Deploy no cluster DNS; bring your own at clusterDns.";
    };

    corednsImage = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Image of the CoreDNS addon, instead of the one the binary names.";
    };

    corednsReplicas = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = ''
        Replicas of the CoreDNS addon, set back whenever a server starts. Unset,
        it is one until somebody scales the Deployment. They are spread over the
        nodes, one each: those beyond the number of nodes wait. The same on
        every server.
      '';
    };

    admissionControlConfigFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        AdmissionConfiguration file of a server: what admission plugins are
        told, such as PodSecurity the levels of namespaces without labels.
        The same on every server.
      '';
    };

    enableAdmissionPlugins = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "AlwaysPullImages" ];
      description = "Admission plugins a server runs besides the default ones.";
    };

    disableAdmissionPlugins = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Default admission plugins a server does not run.";
    };

    wireguardPort = lib.mkOption {
      type = lib.types.port;
      default = 51820;
      description = "UDP port of the node-to-node WireGuard mesh. The same on every node.";
    };

    mtu = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      example = 1370;
      description = ''
        MTU of the pod network. Unset, the node derives it from its uplink;
        set it where the path between the nodes takes less than the uplink.
      '';
    };

    securePort = lib.mkOption {
      type = lib.types.port;
      default = 6443;
      description = "TCP port of the Kubernetes API on a server. Agents name it in serverUrl.";
    };

    clusterPort = lib.mkOption {
      type = lib.types.port;
      default = 6444;
      description = "TCP port the servers of a control plane with several members reach each other on.";
    };

    controlPlanePeers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "192.168.1.11"
        "192.168.1.12"
      ];
      description = ''
        Addresses of the other servers of the control plane. With openFirewall,
        clusterPort is open to these only; empty, it is open to every address
        that does not come from a pod.
      '';
    };

    podHostPorts = lib.mkOption {
      type = lib.types.listOf lib.types.port;
      default = [ ];
      description = ''
        TCP ports of services on this machine itself that pods may reach, next
        to the Kubernetes API and the node ports. With openFirewall, pods reach
        nothing else on the host.
      '';
    };

    podsReachKubelet = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Let pods of this node reach the kubelet API, TCP 10250, of every node.
        Clusters that collect kubelet metrics from pods need it. The kubelet's
        own authentication and authorization are then the only protection of
        that port against pods.
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open what a node needs in the NixOS firewall, for IPv4 and IPv6
        alike, since the binary listens on both:

        - UDP wireguardPort (51820): the mesh between the nodes
        - TCP 10250: the kubelet API, not from pods unless podsReachKubelet
        - TCP and UDP nodePortRange (30000-32767): NodePort services and
          their health checks
        - on a server, TCP securePort (6443): the Kubernetes API
        - on a server, TCP clusterPort (6444): the other servers of the
          control plane, see controlPlanePeers; not from pods

        Pods are forwarded freely. On the host itself they reach the API, the
        node ports and podHostPorts. A pod's packets to another node carry its
        own node's address once they leave through the uplink, so this filter
        cannot tell them from the node's; the node agent's own rules drop pod
        traffic to the kubelet port, clusterPort and wireguardPort of every
        node where it leaves the pod, with or without this option.
      '';
    };

    openFirewallFrom = lib.mkOption {
      type = lib.types.listOf (lib.types.addCheck lib.types.str isRange);
      default = [ ];
      example = [
        "192.0.2.0/24"
        "2001:db8:1::/64"
      ];
      description = ''
        Source ranges that the ports of openFirewall take connections from;
        every other source is dropped, of IPv4 and IPv6 alike. Empty, they take
        them from everywhere. The ranges have to cover the address of every
        node, and of the clients of the API and of node ports, also those that
        come through a VPN. Pods and the machine itself need no entry; with
        disablePodNetwork the pod range does.

        This also limits node ports, which the rules of networking.firewall
        cannot: a node port with endpoints is forwarded to a pod before they
        apply. Host ports of pods are not limited.
      '';
    };

    publicNodePorts =
      lib.genAttrs
        [
          "tcp"
          "udp"
        ]
        (
          protocol:
          lib.mkOption {
            type = lib.types.listOf lib.types.port;
            default = [ ];
            example = [ 30080 ];
            description = ''
              Node ports that take ${lib.toUpper protocol} from every source, of IPv4 and IPv6 alike,
              where openFirewallFrom limits the other node ports; each lies in
              nodePortRange, and a Service gets one by naming it as its
              nodePort. Without openFirewallFrom every node port is open to
              every source already.
            '';
          }
        );

    nodePortRange = lib.mkOption {
      type = lib.types.submodule {
        options = {
          from = lib.mkOption { type = lib.types.port; };
          to = lib.mkOption { type = lib.types.port; };
        };
      };
      default = {
        from = 30000;
        to = 32767;
      };
      description = ''
        The ports the API server gives to NodePort services and to their
        health checks; the same on every server. Opened with openFirewall.
      '';
    };

    resolvConf = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        The resolver configuration pods inherit. By default the first of
        /etc/resolv.conf and /run/systemd/resolve/resolv.conf that names no
        resolver on the machine itself.
      '';
    };

    failSwapOn = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether the node refuses to start on a machine with swap on. Without
        it the node starts and warns; pods get none of the swap unless
        swapBehavior shares it.
      '';
    };

    protectKernelDefaults = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Whether the node refuses to start where kernel settings differ from
        those it needs, and names them, instead of setting them. Of these
        the module sets only vm.overcommit_memory; the others then belong in
        boot.kernel.sysctl.
      '';
    };

    swapBehavior = lib.mkOption {
      type = lib.types.enum [
        "NoSwap"
        "LimitedSwap"
      ];
      default = "NoSwap";
      description = ''
        What pods get of the machine's swap: none, or with LimitedSwap a
        share for the containers of burstable pods by the memory they request.
      '';
    };

    podManifestPath = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/etc/vibernetes/manifests";
      description = ''
        Directory of static pod manifests: the node runs the pods described there,
        with or without an API server. `null` keeps agent/pod-manifests in the data directory; an
        empty string turns static pods off.
      '';
    };

    imageCredentialProviderConfig = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Configuration of the image credential providers (kind CredentialProviderConfig
        of kubelet.config.k8s.io/v1), a file or a directory of files. Needs
        imageCredentialProviderBinDir.
      '';
    };

    imageCredentialProviderBinDir = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Directory of the image credential providers' programs, each named as in the configuration.";
    };

    schedulerConfig = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        A KubeSchedulerConfiguration of kubescheduler.config.k8s.io/v1: the
        scheduler's profiles and their plugins. Every server of a control plane
        needs the same one.
      '';
    };

    serializeImagePulls = lib.mkOption {
      type = lib.types.nullOr lib.types.bool;
      default = null;
      description = "Whether images are pulled one at a time; by default they are, unless maxParallelImagePulls is above 1.";
    };

    maxParallelImagePulls = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = "How many images are pulled at a time when they are not pulled one at a time; unlimited when unset.";
    };

    enableSystemLogHandler = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Serve the files of /var/log on the kubelet API under /logs/, to callers the
        API server allows nodes/log or nodes/proxy.
      '';
    };

    kubeletTokenAuth = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Take bearer tokens on the kubelet API besides client certificates, as a
        metrics collector with a service account sends them. The API server says
        whose a token is and what that user may do on the node.
      '';
    };

    kubeletHealthzPort = lib.mkOption {
      type = lib.types.nullOr lib.types.port;
      default = null;
      example = 10248;
      description = ''
        Port of 127.0.0.1 that answers /healthz without TLS or credentials, for
        health checks on the node itself. Everything on the machine reaches it.
      '';
    };

    proxyHealthzBindAddress = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "192.0.2.10:10256";
      description = ''
        Address, with or without a port, at which the service proxy answers
        /healthz and /livez without TLS or credentials, for load balancers
        outside the cluster that ask which nodes take connections. `null`
        keeps it on the machine itself, port 10256. The firewall is not
        opened for it, with openFirewall neither: open the port to the load
        balancer alone.
      '';
    };

    reservedHostPorts = lib.mkOption {
      type = lib.types.listOf lib.types.port;
      default = [ ];
      example = [
        22
        53
      ];
      description = ''
        Ports of other services of this machine, next to those of the cluster,
        that no pod gets as host port and no Service as node port. A pod with
        one of them would receive what clients send to the service.
      '';
    };

    snapshots = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = cfg.role == "server";
        defaultText = lib.literalExpression ''config.services.vibernetes.role == "server"'';
        description = ''
          Whether the server saves a snapshot of the API state on a schedule. A
          single server whose store is damaged refuses to start; restoring a
          snapshot is then the only way back. A snapshot needs `sealing.key`
          and `pki/` of the data directory to be restored: copy those off the
          machine once.
        '';
      };

      schedule = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "0 * * * *";
        description = ''
          When to save, in UTC, as five cron fields: minute, hour, day of
          month, month, day of week; numbers only. `null` keeps the server's
          schedule, every twelve hours.
        '';
      };

      directory = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        example = "/mnt/backup/vibernetes";
        description = ''
          Where the snapshots go. `null` keeps `<dataDir>/snapshots`, which is
          lost with the disk of the data directory: name a directory on
          another disk or copy the files off the machine.
        '';
      };

      keep = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        description = "How many snapshots stay. `null` keeps the server's five.";
      };
    };

    logLevel = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "warn,v8s_store=debug";
      description = ''
        `error`, `warn`, `info`, `debug` or `trace`, `info` by default; for a
        part of the program as `<target>=<level>`, with commas between several.
      '';
    };

    loggingFormat = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "text"
          "json"
        ]
      );
      default = null;
      description = "How the log is written, `text` by default; `json` is one object per line.";
    };

    extraFlags = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "--cluster-cidr=10.42.0.0/16" ];
      description = "Further flags, after those the options above produce; see `vibernetes server --help` and `vibernetes agent --help`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !(cfg.snapshots.enable && cfg.role == "agent");
        message = "services.vibernetes.snapshots: an agent has no state to save; snapshots are for role server.";
      }
      {
        assertion = onePerFamily cfg.clusterCidr;
        message = "services.vibernetes.clusterCidr takes one range, or one IPv4 and one IPv6 range; got: ${toString cfg.clusterCidr}";
      }
      {
        assertion = onePerFamily cfg.serviceCidr;
        message = "services.vibernetes.serviceCidr takes one range, or one IPv4 and one IPv6 range; got: ${toString cfg.serviceCidr}";
      }
      {
        assertion = cfg.routerAdvertisementsOn == [ ] || lib.any isIpv6 cfg.clusterCidr;
        message = "services.vibernetes.routerAdvertisementsOn is for a node with an IPv6 pod range: clusterCidr names none.";
      }
      {
        assertion = cfg.disablePodNetwork -> cfg.disableNetworkPolicy;
        message = "services.vibernetes.disablePodNetwork needs disableNetworkPolicy: the node cannot enforce policies over links that are not its own.";
      }
      {
        assertion = cfg.disablePodNetwork -> cfg.podHostPorts == [ ];
        message = "services.vibernetes.podHostPorts knows pods by the links of the built-in pod network; with disablePodNetwork open the ports in networking.firewall.";
      }
      {
        assertion =
          cfg.openFirewallFrom == [ ]
          || (
            cfg.openFirewall
            && config.networking.firewall.enable
            && lib.elem config.networking.firewall.backend [
              "iptables"
              "nftables"
            ]
          );
        message = "services.vibernetes.openFirewallFrom needs openFirewall and the NixOS firewall, with its iptables or nftables backend.";
      }
      {
        assertion = lib.all (port: cfg.nodePortRange.from <= port && port <= cfg.nodePortRange.to) (
          cfg.publicNodePorts.tcp ++ cfg.publicNodePorts.udp
        );
        message = "services.vibernetes.publicNodePorts lie in nodePortRange; other ports of the machine are opened in networking.firewall.";
      }
      {
        assertion = !(cfg.clusterInit && cfg.join != null);
        message = "services.vibernetes: clusterInit and join exclude each other.";
      }
      {
        assertion = cfg.join == null || cfg.joinTokenFile != null;
        message = "services.vibernetes.join needs joinTokenFile.";
      }
      {
        assertion = !lib.any (file: lib.hasPrefix builtins.storeDir (toString file)) secretFiles;
        message = "services.vibernetes: a file with a secret is in the Nix store, where everybody can read it; name a path outside it, such as one of sops-nix or agenix.";
      }
      {
        assertion = cfg.role == "agent" || cfg.clusterDns != "none" || cfg.disableCoredns;
        message = "services.vibernetes.clusterDns = \"none\" needs disableCoredns.";
      }
      {
        assertion = cfg.role != "agent" || (cfg.serverUrl != null && cfg.serverUrl != [ ]);
        message = "services.vibernetes: role agent needs serverUrl.";
      }
      {
        assertion =
          cfg.role == "server"
          || (
            !cfg.clusterInit
            && cfg.join == null
            && cfg.joinTokenFile == null
            && cfg.agentTokenFile == null
            && cfg.serverCaFile == null
            && cfg.advertiseAddress == null
            && cfg.tlsSans == [ ]
            && !cfg.disableAgent
            && !cfg.disableCoredns
            && cfg.corednsImage == null
            && cfg.corednsReplicas == null
            && cfg.schedulerConfig == null
          );
        message = "services.vibernetes: clusterInit, join, joinTokenFile, agentTokenFile, serverCaFile, advertiseAddress, tlsSans, disableAgent, disableCoredns, corednsImage, corednsReplicas and schedulerConfig are for role server.";
      }
      {
        assertion = cfg.agentTokenExpires == null || cfg.agentTokenFile != null;
        message = "services.vibernetes.agentTokenExpires needs agentTokenFile.";
      }
      {
        assertion = cfg.role == "agent" || (cfg.serverUrl == null && cfg.caCertHash == null);
        message = "services.vibernetes: serverUrl and caCertHash are for role agent.";
      }
      {
        assertion = cfg.nodeIp == null || !(lib.hasPrefix "127." cfg.nodeIp || cfg.nodeIp == "::1");
        message = "services.vibernetes.nodeIp must not be a loopback address.";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    systemd.tmpfiles.rules = [
      "d ${cfg.dataDir} 0700 root root -"
    ]
    ++ lib.optionals runsNode [
      "d ${cfg.dataDir}/cni 0700 root root -"
      "d ${cniConfDir} 0700 root root -"
      "d /var/lib/kubelet 0700 root root -"
    ]
    ++ lib.optionals (runsNode && cfg.disablePodNetwork) [
      "d /etc/cni/net.d 0755 root root -"
      "d /opt/cni/bin 0755 root root -"
    ];

    systemd.slices.vibernetes = lib.mkIf cfg.slice.enable {
      description = "Vibernetes";
      sliceConfig = {
        CPUWeight = cfg.slice.cpuWeight;
        IOWeight = cfg.slice.ioWeight;
        MemoryLow = lib.mkIf (cfg.slice.memoryLow != null) cfg.slice.memoryLow;
      };
    };

    boot.kernelModules = lib.mkIf runsNode (
      [
        "overlay"
        "nf_tables"
        "nf_conntrack"
        "nf_nat"
        "wireguard"
        "veth"
      ]
      ++ lib.optional bridgesPassFilter "br_netfilter"
    );

    boot.kernel.sysctl =
      lib.optionalAttrs runsNode {
        "net.ipv4.ip_forward" = 1;
        "vm.overcommit_memory" = 1;
      }
      // lib.optionalAttrs bridgesPassFilter {
        "net.bridge.bridge-nf-call-iptables" = 1;
        "net.bridge.bridge-nf-call-ip6tables" = 1;
      }
      // lib.listToAttrs (
        map (interface: {
          name = "net.ipv6.conf.${interface}.accept_ra";
          value = 2;
        }) cfg.routerAdvertisementsOn
      );

    networking.nftables.tables.${sourcesTable} = lib.mkIf (cfg.openFirewallFrom != [ ]) {
      family = "inet";
      content = sourcesRules;
    };

    networking.firewall = lib.mkIf cfg.openFirewall (
      {
        allowedUDPPorts = lib.optional (runsNode && !cfg.disablePodNetwork) cfg.wireguardPort;
        allowedTCPPorts = lib.optional (cfg.role == "server") cfg.securePort;
        # A node port with endpoints is forwarded and never meets the input rules;
        # these admit the health check ports, which the agent itself listens on, and
        # let a node port without endpoints be refused instead of dropped.
        allowedTCPPortRanges = lib.optional runsNode cfg.nodePortRange;
        allowedUDPPortRanges = lib.optional runsNode cfg.nodePortRange;
        interfaces.${meshInterface}.allowedTCPPorts = cfg.podHostPorts;
      }
      // (
        if config.networking.nftables.enable then
          {
            extraInputRules =
              lib.optionalString (cfg.podHostPorts != [ ]) ''
                iifgroup ${podLinkGroup} tcp dport { ${podHostPortList} } accept comment "from pods"
              ''
              + lib.optionalString runsNode ''
                ${
                  lib.optionalString (!cfg.podsReachKubelet) "${notFromPods} "
                }tcp dport 10250 accept comment "kubelet"
              ''
              + lib.optionalString (cfg.role == "server") (
                if cfg.controlPlanePeers == [ ] then
                  ''
                    ${notFromPods} tcp dport ${toString cfg.clusterPort} accept comment "control plane"
                  ''
                else
                  lib.concatMapStrings (peer: ''
                    ${notFromPods} ${
                      if lib.hasInfix ":" peer then "ip6" else "ip"
                    } saddr ${peer} tcp dport ${toString cfg.clusterPort} accept comment "control plane"
                  '') cfg.controlPlanePeers
              );
          }
        else
          {
            # Runs after the rules for the allowed ports and before the final refusal.
            extraCommands =
              lib.optionalString (cfg.podHostPorts != [ ]) ''
                ip46tables -A nixos-fw -m devgroup --src-group ${podLinkGroup} -p tcp -m multiport --dports ${podHostPortList} -j nixos-fw-accept
              ''
              + lib.optionalString runsNode ''
                ${lib.concatMapStrings
                  (fromPods: ''
                    ip46tables -A nixos-fw ${fromPods} -p tcp -m multiport --dports ${
                      lib.optionalString (!cfg.podsReachKubelet) "10250,"
                    }${toString cfg.clusterPort} -j nixos-fw-refuse
                  '')
                  [
                    "-i ${meshInterface}"
                    "-m devgroup --src-group ${podLinkGroup}"
                  ]
                }
                ip46tables -A nixos-fw -p tcp --dport 10250 -j nixos-fw-accept
              ''
              + lib.optionalString (cfg.role == "server") (
                if cfg.controlPlanePeers == [ ] then
                  ''
                    ip46tables -A nixos-fw -p tcp --dport ${toString cfg.clusterPort} -j nixos-fw-accept
                  ''
                else
                  lib.concatMapStrings (peer: ''
                    ${
                      if lib.hasInfix ":" peer then "ip6tables" else "iptables"
                    } -A nixos-fw -s ${peer} -p tcp --dport ${toString cfg.clusterPort} -j nixos-fw-accept
                  '') cfg.controlPlanePeers
              )
              + ''
                ${sourcesCommand}
              '';
          }
      )
      // {
        # Only read when the firewall filters forwarded packets, which needs the
        # nftables backend. Forwarded host ports are accepted there already.
        extraForwardRules = ''
          iifname "${meshInterface}" accept comment "from pods of other nodes"
          iifgroup ${podLinkGroup} accept comment "from pods"
          oifname "${meshInterface}" accept comment "to pods of other nodes"
          oifgroup ${podLinkGroup} accept comment "to pods"
        '';
      }
    );

    # Both roles run a node agent, which drives containerd over CRI. The agent
    # writes the CNI configuration into cniConfDir once it knows its pod CIDR.
    virtualisation.containerd = lib.mkIf runsNode {
      enable = true;
      settings = {
        version = lib.mkForce 4;
        plugins."io.containerd.cri.v1.runtime" = {
          containerd = {
            default_runtime_name = "crun";
            runtimes.crun = {
              runtime_type = "io.containerd.runc.v2";
              options = {
                BinaryName = lib.getExe pkgs.crun;
                SystemdCgroup = true;
              };
            };
          };
          cni = {
            bin_dirs = [
              "${pkgs.cni-plugins}/bin"
            ]
            ++ lib.optional cfg.disablePodNetwork "/opt/cni/bin";
            conf_dir = if cfg.disablePodNetwork then "/etc/cni/net.d" else cniConfDir;
          };
          # containerd leaves the huge page limits of containers out by default.
          disable_hugetlb_controller = false;
        };
      };
    };

    # containerd watches cniConfDir from its start on. A filesystem mounted over it later,
    # as one with `nofail` is, would hide what the agent writes there.
    systemd.services.containerd = lib.mkIf (runsNode && !cfg.disablePodNetwork) {
      unitConfig.RequiresMountsFor = [ cfg.dataDir ];
    };

    systemd.services.vibernetes = {
      description = "Vibernetes ${cfg.role}";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      requires = lib.optional runsNode "containerd.service";
      # What comes before the unit at boot stays until the unit has stopped: when the
      # machine goes down, the agent still stops the pods and reports them.
      after = [
        "network.target"
        "network-online.target"
        "nss-lookup.target"
        "remote-fs.target"
      ]
      ++ scriptedAddresses
      ++ lib.optional runsNode "containerd.service";
      unitConfig = {
        RequiresMountsFor = [ cfg.dataDir ] ++ lib.optional runsNode "/var/lib/kubelet";
        # A file that is not there is a mistake in the configuration, not one that is late.
        WantsMountsFor = map toString (
          secretFiles
          ++ lib.filter (path: path != null && path != "-") [
            cfg.podManifestPath
            cfg.audit.logPath
            cfg.snapshots.directory
          ]
        );
      };
      # nft programs the pod network and Services; mount attaches volumes, and the rest
      # brings in and formats disks of a storage network.
      path = [
        pkgs.nftables
        pkgs.util-linux
      ]
      ++ config.system.fsPackages
      ++ lib.optional config.services.openiscsi.enable config.services.openiscsi.package
      ++ lib.optional config.services.multipath.enable config.services.multipath.package;

      serviceConfig = {
        ExecStart = lib.escapeShellArgs (
          [
            (lib.getExe cfg.package)
            cfg.role
          ]
          ++ [ "--data-dir=${cfg.dataDir}" ]
          ++ flag "node-ip" cfg.nodeIp
          ++ flag "token-file" cfg.tokenFile
          ++ flag "cluster-dns" cfg.clusterDns
          ++ flag "cluster-domain" cfg.clusterDomain
          ++ flag "pod-manifest-path" cfg.podManifestPath
          ++ flag "image-credential-provider-config" cfg.imageCredentialProviderConfig
          ++ flag "image-credential-provider-bin-dir" cfg.imageCredentialProviderBinDir
          ++ lib.optional cfg.enableSystemLogHandler "--enable-system-log-handler"
          ++ lib.optional cfg.kubeletTokenAuth "--kubelet-token-auth"
          ++ flag "kubelet-healthz-port" cfg.kubeletHealthzPort
          ++ flag "proxy-healthz-bind-address" cfg.proxyHealthzBindAddress
          ++
            lib.optional (cfg.reservedHostPorts != [ ])
              "--reserved-host-ports=${lib.concatMapStringsSep "," toString cfg.reservedHostPorts}"
          ++ lib.optional (
            cfg.serializeImagePulls != null
          ) "--serialize-image-pulls=${lib.boolToString cfg.serializeImagePulls}"
          ++ flag "max-parallel-image-pulls" cfg.maxParallelImagePulls
          ++ optionsFlag "system-reserved" cfg.systemReserved
          ++ optionsFlag "kube-reserved" cfg.kubeReserved
          ++ flag "cpu-manager-policy" cfg.cpuManagerPolicy
          ++ optionsFlag "cpu-manager-policy-options" cfg.cpuManagerPolicyOptions
          ++ flag "memory-manager-policy" cfg.memoryManagerPolicy
          ++ flag "topology-manager-policy" cfg.topologyManagerPolicy
          ++ optionsFlag "topology-manager-policy-options" cfg.topologyManagerPolicyOptions
          ++ flag "topology-manager-scope" cfg.topologyManagerScope
          ++ flag "reserved-cpus" cfg.reservedCpus
          ++ map (reserved: "--reserved-memory=${reserved}") cfg.reservedMemory
          ++ map (range: "--cluster-cidr=${range}") cfg.clusterCidr
          ++ lib.optional cfg.disablePodNetwork "--disable-pod-network"
          ++ lib.optional cfg.disableNetworkPolicy "--disable-network-policy"
          ++ lib.optional cfg.disableServiceProxy "--disable-service-proxy"
          ++ lib.optional cfg.podsReachKubelet "--allow-pods-to-kubelet"
          ++ [ "--wireguard-port=${toString cfg.wireguardPort}" ]
          ++ flag "mtu" cfg.mtu
          ++ lib.optionals (cfg.role == "server") (
            [
              "--secure-port=${toString cfg.securePort}"
              "--cluster-port=${toString cfg.clusterPort}"
              "--service-node-port-range=${toString cfg.nodePortRange.from}-${toString cfg.nodePortRange.to}"
            ]
            ++ flag "agent-token-file" cfg.agentTokenFile
            ++ flag "agent-token-expires" cfg.agentTokenExpires
            ++ flag "server-ca-file" cfg.serverCaFile
            ++ flag "advertise-address" cfg.advertiseAddress
            ++ map (range: "--service-cluster-ip-range=${range}") cfg.serviceCidr
            ++ map (san: "--tls-san=${san}") cfg.tlsSans
            ++ lib.optional cfg.clusterInit "--cluster-init"
            ++ flag "join" cfg.join
            ++ flag "join-token-file" cfg.joinTokenFile
            ++ lib.optional cfg.disableAgent "--disable-agent"
            ++ lib.optional cfg.disableCoredns "--disable-coredns"
            ++ flag "coredns-replicas" cfg.corednsReplicas
            ++ flag "admission-control-config-file" cfg.admissionControlConfigFile
            ++ map (plugin: "--enable-admission-plugins=${plugin}") cfg.enableAdmissionPlugins
            ++ map (plugin: "--disable-admission-plugins=${plugin}") cfg.disableAdmissionPlugins
            ++ (
              if cfg.snapshots.enable then
                flag "snapshot-schedule" cfg.snapshots.schedule
                ++ flag "snapshot-dir" cfg.snapshots.directory
                ++ flag "snapshot-retention" cfg.snapshots.keep
              else
                [ "--disable-snapshots" ]
            )
            ++ flag "coredns-image" cfg.corednsImage
            ++ flag "scheduler-config" cfg.schedulerConfig
          )
          ++ lib.optionals (cfg.role == "agent") (
            lib.concatMap (flag "server") (lib.toList cfg.serverUrl) ++ flag "ca-cert-hash" cfg.caCertHash
          )
          ++ flag "resolv-conf" cfg.resolvConf
          ++ lib.optional cfg.failSwapOn "--fail-swap-on=true"
          ++ lib.optional cfg.protectKernelDefaults "--protect-kernel-defaults"
          ++ lib.optional (cfg.swapBehavior != "NoSwap") "--swap-behavior=${cfg.swapBehavior}"
          ++ flag "log-level" cfg.logLevel
          ++ flag "logging-format" cfg.loggingFormat
          ++ cfg.extraFlags
        );
        # Up once the role says so: a server when /readyz passes, an agent
        # when its node is fit for pods.
        Type = "notify";
        NotifyAccess = "main";
        # A server waits for a majority of its peers for as long as it takes.
        TimeoutStartSec = 0;
        Restart = "always";
        RestartSec = 5;
        # A mistake in the configuration stays visible as a failed unit.
        RestartPreventExitStatus = 2;
        WorkingDirectory = cfg.dataDir;
        UMask = "0077";
        # glibc gives freed memory back to the kernel from 128 KiB on, not from
        # a threshold that grows with use.
        Environment = "MALLOC_TRIM_THRESHOLD_=131072";

        # Pods live in their own cgroups and outlive a restart of the agent.
        Delegate = runsNode;
        KillMode = if runsNode then "process" else "control-group";
        TasksMax = "infinity";
        LimitNOFILE = 1048576;
        OOMScoreAdjust = -999;
        # Only CAP_SYSLOG may open the kernel log, but whoever holds it open may
        # read it: that is how the agent learns of processes killed for want of
        # memory.
        OpenFile = lib.mkIf runsNode "/dev/kmsg:kmsg:read-only,graceful";
        Slice = lib.mkIf cfg.slice.enable "vibernetes.slice";
      }
      // hardening;
    };
  };
}
