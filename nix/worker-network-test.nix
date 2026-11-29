{
  lib,
  pkgs,
  ...
}: {
  imports = [./worker-smoke.nix];

  image.repart.name = lib.mkForce "basecamp-worker-network-test";
  boot.kernelParams = lib.mkForce ["console=hvc0" "systemd.ssh_auto=no"];
  boot.blacklistedKernelModules = lib.mkForce [];
  networking.enableIPv6 = lib.mkForce true;
  networking.useNetworkd = true;
  networking.firewall.enable = false;
  services.resolved.enable = false;
  systemd.services.basecamp-smoke.enable = false;

  systemd.network.networks."20-virtio-test" = {
    matchConfig.Driver = "virtio_net";
    address = ["fd42:6261:7365::2/64"];
    # Emit an actual IPv6 packet for the filter test without needing an NDP reply.
    neighbors = [
      {
        Address = "fd42:6261:7365::1";
        LinkLayerAddress = "02:62:61:73:65:01";
      }
    ];
    networkConfig = {
      DHCP = "ipv4";
      IPv6AcceptRA = false;
    };
    dhcpV4Config.UseDNS = false;
  };

  # A disposable, unprivileged login for interactive probes on the serial console.
  users.users.probe = {
    isNormalUser = true;
    hashedPassword = "!";
    shell = pkgs.bashInteractive;
  };
  services.getty.autologinUser = "probe";
  environment.systemPackages = [
    pkgs.curl
    pkgs.iproute2
    pkgs.iputils
    (pkgs.runCommandCC "basecamp-vsock-probe" {} ''
      mkdir -p "$out/bin"
      "$CC" -Wall -Wextra -Werror ${../tests/softnet/vsock-probe.c} -o "$out/bin/basecamp-vsock-probe"
    '')
  ];
}
