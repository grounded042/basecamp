{
  config,
  modulesPath,
  pkgs,
  ...
}: {
  imports = [
    "${modulesPath}/image/repart.nix"
    "${modulesPath}/profiles/minimal.nix"
  ];

  nixpkgs.hostPlatform = "aarch64-linux";
  system.stateVersion = "26.11";

  boot.loader.grub.enable = false;
  boot.initrd.availableKernelModules = ["virtio_pci" "virtio_blk"];
  boot.initrd.kernelModules = ["virtio_console"];
  # The pinned ARM64 kernel builds virtio_net in, so modprobe cannot block it.
  boot.kernelParams = ["console=hvc0" "initcall_blacklist=virtio_net_driver_init"];
  boot.blacklistedKernelModules = ["virtio_net"];

  networking.enableIPv6 = false;
  networking.useDHCP = false;
  services.openssh.enable = false;
  # This console-only smoke image deliberately has no login credentials.
  users.allowNoPasswordLogin = true;
  users.mutableUsers = false;
  users.users.root.hashedPassword = "!";
  nix.enable = false;

  fileSystems."/" = {
    device = "/dev/disk/by-partlabel/basecamp-root";
    fsType = "ext4";
  };

  image.repart = {
    enable = true;
    name = "basecamp-worker-smoke";
    imageSize = "40G";
    partitions = {
      "10-esp" = {
        contents."/EFI/BOOT/BOOTAA64.EFI".source = "${pkgs.systemd}/lib/systemd/boot/efi/systemd-bootaa64.efi";
        contents."/EFI/Linux/${config.system.boot.loader.ukiFile}".source = "${config.system.build.uki}/${config.system.boot.loader.ukiFile}";
        repartConfig = {
          Type = "esp";
          Format = "vfat";
          SizeMinBytes = "256M";
        };
      };
      "20-root" = {
        storePaths = [config.system.build.toplevel];
        repartConfig = {
          Type = "root";
          Format = "ext4";
          Label = "basecamp-root";
        };
      };
    };
  };

  systemd.services.basecamp-smoke = {
    wantedBy = ["multi-user.target"];
    after = ["local-fs.target"];
    path = [pkgs.util-linux];
    serviceConfig = {
      Type = "oneshot";
      StandardOutput = "journal+console";
    };
    script = ''
      lsblk -o NAME,TYPE,SIZE,MOUNTPOINTS
      findmnt -o TARGET,SOURCE,FSTYPE
      for device in /sys/bus/virtio/devices/*; do
        [ -r "$device/device" ] || continue
        driver=unbound
        if [ -L "$device/driver" ]; then
          driver=$(readlink "$device/driver")
          driver="''${driver##*/}"
        fi
        printf '%s: %s %s\n' "''${device##*/}" "$(cat "$device/device")" "$driver"
      done
      printf 'Network interfaces:'
      printf ' %s' /sys/class/net/*
      printf '\n'
      if [ -d /sys/bus/virtio/drivers/virtio_net ] || [ "$(printf '%s\n' /sys/class/net/*)" != /sys/class/net/lo ]; then
        echo BASECAMP_SMOKE_NETWORK_UNEXPECTED >&2
        exit 1
      fi
      echo BASECAMP_SMOKE_READY
    '';
  };
}
