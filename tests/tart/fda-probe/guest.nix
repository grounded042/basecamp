# Extend only the reviewed offline job image used by the FDA lab.
{pkgs, ...}: {
  systemd.services.basecamp-job.preStart = ''
    set -eu
    set -- /sys/block/vd*
    test "$*" = '/sys/block/vda /sys/block/vdb /sys/block/vdc'

    for device in /sys/bus/virtio/devices/*/device; do
      case "$(${pkgs.coreutils}/bin/cat "$device")" in
        0x0009|0x001a) exit 1 ;;
      esac
    done
    if ${pkgs.gnugrep}/bin/grep -Eq ' - (virtiofs|9p|nfs4?|cifs|fuse\.[^ ]+) ' /proc/self/mountinfo; then
      exit 1
    fi
    test ! -e /Volumes/BasecampFDALab/tart
    test ! -e /Volumes/Basecamp/tart
  '';
}
