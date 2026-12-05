{
  lib,
  stdenvNoCC,
  fetchurl,
  _7zz,
}:
stdenvNoCC.mkDerivation {
  pname = "rex-server";
  version = "1.0.1";

  # Official Superlogical macOS ARM64 stable release DMG from the signed Sparkle
  # appcast (https://blob.superlogical.com/public/rex-app/stable-arm64/appcast.xml,
  # Stable 2275, Rex.app commit ff68aa438266429cdf8a836ddaae3fee60a10941),
  # containing the vendor Developer ID signed (AG92C3PT77) Rex 1.0.1 server
  # bundle (commit fd6318a2a8b1aeb29f554dc25d55aaaa8febbdb0, API revision 31).
  src = fetchurl {
    url = "https://blob.superlogical.com/public/rex-app/stable-arm64/Rex-1.0.0-2275.dmg";
    hash = "sha256-w0t06YzNvrMYlFU08jy0kzDZpFo+xNfl1x9dsSR5q2I=";
  };

  nativeBuildInputs = [_7zz];

  dontUnpack = true;
  dontConfigure = true;
  dontBuild = true;
  dontPatch = true;
  dontStrip = true;
  dontFixup = true;

  installPhase = ''
    runHook preInstall

    workdir="$(mktemp -d)"
    7zz x -bd -y "-o$workdir" "$src" 'Rex/Rex.app/Contents/Helpers/Rex Server.rex'

    src_bundle="$workdir/Rex/Rex.app/Contents/Helpers/Rex Server.rex"
    bundle="$out/libexec/RexServer.rex"

    test "$(find "$src_bundle" -type f | wc -l | tr -d ' ')" = "4"

    install -d -m 0755 \
      "$bundle/Contents/MacOS" \
      "$bundle/Contents/_CodeSignature" \
      "$bundle/Contents/Resources"

    install -m 0555 "$src_bundle/Contents/MacOS/rex" "$bundle/Contents/MacOS/rex"
    install -m 0444 "$src_bundle/Contents/Info.plist" "$bundle/Contents/Info.plist"
    install -m 0444 "$src_bundle/Contents/_CodeSignature/CodeResources" "$bundle/Contents/_CodeSignature/CodeResources"
    install -m 0444 "$src_bundle/Contents/Resources/App Icon.icns" "$bundle/Contents/Resources/App Icon.icns"

    test "$(find "$bundle" -type f | wc -l | tr -d ' ')" = "4"
    sha256sum -c - <<EOF
    da5c8d4e3fc4ffbe9c0443091fef9e31491ce49dd599da741f3f8d685aa9b2a9  $bundle/Contents/MacOS/rex
    99b755106992147494a56545aa5609cf89cc73b479f7d8acc5b1eb3e7f6a0d19  $bundle/Contents/Info.plist
    560ddc37434fab93ad1ed1486fffd41492c1a454488256790318d2ea21fac035  $bundle/Contents/_CodeSignature/CodeResources
    a0407a1799bb96c9bb74b731f284f24215fcd4a9eb57cda872a4d064cc5cc2fe  $bundle/Contents/Resources/App Icon.icns
    EOF

    mkdir -p "$out/bin"
    ln -s ../libexec/RexServer.rex/Contents/MacOS/rex "$out/bin/rex"

    runHook postInstall
  '';

  meta = {
    description = "Vendor-signed macOS Rex Server bundle (Rex 1.0.1, API revision 31)";
    homepage = "https://www.superlogical.com/rex/";
    license = lib.licenses.unfree;
    sourceProvenance = [lib.sourceTypes.binaryNativeCode];
    platforms = ["aarch64-darwin"];
    mainProgram = "rex";
  };
}
