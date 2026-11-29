/*
  armada-client commit-boundary gate image built with Nix + nix2container.
  Pins Node 18.20.4 (SPEC D1), official agy CLI, omp, POSIX/FHS tools, and the
  Lean 4.35.0 + Aeneas (c5eb4a2) toolchains (nix/lean.nix, nix/pins.nix) used
  by lean/ (see lean-toolchain).
*/
{
  pkgs,
  n2c,
  pins,
  lean,
  gateSrc,
}:
let
  toolPaths = [
    pkgs.bashInteractive
    pkgs.coreutils
    pkgs.gnugrep
    pkgs.gnused
    pkgs.findutils
    pkgs.which
    pkgs.git
    pkgs.cacert
    pkgs.curl
    pkgs.util-linux
    pkgs.shadow
    pkgs.catatonit
    pkgs.python312
    pins.node18
    pins.agy
    pins.omp
    pkgs.rustc
    pkgs.cargo
    pkgs.gcc
    pkgs.pkg-config
    pkgs.sqlite
  ];

  nixLdLibs = pkgs.runCommand "armada-client-gate-nix-ld-libs" { } ''
    mkdir -p $out/lib
    for d in ${pkgs.glibc}/lib ${pkgs.stdenv.cc.cc.lib}/lib ${pkgs.zlib}/lib ${pkgs.gmp}/lib ${pkgs.libuv}/lib; do
      for f in "$d"/*; do
        ln -sf "$f" "$out/lib/$(basename "$f")"
      done
    done
    ln -sf ${pkgs.glibc}/lib/ld-linux-x86-64.so.2 $out/lib/ld.so
  '';

  toolsEnv = pkgs.buildEnv {
    name = "armada-client-gate-tools";
    paths = toolPaths;
    ignoreCollisions = true;
  };

  toolsLayer = n2c.buildLayer {
    copyToRoot = [ toolsEnv ];
  };

  fhsRoot = pkgs.runCommand "armada-client-gate-fhs-root" { } ''
    mkdir -p $out/usr/bin $out/tmp $out/home $out/etc $out/lib64 $out/run/current-system/sw/share/nix-ld
    chmod 1777 $out/tmp
    ln -s ${pkgs.coreutils}/bin/env $out/usr/bin/env
    ln -s ${pkgs.nix-ld}/libexec/nix-ld $out/lib64/ld-linux-x86-64.so.2
    ln -s ${nixLdLibs}/lib $out/run/current-system/sw/share/nix-ld/lib
    cat > $out/etc/passwd <<'EOF'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/var/empty:/bin/false
EOF
    cat > $out/etc/group <<'EOF'
root:x:0:
nogroup:x:65534:
EOF
    cat > $out/etc/shadow <<'EOF'
root:!:1::::::
nobody:!:1::::::
EOF
    chmod 0640 $out/etc/shadow
    cat > $out/etc/gshadow <<'EOF'
root:!::
nogroup:!::
EOF
    chmod 0640 $out/etc/gshadow
    cat > $out/etc/login.defs <<'EOF'
UID_MIN 1000
UID_MAX 60000
GID_MIN 1000
GID_MAX 60000
CREATE_HOME yes
HOME_MODE 0755
USERGROUPS_ENAB yes
EOF
    cat > $out/etc/nsswitch.conf <<'EOF'
passwd: files
group: files
shadow: files
hosts: files dns
EOF
  '';

  fhsLayer = n2c.buildLayer {
    copyToRoot = [ fhsRoot ];
    layers = [ toolsLayer ];
  };

  nodeModules = pkgs.importNpmLock.buildNodeModules {
    npmRoot = gateSrc;
    nodejs = pins.node18;
  };

  nodeModulesLayer = n2c.buildLayer {
    copyToRoot = [
      (pkgs.runCommand "armada-client-node-modules" { } ''
        mkdir -p $out/gate
        cp -r ${nodeModules}/node_modules $out/gate/node_modules
        chmod -R u+w $out/gate/node_modules
      '')
    ];
    layers = [ fhsLayer ];
  };

  # Dedicated immutable layers for the Lean 4.35.0 + Aeneas toolchains, kept
  # separate from gateTree and nodeModulesLayer so a `lean/` or node_modules
  # change never invalidates the (large) toolchain layers.
  leanLayer = n2c.buildLayer {
    copyToRoot = [ lean.leanDispatch ];
    layers = [ fhsLayer ];
  };

  aeneasLayer = n2c.buildLayer {
    copyToRoot = [ pins.aeneas ];
    layers = [ fhsLayer ];
  };

  gateTree = pkgs.runCommand "armada-client-gate-tree" { } ''
    mkdir -p $out/gate
    cp -r ${gateSrc}/. $out/gate/
    chmod -R u+w $out/gate
  '';
in
n2c.buildImage {
  name = "localhost/armada-client-gate";
  layers = [
    toolsLayer
    fhsLayer
    nodeModulesLayer
    leanLayer
    aeneasLayer
  ];
  copyToRoot = [ gateTree ];
  config = {
    WorkingDir = "/gate";
    Env = [
      "PATH=/bin"
      "HOME=/tmp"
      "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
    ];
  };
}
