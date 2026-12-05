{
  description = "rop3 - a multi-arch, multi-format gadget / ROP-chain search tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs { inherit system; };
        python = pkgs.python3;

        # triton-library (Quarkslab's Triton) powers the optional --symbolic
        # chain validation. It is NOT in nixpkgs (the `triton` attr there is the
        # unrelated ML/GPU library), and upstream ships no sdist — only
        # prebuilt wheels. We install the official manylinux wheel and let
        # autoPatchelfHook relink its bundled .so against nixpkgs libraries.
        #
        # The wheel is CPython-ABI-specific (here: cp314) and x86_64-linux only,
        # so Triton support is gated to that platform. If nixpkgs' default
        # python3 moves off 3.14, bump the wheel URL/hash to the matching
        # cpXYZ-manylinux build from https://pypi.org/project/triton-library/.
        triton-library =
          if system == "x86_64-linux" then
            python.pkgs.buildPythonPackage rec {
              pname = "triton-library";
              version = "1.0.0rc4";
              format = "wheel";

              src = pkgs.fetchurl {
                url = "https://files.pythonhosted.org/packages/a4/ce/869d3e33e3d895980d4e85a6ddecaa0365f7fd1e631b5a0a7a6babac47e3/triton_library-1.0.0rc4-cp314-cp314-manylinux_2_34_x86_64.whl";
                hash = "sha256-WbAHhU3SMc7IBMEsU0V5BxDv8q26dtegZzsXdVH1B78=";
              };

              nativeBuildInputs = [ pkgs.autoPatchelfHook ];
              buildInputs = [
                pkgs.stdenv.cc.cc.lib # libstdc++ / libgcc_s
                pkgs.zlib
              ];

              # The wheel bundles its native deps (z3, capstone, boost); nothing
              # extra to import-check beyond the module loading.
              pythonImportsCheck = [ "triton" ];

              meta = with pkgs.lib; {
                description = "Triton dynamic binary analysis framework (Python bindings)";
                homepage = "https://triton-library.github.io/";
                license = licenses.asl20;
                platforms = [ "x86_64-linux" ];
              };
            }
          else null;

        # Runtime dependencies (see requirements.txt). keystone-engine is
        # optional at runtime (used to locate raw(...) gadgets); triton-library
        # is optional (used by --symbolic). Include both where available so
        # every feature works out of the box.
        runtimeDeps = ps: with ps; [
          capstone
          pefile
          pyelftools
          pyyaml
          macholib
          keystone-engine
        ] ++ pkgs.lib.optional (triton-library != null) triton-library;

        # Test/dev dependencies (see requirements-dev.txt).
        devDeps = ps: with ps; [
          pytest
        ];

        pythonEnv = python.withPackages (ps: runtimeDeps ps ++ devDeps ps);

        rop3 = pkgs.stdenv.mkDerivation {
          pname = "rop3";
          version = "unstable";
          src = self;

          nativeBuildInputs = [ pkgs.makeWrapper ];
          buildInputs = [ python ];

          # No build step: it's a plain Python application with a thin shim.
          dontBuild = true;

          installPhase = ''
            runHook preInstall

            mkdir -p $out/share/rop3
            cp -r rop3 rop3.py $out/share/rop3/

            makeWrapper ${python.withPackages runtimeDeps}/bin/python3 $out/bin/rop3 \
              --add-flags "$out/share/rop3/rop3.py"

            runHook postInstall
          '';

          meta = with pkgs.lib; {
            description = "Gadget / ROP-chain search tool (ELF/PE/Mach-O/raw; x86/x64/AArch64/RISC-V)";
            homepage = "https://github.com/reverseame/rop3";
            license = licenses.gpl3Plus;
            mainProgram = "rop3";
            platforms = platforms.unix;
          };
        };
      in
      {
        packages = {
          inherit rop3;
          default = rop3;
        } // pkgs.lib.optionalAttrs (triton-library != null) {
          inherit triton-library;
        };

        apps.default = {
          type = "app";
          program = "${rop3}/bin/rop3";
        };

        devShells.default = pkgs.mkShell {
          packages = [ pythonEnv ];

          shellHook = ''
            echo "rop3 dev shell — python: $(python3 --version)"
            echo "run tests with: python -m pytest"
          '';
        };
      });
}
