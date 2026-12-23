{
  description = "Konstapel CLI";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = lib.removeSuffix "\n" (builtins.readFile ./VERSION);

      mkKonstapel =
        pkgs:
        pkgs.buildGoModule {
          pname = "konstapel";
          inherit version;

          # Only the files the Go build needs, so edits to docs or CI do not
          # change the derivation.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./go.mod
              ./go.sum
              ./api
              ./cmd
              ./internal
              ./pkg
              ./content
            ];
          };

          nativeBuildInputs = [ pkgs.installShellFiles ];

          vendorHash = "sha256-jBgSI+UaRZn2dS0ES+e3N+9/D/04KBr4VDt9/lbh7rY=";

          subPackages = [
            "cmd/konstapel"
            "cmd/kubectl-konstapel"
          ];
          # The command tests read repository fixtures (testdata/, examples/)
          # outside this source set. `task check` runs them in CI.
          doCheck = false;
          env.CGO_ENABLED = "0";

          # The packaged layout that `konstapel preview` discovers relative to
          # the resolved executable: $out/bin and $out/share/konstapel/content.
          # The content must match its SHA256SUMS before it is installed.
          postInstall = ''
            sha256sum --quiet -c content/SHA256SUMS
            mkdir -p $out/share/konstapel
            cp -r content $out/share/konstapel/content
            chmod -R u+w $out/share/konstapel

            # Shell completion (task 5.5). The scripts go to the standard
            # locations: share/bash-completion/completions/konstapel.bash and
            # share/zsh/site-functions/_konstapel. The adapter that kubectl
            # runs for "kubectl konstapel ..." sits next to the plugin.
            install -Dm755 cmd/kubectl-konstapel/kubectl_complete-konstapel \
              $out/bin/kubectl_complete-konstapel
          '' + lib.optionalString (pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform) ''
            $out/bin/konstapel completion bash > konstapel.bash
            $out/bin/konstapel completion zsh > konstapel.zsh
            installShellCompletion --cmd konstapel \
              --bash konstapel.bash \
              --zsh konstapel.zsh
          '';

          # Mirrors scripts/build.sh.
          ldflags = [
            "-s"
            "-w"
            "-X main.version=${version}"
          ];

          meta = {
            description = "Konstapel command-line interface and kubectl plugin";
            homepage = "https://github.com/backend-bunny/Konstapel";
            mainProgram = "konstapel";
          };
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        konstapel = mkKonstapel pkgs;
        default = konstapel;
      });

      overlays.default = final: _prev: { konstapel = mkKonstapel final; };
    };
}
