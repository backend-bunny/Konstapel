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
            ];
          };

          vendorHash = "sha256-Y4CKHjb03qhjtQtNfTSbjkBJmAOYSEsBlkhN/7Y+pMY=";

          subPackages = [ "cmd/konstapel" ];
          # The cmd/konstapel tests read repository fixtures (testdata/,
          # content/) outside this source set. `task check` runs them in CI.
          doCheck = false;
          env.CGO_ENABLED = "0";
          # Mirrors scripts/build.sh.
          ldflags = [
            "-s"
            "-w"
            "-X main.version=${version}"
          ];

          meta = {
            description = "Konstapel command-line interface";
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
