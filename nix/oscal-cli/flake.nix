{
  description = "Pinned OSCAL CLI profile resolver for Konstapel bundle authoring";

  # The same nixpkgs revision as the go-licenses entry of devbox.json, so the
  # Java runtime comes from a nixpkgs that Devbox already pins.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/9de57ddbd4f8f6001f08020a2db0187e2e499888";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      # The platforms of jdk21_headless at this nixpkgs revision.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # Keep equal to oscalresolve.SupportedVersion in internal/bundle/oscalresolve.
      version = "3.2.0";

      mkOscalCli =
        pkgs:
        pkgs.stdenvNoCC.mkDerivation {
          pname = "oscal-cli";
          inherit version;

          # The release archive of the metaschema-framework OSCAL CLI on Maven
          # Central (CC0-1.0). The fixed hash pins its bytes, so any mirror
          # is safe. Google's Maven Central mirror comes first: repo1 answers
          # parallel CI runners with HTTP 429.
          src = pkgs.fetchurl {
            urls = map (base: "${base}/dev/metaschema/oscal/oscal-cli-enhanced/${version}/oscal-cli-enhanced-${version}-oscal-cli.zip") [
              "https://maven-central.storage-download.googleapis.com/maven2"
              "https://repo1.maven.org/maven2"
              "https://repo.maven.apache.org/maven2"
            ];
            hash = "sha256-4AGzU+4kXab0/wrZMMTfqogIPGMkPKAEvV9bzvROjsg=";
          };

          nativeBuildInputs = [
            pkgs.unzip
            pkgs.makeWrapper
          ];

          sourceRoot = ".";
          dontBuild = true;

          installPhase = ''
            runHook preInstall
            mkdir -p $out/share/oscal-cli $out/bin
            cp -r bin lib LICENSE.md LICENSE-THIRD-PARTY.txt $out/share/oscal-cli/
            chmod +x $out/share/oscal-cli/bin/oscal-cli
            makeWrapper $out/share/oscal-cli/bin/oscal-cli $out/bin/oscal-cli \
              --set JAVA_HOME ${pkgs.jdk21_headless}
            runHook postInstall
          '';

          meta = {
            description = "OSCAL command line tool (profile resolution)";
            homepage = "https://github.com/metaschema-framework/oscal-cli";
            license = lib.licenses.cc0;
            platforms = systems;
            mainProgram = "oscal-cli";
          };
        };
    in
    {
      packages = forAllSystems (pkgs: rec {
        oscal-cli = mkOscalCli pkgs;
        default = oscal-cli;
      });
    };
}
