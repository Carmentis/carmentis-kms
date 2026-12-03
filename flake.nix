{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";

  outputs = { self, nixpkgs }:
    let
      # Architectures de l'image (linux/amd64 et linux/arm64)
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      # Ce qui sera embarqué dans l'image finale
      packages = forAllSystems (pkgs: {
        runtime = pkgs.buildEnv {
          name = "runtime";
          paths = [ pkgs.nodejs-slim_22 ];
        };
      });

      # Ce qui sert à construire l'app
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.nodejs_22 pkgs.pnpm pkgs.python3 ];
        };
      });
    };
}
