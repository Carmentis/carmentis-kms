{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux"; # adapter (aarch64-linux si besoin)
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      # Ce qui sera embarqué dans l'image finale
      packages.${system}.runtime = pkgs.buildEnv {
        name = "runtime";
        paths = [ pkgs.nodejs-slim_22 ];
      };

      # Ce qui sert à construire l'app
      devShells.${system}.default = pkgs.mkShell {
        packages = [ pkgs.nodejs_22 pkgs.pnpm pkgs.python3 ];
      };
    };
}