# Guest initramfs for the fork benchmark
# (crates/bedrock-lab/examples/fork_bench.rs): guest/fork-bench.c as /init.
{ pkgs }:

let
  forkBench = pkgs.pkgsStatic.stdenv.mkDerivation {
    name = "bedrock-fork-bench";
    dontUnpack = true;
    buildPhase = "$CC -O2 -static -I${../guest} -o fork-bench ${../guest/fork-bench.c}";
    installPhase = "cp fork-bench $out";
  };
in
pkgs.runCommand "bedrock-fork-bench-initrd" {
  nativeBuildInputs = [ pkgs.cpio pkgs.gzip ];
} ''
  mkdir -p root
  cp ${forkBench} root/init
  chmod +x root/init
  cd root
  find . -print0 | cpio --null -o -H newc | gzip -9 > $out
''
