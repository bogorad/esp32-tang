{ pkgs }:

pkgs.stdenv.mkDerivation {
  pname = "mbedtls";
  version = "4.1.1";

  src = pkgs.fetchurl {
    url = "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.1.1/mbedtls-4.1.1.tar.bz2";
    hash = "sha256-M1mjSeI9s9VTb87gMq57Lsv8CJcvq2QwibXL8qN1yYw=";
  };

  nativeBuildInputs = [ pkgs.cmake ];

  postPatch = ''
    substituteInPlace tf-psa-crypto/include/psa/crypto_config.h \
      --replace-fail "//#define MBEDTLS_THREADING_C" "#define MBEDTLS_THREADING_C" \
      --replace-fail "//#define MBEDTLS_THREADING_PTHREAD" "#define MBEDTLS_THREADING_PTHREAD"
  '';

  cmakeFlags = [
    "-DCMAKE_DISABLE_FIND_PACKAGE_Python3=ON"
    "-DENABLE_PROGRAMS=OFF"
    "-DENABLE_TESTING=OFF"
    "-DGEN_FILES=OFF"
    "-DLINK_WITH_PTHREAD=ON"
  ];
}
