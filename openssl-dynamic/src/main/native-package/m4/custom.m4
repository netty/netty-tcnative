dnl ---------------------------------------------------------------------------
dnl  Copyright 2014 The Netty Project
dnl
dnl  Licensed under the Apache License, Version 2.0 (the "License");
dnl  you may not use this file except in compliance with the License.
dnl  You may obtain a copy of the License at
dnl
dnl     http://www.apache.org/licenses/LICENSE-2.0
dnl
dnl  Unless required by applicable law or agreed to in writing, software
dnl  distributed under the License is distributed on an "AS IS" BASIS,
dnl  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
dnl  See the License for the specific language governing permissions and
dnl  limitations under the License.
dnl ---------------------------------------------------------------------------

AC_DEFUN([CUSTOM_M4_SETUP],
[
  dnl This macro was copied from tomcat-native/jni/native/build with slight modifications
  dnl - Fix autoconf warnings
  sinclude(m4/tcnative.m4)

  dnl Enable OpenSSL OCSP verification support.
  AC_ARG_ENABLE(ocsp,
  [AS_HELP_STRING([--enable-ocsp],[Turn on OpenSSL OCSP verification support])],
  [
    case "${enableval}" in
      yes)
         CFLAGS="$CFLAGS -DHAVE_OPENSSL_OCSP"
         AC_MSG_RESULT([Enabling OCSP verification support...])
         ;;
    esac
  ])

  dnl Check if the libs we link against are static
  TCN_CHECK_STATIC

  dnl System libraries needed by our own code (pthreads) and by a statically linked OpenSSL / BoringSSL /
  dnl LibreSSL / AWS-LC (dlopen, clock_gettime). These used to be pulled in via APR's link flags. On glibc
  dnl older than 2.34 (2.17 for clock_gettime) they live in separate libraries, everywhere else nothing is added.
  dnl They end up in LIBS, which libtool places after the SSL libraries on the link line as static linking needs.
  dnl This must run before the OpenSSL flags are added to LDFLAGS: the checks link an executable, which fails if
  dnl a shared libssl / libcrypto has a dependency the linker can't resolve, even though the library itself
  dnl (linked with -shared) would link fine.
  AC_SEARCH_LIBS([pthread_rwlock_init], [pthread], [], [AC_MSG_ERROR([pthread_rwlock_init could not be found])])
  tcn_missing_static_ssl_deps=""
  AC_SEARCH_LIBS([dlopen], [dl], [], [tcn_missing_static_ssl_deps="$tcn_missing_static_ssl_deps dlopen"])
  AC_SEARCH_LIBS([clock_gettime], [rt], [], [tcn_missing_static_ssl_deps="$tcn_missing_static_ssl_deps clock_gettime"])
  dnl A shared SSL library brings its own dependencies, so these are only required when linking it statically.
  dnl Fail here rather than only when the library is loaded or the symbol is first used.
  if test -n "$tcn_missing_static_ssl_deps" && test "x$with_static_libs" != "x" && test "x$with_static_libs" != "xno"; then
    AC_MSG_ERROR([could not find$tcn_missing_static_ssl_deps, which the statically linked SSL library needs])
  fi

  dnl Make sure OpenSSL is available in the system and set extra flags if we compile against a static version.
  if $use_openssl ; then
    TCN_CHECK_SSL_TOOLKIT
  fi

  dnl Update the compiler/linker flags to add OpenSSL to the build path.
  CFLAGS="$CFLAGS $TCN_OPENSSL_INC"
  CXXFLAGS="$CXXFLAGS $TCN_OPENSSL_INC"
  LDFLAGS="$LDFLAGS $TCN_OPENSSL_LIBS"
  AC_SUBST(CFLAGS)
  AC_SUBST(CXXFLAGS)
  AC_SUBST(LDFLAGS)
])

