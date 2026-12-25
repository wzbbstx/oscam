# libaribb25 in OSCam

Vendored copy of https://github.com/tsukumijima/libaribb25
(ARIB STD-B25 / STD-B1 reference implementation, Apache-2.0,
see LICENSE and NOTICE in this directory).

It provides MULTI2 TS descrambling and B-CAS / SKY PerfecTV
card access via PC/SC, complementing OSCam's built-in
reader-bcas (CAID 0005 / 0001) and cscrypt/multi2.c.

Build OSCam with libaribb25 compiled in:

    make USE_PCSC=1 USE_LIBARIBB25=1

PC/SC development headers (libpcsclite-dev) are required,
same as for CARDREADER_PCSC. Without USE_LIBARIBB25 the
vendored sources are not compiled and the default build is
unchanged.
